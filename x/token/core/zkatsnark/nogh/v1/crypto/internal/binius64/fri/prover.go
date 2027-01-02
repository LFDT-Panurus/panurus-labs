// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package fri

import (
	"io"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/merkle"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/ntt"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// EncodeMasked Reed-Solomon encodes an interleaved ZK oracle (msg || mask) at inverse rate
// 2^logInvRate, matching crates/iop-prover/src/fri/encode.rs::encode_masked.
func EncodeMasked(dom *ntt.Domain, msg, mask []field.B128, logInvRate int) ([]field.B128, error) {
	if logInvRate < 0 || logInvRate > 8 {
		return nil, errors.Errorf("binius64/fri: logInvRate %d out of range [0, 8]", logInvRate)
	}
	if len(msg) != len(mask) || len(msg) == 0 || (len(msg)&(len(msg)-1)) != 0 {
		return nil, errors.Errorf("binius64/fri: invalid msg/mask lengths (%d, %d)", len(msg), len(mask))
	}
	combLen := len(msg) * 2
	fullLen := combLen << uint(logInvRate)
	cw := field.GetB128Buf(fullLen)
	// Interleave (msg[i], mask[i]) into block 0, then replicate 2^logInvRate times.
	for i := range msg {
		cw[2*i] = msg[i]
		cw[2*i+1] = mask[i]
	}
	for rep := 1; rep < (1 << uint(logInvRate)); rep++ {
		copy(cw[rep*combLen:(rep+1)*combLen], cw[:combLen])
	}
	if err := dom.ForwardTransform(cw, logInvRate, 1); err != nil {
		field.PutB128Buf(cw)

		return nil, err
	}

	return cw, nil
}

// FoldProver drives the FRI folding and query-opening phases on the prover side.
type FoldProver struct {
	params         *Params
	dom            *ntt.Domain
	inputCodewords [][]field.B128
	inputTrees     []*merkle.SaltedTree
	schedule       []expectedCommitment
	roundCodewords [][]field.B128
	roundTrees     []*merkle.SaltedTree
	challenges     []field.B128
	currRound      int
	nRounds        int
	curCodeword    []field.B128
	curLogLen      int
	nextFoldIdx    int
	lastCommitRnd  int
}

// NewFoldProver constructs a FRI FoldProver for a batch of committed input codewords.
func NewFoldProver(params *Params, dom *ntt.Domain, inputCodewords [][]field.B128, inputTrees []*merkle.SaltedTree) *FoldProver {
	fv := NewFoldVerifier(params)

	return &FoldProver{
		params:         params,
		dom:            dom,
		inputCodewords: inputCodewords,
		inputTrees:     inputTrees,
		schedule:       fv.schedule,
		roundCodewords: make([][]field.B128, 0, params.NOracles()),
		roundTrees:     make([]*merkle.SaltedTree, 0, params.NOracles()),
		challenges:     make([]field.B128, 0, params.NFoldRounds()),
		currRound:      0,
		nRounds:        params.NFoldRounds() + 1,
		curLogLen:      params.IndexBits(),
	}
}

// ProcessRound checks whether the current fold round requires committing to a folded codeword,
// computes and commits it, and advances currRound. Must be called BEFORE sampling the round's
// challenge (matching FRIFoldVerifier::process_round).
func (p *FoldProver) ProcessRound(pt *hash.ProverTranscript, rng io.Reader) error {
	if p.currRound >= p.nRounds {
		return errors.Errorf("binius64/fri: FoldProver.ProcessRound called past nRounds=%d", p.nRounds)
	}
	if len(p.roundTrees) < len(p.schedule) {
		exp := p.schedule[len(p.roundTrees)]
		if exp.round == p.currRound {
			if len(p.roundTrees) == 0 {
				// First commitment: batch-fold all input codewords using early/outer/later challenges.
				p.curCodeword = p.foldInputOracles()
				p.curLogLen = p.params.IndexBits()
			} else {
				// Subsequent commitment: FRI-fold curCodeword by foldArities[nextFoldIdx].
				arity := p.params.FoldArities[p.nextFoldIdx]
				roundChals := p.challenges[p.lastCommitRnd : p.lastCommitRnd+arity]
				p.curCodeword = p.foldFRILayer(p.curCodeword, p.curLogLen, roundChals)
				p.curLogLen -= arity
				p.nextFoldIdx++
			}
			p.lastCommitRnd = p.currRound

			tree, root, err := merkle.CommitSalted(p.curCodeword, exp.leafSize, rng)
			if err != nil {
				field.PutB128Buf(p.curCodeword)
				p.curCodeword = nil

				return err
			}
			pt.WriteMessage(root[:])
			p.roundCodewords = append(p.roundCodewords, p.curCodeword)
			p.roundTrees = append(p.roundTrees, tree)
		}
	}
	p.currRound++

	return nil
}

// ReceiveChallenge records the verifier challenge sampled after ProcessRound.
func (p *FoldProver) ReceiveChallenge(r field.B128) {
	p.challenges = append(p.challenges, r)
}

func (p *FoldProver) foldInputOracles() []field.B128 {
	maxEarly, maxLater := 0, 0
	for _, spec := range p.params.InputOracles {
		if spec.LogEarlyBatchSize > maxEarly {
			maxEarly = spec.LogEarlyBatchSize
		}
		if spec.LogLaterBatchSize > maxLater {
			maxLater = spec.LogLaterBatchSize
		}
	}
	earlyChals := p.challenges[:maxEarly]
	outerChals := p.challenges[maxEarly : maxEarly+p.params.LogNOracles]
	laterChals := p.challenges[maxEarly+p.params.LogNOracles : p.params.LogBatchSize()]
	outerTensor := EqIndPartialEval(outerChals)

	outLen := 1 << uint(p.params.IndexBits())
	combined := field.GetB128Buf(outLen)
	for i, spec := range p.params.InputOracles {
		foldChals := make([]field.B128, 0, spec.LogBatchSize())
		foldChals = append(foldChals, earlyChals[maxEarly-spec.LogEarlyBatchSize:]...)
		foldChals = append(foldChals, laterChals[maxLater-spec.LogLaterBatchSize:]...)

		cw := p.inputCodewords[i]
		cosetSize := 1 << uint(len(foldChals))
		nCosets := len(cw) / cosetSize
		liftFactor := 1 << uint(spec.LogLift)
		scalar := outerTensor[i]
		eqFold := EqIndPartialEval(foldChals)
		for j := range eqFold {
			eqFold[j] = eqFold[j].Mul(scalar)
		}
		for c := range nCosets {
			val := field.InnerProd(cw[c*cosetSize:(c+1)*cosetSize], eqFold)
			base := c * liftFactor
			for l := range liftFactor {
				combined[base+l] = combined[base+l].Add(val)
			}
		}
	}

	return combined
}

func (p *FoldProver) foldFRILayer(cw []field.B128, _ int, roundChals []field.B128) []field.B128 {
	arity := len(roundChals)
	if arity == 0 {
		out := make([]field.B128, len(cw))
		copy(out, cw)

		return out
	}
	// Each round k halves the contiguous codeword in lockstep with dom.Expanded[:half],
	// matching FoldCoset across all cosets bit-for-bit using 4-wide AVX-512 VPCLMULQDQ.
	half := len(cw) >> 1
	bufA := field.GetB128Buf(half)
	field.FRIFoldLayer(bufA, cw, p.dom.Expanded[:half], roundChals[0])
	if arity == 1 {
		return bufA
	}
	bufB := field.GetB128Buf(half >> 1)
	if arity == 2 {
		field.FRIFoldLayer(bufB, bufA, p.dom.Expanded[:half>>1], roundChals[1])
		field.PutB128Buf(bufA)

		return bufB
	}
	cur := bufA
	nxt := bufB
	for k := 1; k < arity; k++ {
		half >>= 1
		field.FRIFoldLayer(nxt[:half], cur[:2*half], p.dom.Expanded[:half], roundChals[k])
		cur, nxt = nxt[:half], cur
	}
	// Copy final layer into a tightly-sized pooled slice and wipe+return both scratch buffers.
	out := field.GetB128Buf(len(cur))
	copy(out, cur)
	field.PutB128Buf(bufA)
	field.PutB128Buf(bufB)

	return out
}

// FinishQueries samples all query indices, opens canonical salted Merkle multiproofs for input
// and FRI round oracles, sends the terminal information set, and wipes all tree secrets.
func (p *FoldProver) FinishQueries(pt *hash.ProverTranscript) error {
	defer p.Wipe()

	indices := make([]uint64, p.params.NTestQueries)
	indexBits := p.params.IndexBits()
	for q := range p.params.NTestQueries {
		indices[q] = pt.SampleBits(indexBits)
	}

	// Open input oracles in commit order.
	lifted := make([]uint64, p.params.NTestQueries)
	for i, spec := range p.params.InputOracles {
		for q, idx := range indices {
			lifted[q] = idx >> uint(spec.LogLift)
		}
		if err := p.inputTrees[i].OpenCanonicalMultiproof(pt, p.inputCodewords[i], lifted); err != nil {
			return err
		}
	}

	// Open FRI round oracles.
	for rIdx, arity := range p.params.FoldArities {
		cosetIndices := make([]uint64, p.params.NTestQueries)
		for q, idx := range indices {
			cosetIndices[q] = idx >> uint(arity)
		}
		if err := p.roundTrees[rIdx].OpenCanonicalMultiproof(pt, p.roundCodewords[rIdx], cosetIndices); err != nil {
			return err
		}
		indices = cosetIndices
	}

	if len(p.roundTrees) != len(p.schedule) || len(p.roundTrees) == 0 {
		return errors.Errorf("binius64/fri: expected %d committed round trees, got %d", len(p.schedule), len(p.roundTrees))
	}
	// Send terminal codeword information set + salt_seed.
	termIdx := len(p.roundTrees) - 1
	kFin := 1 << uint(p.params.LogTerminalDim)
	p.roundTrees[termIdx].SendCommittedInfoset(pt, p.roundCodewords[termIdx][:kFin])

	return nil
}

// Wipe zeroes all secret salt seeds, tree layers, and folded codewords held by FoldProver,
// returning pooled backing buffers.
func (p *FoldProver) Wipe() {
	for i, t := range p.roundTrees {
		if t != nil {
			t.Wipe()
			p.roundTrees[i] = nil
		}
	}
	for i, cw := range p.roundCodewords {
		if cw != nil {
			field.PutB128Buf(cw)
			p.roundCodewords[i] = nil
		}
	}
	p.curCodeword = nil
}
