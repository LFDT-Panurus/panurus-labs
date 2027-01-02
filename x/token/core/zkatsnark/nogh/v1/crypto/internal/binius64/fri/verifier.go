// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package fri

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/merkle"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/ntt"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// MerkleCommitment is a received Merkle root together with its expected tree depth and leaf size.
type MerkleCommitment struct {
	Root     [32]byte
	Depth    int
	LeafSize int
}

type expectedCommitment struct {
	round    int
	leafSize int
	depth    int
}

// FoldVerifier receives the prover's FRI fold-phase Merkle commitments on the scheduled rounds.
type FoldVerifier struct {
	schedule    []expectedCommitment
	commitments []MerkleCommitment
	currRound   int
	nRounds     int
}

// NewFoldVerifier derives the expected commitment schedule from params, matching
// crates/iop/src/fri/fold.rs::FRIFoldVerifier::new.
func NewFoldVerifier(params *Params) *FoldVerifier {
	sched := make([]expectedCommitment, 0, params.NOracles())
	round := params.LogBatchSize()
	depth := params.IndexBits()
	for _, arity := range params.FoldArities {
		depth -= arity
		sched = append(sched, expectedCommitment{
			round:    round,
			leafSize: 1 << uint(arity),
			depth:    depth,
		})
		round += arity
	}
	sched = append(sched, expectedCommitment{
		round:    round,
		leafSize: 1 << uint(params.LogTerminalDim),
		depth:    params.LogInvRate,
	})

	return &FoldVerifier{
		schedule:    sched,
		commitments: make([]MerkleCommitment, 0, params.NOracles()),
		currRound:   0,
		nRounds:     params.NFoldRounds() + 1,
	}
}

// ProcessRound advances one fold round, reading a 32-byte Merkle root from vt if scheduled.
func (f *FoldVerifier) ProcessRound(vt *hash.VerifierTranscript) error {
	if f.currRound >= f.nRounds {
		return errors.Errorf("binius64/fri: ProcessRound called past nRounds=%d", f.nRounds)
	}
	if len(f.commitments) < len(f.schedule) {
		exp := f.schedule[len(f.commitments)]
		if exp.round == f.currRound {
			var root [32]byte
			if err := vt.ReadMessage(root[:]); err != nil {
				return err
			}
			f.commitments = append(f.commitments, MerkleCommitment{
				Root:     root,
				Depth:    exp.depth,
				LeafSize: exp.leafSize,
			})
		}
	}
	f.currRound++

	return nil
}

// Finalize returns the collected fold commitments after verifying all rounds completed.
func (f *FoldVerifier) Finalize() ([]MerkleCommitment, error) {
	if f.currRound != f.nRounds {
		return nil, errors.Errorf("binius64/fri: incomplete fold phase: %d/%d rounds", f.currRound, f.nRounds)
	}

	return f.commitments, nil
}

// EqIndPartialEval computes the 2^len(r) multilinear equality indicator tensor at point r:
// out[i] = prod_k (r[k] if bit_k(i)==1 else 1-r[k]).
func EqIndPartialEval(r []field.B128) []field.B128 {
	out := make([]field.B128, 1<<uint(len(r)))
	eqIndPartialEvalInto(out, r)

	return out
}

// EqIndPartialEvalPooled computes the 2^len(r) multilinear equality indicator tensor into a
// pooled buffer obtained from field.GetB128Buf. Callers must return it via field.PutB128Buf.
func EqIndPartialEvalPooled(r []field.B128) []field.B128 {
	out := field.GetB128Buf(1 << uint(len(r)))
	eqIndPartialEvalInto(out, r)

	return out
}

func eqIndPartialEvalInto(out, r []field.B128) {
	out[0] = field.One
	for k, rk := range r {
		stride := 1 << uint(k)
		if stride >= 4 {
			field.EqIndStep(out[stride:2*stride], out[:stride], rk)

			continue
		}
		for i := range stride {
			v := out[i].Mul(rk)
			out[i+stride] = v
			out[i] = out[i].Add(v)
		}
	}
}

// EvalMultilinearInPlace folds vals (len == 2^len(r)) at point r low-to-high.
func EvalMultilinearInPlace(vals []field.B128, r []field.B128) field.B128 {
	n := len(vals)
	for _, rk := range r {
		half := n >> 1
		for i := range half {
			lo := vals[2*i]
			hi := vals[2*i+1]
			vals[i] = lo.Add(hi.Add(lo).Mul(rk))
		}
		n = half
	}

	return vals[0]
}

// FoldCoset performs FRI coset folding using inverse additive NTT butterflies and line
// extrapolation, matching crates/iop/src/fri/batch.rs::fold_coset.
func FoldCoset(dom *ntt.Domain, logLen int, chunkIndex uint64, challenges []field.B128, values []field.B128) field.B128 {
	logSize := len(challenges)
	for _, r := range challenges {
		shift := logSize - 1
		for offset := range 1 << uint(shift) {
			block := int((chunkIndex << uint(shift)) | uint64(offset)) //nolint:gosec // bounded by NTT domain size
			tw := dom.Expanded[block]
			u := values[offset<<1]
			v := values[(offset<<1)|1].Add(u)
			u = u.Add(v.Mul(tw))
			// extrapolate_line(u, v, r) = u + (v - u) * r
			values[offset] = u.Add(v.Add(u).Mul(r))
		}
		logLen--
		logSize--
	}

	return values[0]
}

// VerifyQueries executes the complete FRI query phase (BatchBrakedownOracle -> FRIOracles ->
// RecvCommittedInfoset terminal check) and returns the fully-folded final value.
func VerifyQueries(
	params *Params,
	codewordCommitments []MerkleCommitment,
	roundCommitments []MerkleCommitment,
	challenges []field.B128,
	vt *hash.VerifierTranscript,
) (field.B128, error) {
	dom, err := ntt.NewDomain(params.LogDomainSize())
	if err != nil {
		return field.Zero, err
	}

	return VerifyQueriesWithDomain(params, dom, codewordCommitments, roundCommitments, challenges, vt)
}

// VerifyQueriesWithDomain executes VerifyQueries reusing a precomputed Gao-Mateer ntt.Domain.
func VerifyQueriesWithDomain(
	params *Params,
	dom *ntt.Domain,
	codewordCommitments []MerkleCommitment,
	roundCommitments []MerkleCommitment,
	challenges []field.B128,
	vt *hash.VerifierTranscript,
) (field.B128, error) {
	if dom == nil || dom.LogSize < params.LogDomainSize() {
		return field.Zero, errors.Errorf("binius64/fri: NTT domain too small for logDomainSize %d", params.LogDomainSize())
	}
	if len(codewordCommitments) != len(params.InputOracles) {
		return field.Zero, errors.Errorf("binius64/fri: expected %d codeword commitments, got %d", len(params.InputOracles), len(codewordCommitments))
	}
	if len(roundCommitments) != params.NOracles() {
		return field.Zero, errors.Errorf("binius64/fri: expected %d round commitments, got %d", params.NOracles(), len(roundCommitments))
	}
	if len(challenges) != params.NFoldRounds() {
		return field.Zero, errors.Errorf("binius64/fri: expected %d challenges, got %d", params.NFoldRounds(), len(challenges))
	}

	// Sample all query indices up front.
	indices := make([]uint64, params.NTestQueries)
	indexBits := params.IndexBits()
	for q := range params.NTestQueries {
		indices[q] = vt.SampleBits(indexBits)
	}

	// Split first-fold challenges into [early ++ outer ++ later].
	maxEarly, maxLater := 0, 0
	for _, spec := range params.InputOracles {
		if spec.LogEarlyBatchSize > maxEarly {
			maxEarly = spec.LogEarlyBatchSize
		}
		if spec.LogLaterBatchSize > maxLater {
			maxLater = spec.LogLaterBatchSize
		}
	}
	earlyChals := challenges[:maxEarly]
	outerChals := challenges[maxEarly : maxEarly+params.LogNOracles]
	laterChals := challenges[maxEarly+params.LogNOracles : params.LogBatchSize()]
	outerTensor := EqIndPartialEval(outerChals)

	// Open BatchBrakedownOracle across all committed input oracles.
	claims := make([]field.B128, params.NTestQueries)
	liftedIndices := make([]uint64, params.NTestQueries)
	for i, spec := range params.InputOracles {
		cm := codewordCommitments[i]
		for q, idx := range indices {
			liftedIndices[q] = idx >> uint(spec.LogLift)
		}
		opened, err := merkle.VerifyCanonicalMultiproof(vt, cm.Root, cm.Depth, cm.LeafSize, liftedIndices)
		if err != nil {
			return field.Zero, errors.Wrapf(err, "binius64/fri: codeword oracle %d opening failed", i)
		}
		foldChals := make([]field.B128, 0, spec.LogBatchSize())
		foldChals = append(foldChals, earlyChals[maxEarly-spec.LogEarlyBatchSize:]...)
		foldChals = append(foldChals, laterChals[maxLater-spec.LogLaterBatchSize:]...)

		cosetSize := 1 << uint(len(foldChals))
		if cm.LeafSize != cosetSize {
			return field.Zero, errors.Errorf("binius64/fri: codeword oracle %d leafSize %d != cosetSize %d", i, cm.LeafSize, cosetSize)
		}
		cosetBuf := make([]field.B128, cosetSize)
		scalar := outerTensor[i]
		for q := range params.NTestQueries {
			copy(cosetBuf, opened[q*cosetSize:(q+1)*cosetSize])
			val := EvalMultilinearInPlace(cosetBuf, foldChals)
			claims[q] = claims[q].Add(val.Mul(scalar))
		}
	}

	// Reduce through each FRI round oracle using the shared precomputed Gao-Mateer domain.
	depth := indexBits
	foldRound := params.LogBatchSize()
	for rIdx, arity := range params.FoldArities {
		depth -= arity
		cm := roundCommitments[rIdx]
		cosetIndices := make([]uint64, params.NTestQueries)
		for q, idx := range indices {
			cosetIndices[q] = idx >> uint(arity)
		}
		opened, err := merkle.VerifyCanonicalMultiproof(vt, cm.Root, cm.Depth, cm.LeafSize, cosetIndices)
		if err != nil {
			return field.Zero, errors.Wrapf(err, "binius64/fri: round %d opening failed", rIdx)
		}
		cosetSize := 1 << uint(arity)
		if cm.LeafSize != cosetSize {
			return field.Zero, errors.Errorf("binius64/fri: round %d leafSize %d != cosetSize %d", rIdx, cm.LeafSize, cosetSize)
		}
		mask := uint64(cosetSize - 1) //nolint:gosec // cosetSize = 1<<arity >= 1
		roundChals := challenges[foldRound : foldRound+arity]
		cosetBuf := make([]field.B128, cosetSize)
		for q := range params.NTestQueries {
			coset := opened[q*cosetSize : (q+1)*cosetSize]
			offset := indices[q] & mask
			if coset[offset] != claims[q] {
				return field.Zero, errors.Errorf("binius64/fri: round %d query %d claim mismatch", rIdx, q)
			}
			copy(cosetBuf, coset)
			claims[q] = FoldCoset(dom, depth+arity, cosetIndices[q], roundChals, cosetBuf)
		}
		indices = cosetIndices
		foldRound += arity
	}

	// Terminal codeword via information set + salted Merkle vector check.
	termCM := roundCommitments[len(roundCommitments)-1]
	finalChals := challenges[foldRound:]
	termCodeword, err := merkle.RecvCommittedInfoset(vt, termCM.Root, params.LogTerminalDim, params.LogInvRate, termCM.LeafSize)
	if err != nil {
		return field.Zero, errors.Wrap(err, "binius64/fri: terminal infoset verification failed")
	}

	for q, idx := range indices {
		if idx >= uint64(len(termCodeword)) || termCodeword[idx] != claims[q] {
			return field.Zero, errors.Errorf("binius64/fri: terminal query %d mismatch", q)
		}
	}

	// Fold each terminal coset and verify all equal (repetition codeword).
	cosetSize := 1 << uint(params.LogTerminalDim)
	nCosets := len(termCodeword) / cosetSize
	logLen := params.LogTerminalDim + params.LogInvRate
	cosetBuf := make([]field.B128, cosetSize)
	var finalValue field.B128
	for c := range nCosets {
		copy(cosetBuf, termCodeword[c*cosetSize:(c+1)*cosetSize])
		folded := FoldCoset(dom, logLen, uint64(c), finalChals, cosetBuf)
		if c == 0 {
			finalValue = folded
		} else if folded != finalValue {
			return field.Zero, errors.Errorf("binius64/fri: terminal repetition codeword mismatch at coset %d", c)
		}
	}

	return finalValue, nil
}
