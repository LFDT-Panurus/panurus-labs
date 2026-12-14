/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/witness"
	cs "github.com/consensys/gnark/constraint/bn254"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/transcript"
)

// Oracle names a committed polynomial.
type Oracle int

const (
	OracleQL Oracle = iota
	OracleQR
	OracleQM
	OracleQO
	OracleQC
	OracleSigma
	OracleW // wire polynomial, μ+2 variables
)

// Claim states Oracle(Point) = Value.
//
// For an out-of-domain claim Point is nil and Z holds the sampled field
// element: the evaluation point is (Z, Z², Z⁴, …) with as many coordinates as
// the committed polynomial has in the commitment scheme, which may be more
// than in the PIOP (padding). The commitment layer expands it.
type Claim struct {
	Oracle Oracle
	Point  []fr.Element
	Value  fr.Element
	OOD    bool
	Z      fr.Element
}

// Layer holds the messages of one layer of the wiring argument. All values
// are masked.
type Layer struct {
	Rounds [][]fr.Element // sumcheck rounds, 3 values each
	// V(r,0), V(r,1) of the first tree, V(r,0), V(r,1) of the second, and the
	// two products V(r,0)·V(r,1)
	Vals [6]fr.Element
}

// Proof is the PIOP transcript. Every message that depends on the witness is
// either masked by a pad coordinate (the pad is part of the committed w), or
// an opened value of w, which the random slots of w make uniform.
type Proof struct {
	WCommit   []byte
	WOOD      fr.Element     // w at the out-of-domain point drawn after WCommit
	Gate      [][]fr.Element // gate sumcheck rounds, 4 masked values each
	GateEvals [8]fr.Element  // q_L, q_R, q_M, q_O, q_C, a, b, c at the gate point, in clear
	Roots     [2]fr.Element  // the two products, masked
	Layers    []Layer
	WAt       fr.Element // w at the wiring point, in clear
	SigmaAt   fr.Element // s_σ at the wiring point, in clear
	Lin       cbip.LinearizationProof
}

// Tables are the polynomials the prover committed to in a proof.
type Tables struct {
	W polynomial.MultiLin
}

// Commitment is what the commitment layer returns for a table: bytes that
// bind it, and a function giving the committed polynomial's value at the
// out-of-domain point derived from z.
type Commitment struct {
	Bytes []byte
	OOD   func(z fr.Element) fr.Element
}

// Commit is the commitment function.
type Commit func(polynomial.MultiLin) Commitment

var ErrPublicInputs = errors.New("hyperplonk: wrong number of public inputs")

// gate is q_L·a + q_R·b + q_M·a·b + q_O·c + q_C + PI on the values
// [q_L, q_R, q_M, q_O, q_C, PI, a, b, c].
var gate = sumcheck.Gate{
	Degree: 3,
	Eval: func(v []fr.Element) fr.Element {
		var res, t fr.Element
		res.Mul(&v[0], &v[6])
		t.Mul(&v[1], &v[7])
		res.Add(&res, &t)
		t.Mul(&v[2], &v[6]).Mul(&t, &v[7])
		res.Add(&res, &t)
		t.Mul(&v[3], &v[8])
		res.Add(&res, &t)
		res.Add(&res, &v[4]).Add(&res, &v[5])

		return res
	},
}

// initTranscript binds the statement: circuit digest and public inputs come
// first, so every challenge depends on them (strong Fiat–Shamir, ePrint 2023/691).
func initTranscript(tr *transcript.Transcript, idx *Index, public []fr.Element) {
	tr.Reset("gnark/hyperplonk/bn254/piop")
	tr.Append("index", idx.Digest[:])
	tr.AppendElements("public", public...)
}

// start initializes a fresh statement-bound transcript.
func start(idx *Index, public []fr.Element) *transcript.Transcript {
	var tr transcript.Transcript
	initTranscript(&tr, idx, public)

	return &tr
}

// Out-of-domain samples. Right after a prover commitment is absorbed, the
// verifier draws z ∈ F and the prover answers with the value of the committed
// polynomial at (z, z², z⁴, …), which becomes one more evaluation claim.
//
// Basis: WHIR's compiler, ePrint 2024/1586, Construction 7.4 steps 2–3:
// beyond unique decoding a commitment is close to a list of polynomials, and
// the answer at a random point selects one of them before the PIOP continues
// (error s·2^m·ℓ²/(2|F|), Thm 7.5).

// Prove solves the circuit and runs the PIOP prover. It returns the
// transcript so that the caller can continue with the opening proofs.
func Prove(spr *cs.SparseR1CS, idx *Index, fullWitness witness.Witness, commit Commit, opts ...backend.ProverOption) (*Proof, *Tables, *transcript.Transcript, error) {
	opt, err := backend.NewProverConfig(opts...)
	if err != nil {
		return nil, nil, nil, err
	}
	sol, err := spr.Solve(fullWitness, opt.SolverOpts...)
	if err != nil {
		return nil, nil, nil, err
	}
	solution := sol.(*cs.SparseR1CSSolution)
	full, ok := fullWitness.Vector().(fr.Vector)
	if !ok || len(full) < idx.NbPublic {
		return nil, nil, nil, ErrPublicInputs
	}
	w, err := idx.Wires(solution.L, solution.R, solution.O)
	if err != nil {
		return nil, nil, nil, err
	}

	return ProveWires(idx, full[:idx.NbPublic], w, commit)
}

// testCheat is set by tests to make the prover deviate (see cheat).
var testCheat cheat

// ProveWires runs the prover on given wire columns, without checking that
// they satisfy the circuit. Tests use it to build cheating provers. The pad
// is read from the rows PadRows of the fourth column.
func ProveWires(idx *Index, public []fr.Element, wires [4][]fr.Element, commit Commit) (*Proof, *Tables, *transcript.Transcript, error) {
	n := 1 << idx.NumVars
	for _, col := range wires {
		if len(col) != n {
			return nil, nil, nil, errors.Errorf("hyperplonk: wire columns must have %d entries", n)
		}
	}
	w := make(polynomial.MultiLin, 4*n)
	for c, col := range wires {
		copy(w[c*n:], col)
	}
	proof, tr, err := ProveWiresInPlace(idx, public, w, commit)
	if err != nil {
		return nil, nil, nil, err
	}

	return proof, &Tables{W: w}, tr, nil
}

// ProveWiresInPlace is ProveWires using a caller-owned contiguous wire slab w
// of length 4*(1<<idx.NumVars) (columns laid out consecutively) without copying.
func ProveWiresInPlace(idx *Index, public []fr.Element, w polynomial.MultiLin, commit Commit) (*Proof, *transcript.Transcript, error) {
	n := 1 << idx.NumVars
	if len(w) != 4*n {
		return nil, nil, errors.Errorf("hyperplonk: wire slab must have %d entries", 4*n)
	}
	if len(public) != idx.NbPublic {
		return nil, nil, ErrPublicInputs
	}
	tr := start(idx, public)

	// commit to the wires (the pad is among them) and answer the
	// out-of-domain sample
	wc := commit(w)
	proof := &Proof{WCommit: wc.Bytes}
	tr.Append("w", proof.WCommit)
	proof.WOOD = wc.OOD(tr.Challenge("w/ood"))
	tr.AppendElements("w/ood/answer", proof.WOOD)

	ps := proverScratchPool.Get().(*proverScratch)
	padLen := PadSize(idx.NumVars)
	if cap(ps.pad) < padLen {
		ps.pad = make([]fr.Element, padLen)
	}
	pad := ps.pad[:padLen]
	need := 26 * n
	if cap(ps.buf) < need {
		ps.buf = make([]fr.Element, need)
	}
	defer func() {
		clear(ps.pad[:padLen])
		clear(ps.buf[:need])
		proverScratchPool.Put(ps)
	}()
	col3 := w[3*n : 4*n]
	for j := range padLen {
		pad[j] = col3[PadRow(idx.NumVars, j)]
	}
	tape := cbip.NewProverTape(pad)
	if err := run(tr, tape, idx.NumVars, proof, &proverSide{idx: idx, w: w, public: public, buf: ps.buf[:need], cheat: testCheat}); err != nil {
		return nil, nil, err
	}

	return proof, tr, nil
}

// VerifierScratch holds reusable backing memory for VerifyWithScratch.
// The slices returned by VerifyWithScratch share memory with the scratch until
// the next VerifyWithScratch call.
type VerifierScratch struct {
	v    verifierSide
	tape cbip.Tape
	tr   transcript.Transcript
}

// Verify checks the PIOP messages. It returns the evaluation claims and the
// linear constraints on the pad that remain to be verified against the
// commitments; the proof is valid only if all of them hold.
//
// Only NumVars, NbPublic and Digest of idx are used. The transcript is
// returned so that the caller can continue with the opening proof.
func Verify(idx *Index, public []fr.Element, proof *Proof) ([]Claim, []cbip.Affine, *transcript.Transcript, error) {
	return VerifyWithScratch(&VerifierScratch{}, idx, public, proof)
}

// VerifyWithScratch is Verify reusing backing memory in sc across calls.
func VerifyWithScratch(sc *VerifierScratch, idx *Index, public []fr.Element, proof *Proof) ([]Claim, []cbip.Affine, *transcript.Transcript, error) {
	if len(public) != idx.NbPublic {
		return nil, nil, nil, ErrPublicInputs
	}
	initTranscript(&sc.tr, idx, public)
	sc.tr.Append("w", proof.WCommit)
	zw := sc.tr.Challenge("w/ood")
	var woodBuf [1]fr.Element
	woodBuf[0] = proof.WOOD
	sc.tr.AppendElements("w/ood/answer", woodBuf[:]...)

	sc.v.reset(public)
	sc.tape.Reset(PadSize(idx.NumVars))
	if err := run(&sc.tr, &sc.tape, idx.NumVars, proof, &sc.v); err != nil {
		return nil, nil, nil, err
	}
	sc.v.claims = append(sc.v.claims, Claim{Oracle: OracleW, Value: proof.WOOD, OOD: true, Z: zw})

	return sc.v.claims, sc.v.cs.Linear, &sc.tr, nil
}
