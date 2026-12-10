// Copyright 2020-2026 Consensys Software Inc.
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

// Package hyperplonk is a transparent proof system for gnark's SparseR1CS on
// bn254: the HyperPlonk polynomial IOP (ePrint 2022/1355) with WHIR
// (ePrint 2024/1586) as the commitment to every multilinear polynomial,
// made non-interactive with Merkle trees and Fiat–Shamir.
//
// Status: research code, not reviewed, plain gates only. Built to be
// honest-verifier zero-knowledge; the construction and the argument for it,
// which is partly our own and unreviewed, are in
// docs/hyperplonk/ZK-SECURITY.md. The theory each part rests on, and what is
// still open, is recorded in docs/hyperplonk/.
//
// Composition (WHIR Construction 7.4, Thm 7.5). Four polynomials in
// m = μ+2 variables are committed (2^μ = number of rows):
//
//	Q  the selectors q_L, q_R, q_M, q_O stacked: Q(X, ⟨j⟩) = q_j(X)   (setup)
//	C  the constant selector: C(X, 0, 0) = q_C(X)                    (setup)
//	S  the permutation polynomial: S(X, Y) = s_σ(Y, X)               (setup)
//	W  the wire polynomial: W(X, ⟨j⟩) is column j of w               (prover)
//
// The column is selected by the last two variables. In the Reed–Solomon
// encoding the last variables carry the highest powers, so column 3 of W is
// the top quarter of the coefficients of its codeword polynomial; that is
// where the blinding has to be (see blinding below).
//
// W is the only polynomial the prover commits to, and it is committed at its
// natural size: every extra variable would double the prover's encoding
// work. The wiring identity is proven by a layered sumcheck over product
// trees that are never committed. After the commitment the verifier draws an
// out-of-domain point and the prover answers with the value there. The PIOP
// then leaves a list of evaluation claims at a set of points; the prover
// sends the value of every polynomial at every point, and one batched WHIR
// proof covers all of them.
//
// Stacking (docs/hyperplonk/THEORY.md, S14): a selector is defined as the
// restriction of the committed polynomial to a column, q_j(X) := Q(X, ⟨j⟩), so
// a claim about q_j is a claim about Q at a point with a boolean suffix. The
// gate point of the wires (r, ⟨j⟩) is the same point as that of selector j.
//
// # Provenance
//
// This package and its sibling packages under ../internal are a copy of the
// HyperPlonk + WHIR backend of a gnark fork, so that zkatsnark can depend on
// upstream github.com/consensys/gnark instead of a fork:
//
//   - copied from: github.com/dewindtk/gnark-fork, branch
//     hyperplonk-whir-zk2, commit 27918738d9d2 (gnark v0.16.3 + HyperPlonk);
//   - backend/hyperplonk/bn254 -> this package;
//   - backend/hyperplonk/internal/* -> ../internal/*.
//
// Paths of the form docs/hyperplonk/... in the comments of these packages
// refer to that fork, where the theory, the decisions and the
// zero-knowledge argument are recorded.
//
// Differences from the source:
//
//   - the curve dispatcher backend/hyperplonk/hyperplonk.go and its test are
//     omitted: only bn254 exists, and crypto/backend calls this package
//     directly;
//   - compare_test.go (a benchmark against backend/plonk and the fork's
//     backend/plonkfri) and internal/zkexp (test-only experiments for the
//     zero-knowledge design) are omitted;
//   - the circuit-suite tests run a local suite (../internal/testcircuits)
//     instead of gnark's internal/backend/circuits, which is not importable
//     from here;
//   - errors are built with the fabric-smart-client errors package, as
//     required by the Panurus coding conventions; sentinel errors are
//     unchanged and still match with errors.Is;
//   - lint fixes, none of which changes the transcript or the proofs: a dead
//     store in whir.OpenBatchWithMask and the unused whir.addEq are removed;
//     the writer range-checks lengths before encoding them in 32 bits;
//     fft.BitReverse is replaced by utils.BitReverse; bounded integer
//     conversions are annotated; test helpers, error checks and style;
//   - verifier speed-ups, also made in the fork, that change neither the
//     transcript nor the proofs: cbip.VerifyRounds updates the running claim
//     in place, the verifier combines affine maps with cbip.Combination
//     instead of allocating per term, and whir caches the subgroup
//     generators and their inverses so foldLeaf needs no field inversion.
//
// # Security status
//
// This is research code that has NOT been externally reviewed. Part of the
// zero-knowledge argument is our own and unreviewed
// (docs/hyperplonk/ZK-SECURITY.md in the fork). Treat the proof system as
// experimental.
package hyperplonk

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/witness"
	cs "github.com/consensys/gnark/constraint/bn254"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

// Fixed parameters (docs/hyperplonk/PLAN.md, D1, D7).
const (
	logInvRate   = 3   // ρ = 1/8
	folding      = 4   // k
	securityBits = 128 // every round-by-round error ≤ 2^−128
)

// Regime selects the proximity regime of WHIR (decision D2).
type Regime = whir.Regime

const (
	// UniqueDecoding rests on results proven in the WHIR paper. Default.
	UniqueDecoding = whir.UniqueDecoding
	// Johnson gives smaller proofs and rests in addition on ePrint 2025/2110
	// and 2025/2051 (preprints, proofs not checked by us).
	Johnson = whir.Johnson
)

// The committed polynomials, in commitment order.
const (
	polyQ = iota
	polyC
	polyS
	polyW
	nbPolys
)

// ErrCommitmentsUnsupported is returned by Setup for circuits using api.Commit.
var ErrCommitmentsUnsupported = piop.ErrCommitmentsUnsupported

var (
	ErrInvalidProof = errors.New("hyperplonk: malformed proof")
	ErrTooLarge     = errors.New("hyperplonk: circuit too large")
	ErrEvaluation   = errors.New("hyperplonk: a value used by the PIOP differs from the opened value")
	ErrConstraint   = errors.New("hyperplonk: the committed pad does not satisfy the verifier's constraints")
)

// VerifyingKey is what the verifier needs: sizes, the commitment to the
// preprocessed polynomials, and a digest binding all of it.
type VerifyingKey struct {
	NumVars  int // μ: the circuit has 2^μ rows
	NbPublic int
	Regime   Regime
	Circuit  [sha256.Size]byte // hash of the preprocessed tables
	Root     whir.Digest       // commitment to Q and S
	Digest   [sha256.Size]byte // binds all fields above; derived, not serialized
}

// NbPublicWitness returns the number of public inputs the verifier expects.
func (vk *VerifyingKey) NbPublicWitness() int { return vk.NbPublic }

// VerifyingKey returns the verifying key that belongs to the proving key.
func (pk *ProvingKey) VerifyingKey() any { return pk.Vk }

// ProvingKey holds the preprocessed polynomials and their commitment.
type ProvingKey struct {
	Vk        *VerifyingKey
	index     *piop.Index
	committed *whir.Committed
}

// Proof is the PIOP transcript, the value of every committed polynomial at
// every evaluation point, and one batched opening proof.
type Proof struct {
	PIOP    *piop.Proof
	Values  [][]fr.Element // [polynomial][point]
	Opening *whir.Proof
}

// params returns the WHIR parameters: all polynomials have μ+2 variables.
func (vk *VerifyingKey) params() (whir.Params, error) {
	p, err := whir.NewParams(vk.NumVars+2, logInvRate, folding, securityBits, vk.Regime)
	if err != nil {
		return p, ErrTooLarge
	}

	return p, nil
}

// digest binds the circuit, the parameters and the commitment. It is the
// first thing absorbed into the transcript.
func (vk *VerifyingKey) digest() [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("gnark/hyperplonk/bn254/vk/v7"))
	var hdr [48]byte
	for i, v := range []int{vk.NumVars, vk.NbPublic, int(vk.Regime), logInvRate, folding, securityBits} {
		binary.BigEndian.PutUint64(hdr[8*i:], uint64(v)) //nolint:gosec // non-negative and bounded by the circuit size
	}
	h.Write(hdr[:])
	h.Write(vk.Circuit[:])
	h.Write(vk.Root[:])
	var d [sha256.Size]byte
	h.Sum(d[:0])

	return d
}

// index is the statement as the PIOP verifier sees it.
func (vk *VerifyingKey) index() *piop.Index {
	return &piop.Index{NumVars: vk.NumVars, NbPublic: vk.NbPublic, Digest: vk.Digest}
}

// Blinding of W (zero-knowledge encoding: ePrint 2026/391, Prop. 3.19;
// docs/hyperplonk/ZK-SECURITY.md, step 3a). Column 3 of w is not constrained
// by the circuit. Its rows hold the pad (p values) and uniform values. The
// pad rows are chosen so that, given the pad and the three wire columns, the
// coefficients 3n+p … 4n−1 of the codeword polynomial of W are independent
// and uniform. The codeword is then uniform on any n − p positions.
//
// minRows is the least number of rows n for which n − p exceeds what an
// opening reveals of W through the blinded coefficients: the leaves opened in
// the first iteration and blindingSlack further values.
func minRows(regime Regime) (int, error) {
	for mu := 1; mu <= 20; mu++ {
		p, err := whir.NewParams(mu+2, logInvRate, folding, securityBits, regime)
		if err != nil {
			return 0, err
		}
		if 1<<mu >= piop.PadSize(mu)+p.Rounds[0].Queries<<p.Rounds[0].Fold+blindingSlack {
			return 1 << mu, nil
		}
	}

	return 0, ErrTooLarge
}

// blindingSlack bounds the number of values revealed through the blinded
// coefficients besides the opened leaves: the two out-of-domain values and
// the values of W at the points (r, 1, 1) and q (4 in all).
const blindingSlack = 16

// rotate returns the table of P'(X, Y) = P(Y, X) for a table of 4n entries
// whose first two variables are Y: entry j·n + i moves to 4·i + j.
func rotate(t polynomial.MultiLin) polynomial.MultiLin {
	n := len(t) / 4
	out := make(polynomial.MultiLin, len(t))
	for j := range 4 {
		for i := range n {
			out[4*i+j] = t[j*n+i]
		}
	}

	return out
}

// rotatePoint maps a point (y₁, y₂, x) of the PIOP to the point (x, y₁, y₂)
// of the committed polynomial.
func rotatePoint(p []fr.Element) []fr.Element {
	out := make([]fr.Element, 0, len(p))
	out = append(out, p[2:]...)

	return append(out, p[0], p[1])
}

// Setup preprocesses the circuit. There is no trusted setup: everything is
// derived from the circuit, and the verifying key can be recomputed by anyone.
func Setup(spr *cs.SparseR1CS, regime Regime) (*ProvingKey, *VerifyingKey, error) {
	rows, err := minRows(regime)
	if err != nil {
		return nil, nil, err
	}
	idx, err := piop.NewIndex(spr, rows)
	if err != nil {
		return nil, nil, err
	}
	vk := &VerifyingKey{NumVars: idx.NumVars, NbPublic: idx.NbPublic, Regime: regime, Circuit: idx.Digest}
	pk := &ProvingKey{Vk: vk, index: idx}
	if err := pk.commit(); err != nil {
		return nil, nil, err
	}
	vk.Root = pk.committed.Root
	vk.Digest = vk.digest()
	idx.Digest = vk.Digest // the PIOP binds the full verifying key

	return pk, vk, nil
}

// commit builds and commits to the polynomials Q and S of the index.
func (pk *ProvingKey) commit() error {
	idx := pk.index
	params, err := pk.Vk.params()
	if err != nil {
		return err
	}
	// Q: selector j is column j; C: the constant selector in column 0
	n := 1 << idx.NumVars
	q := make(polynomial.MultiLin, 4*n)
	qc := make(polynomial.MultiLin, 4*n)
	for i := range n {
		q[4*i], q[4*i+1], q[4*i+2], q[4*i+3] = idx.QL[i], idx.QR[i], idx.QM[i], idx.QO[i]
		qc[4*i] = idx.QC[i]
	}
	pk.committed, err = whir.Commit(params, q, qc, rotate(idx.Sigma))

	return err
}

// statement turns what the PIOP verifier is left with into the input of the
// batched opening: a list of linear forms on tables of 2^(μ+2) entries.
//
//   - Each evaluation claim becomes the form "value at a point" (distinct
//     points only), and refs says which polynomial must have which value
//     there.
//   - The linear constraints on the pad are merged into one with powers of
//     the challenge rho: Σ_i ρ^i·L_i(t) = 0. If some L_i(t) ≠ 0 this holds
//     for at most (number of constraints − 1) values of ρ. The pad sits in
//     the fourth column of w, so the merged constraint is a form on W whose
//     value must be minus its constant term.
//
// Prover and verifier both use this function.
type claimRef struct {
	poly, form int
	value      fr.Element
}

func statement(claims []piop.Claim, linear []cbip.Affine, rho fr.Element, numVars int) ([]whir.Form, []claimRef, error) {
	m := numVars + 2
	var zero fr.Element
	bit := func(b int) fr.Element {
		var e fr.Element
		e.SetUint64(uint64(b)) //nolint:gosec // non-negative and bounded by the circuit size

		return e
	}
	var points [][]fr.Element
	refs := make([]claimRef, 0, len(claims)+1)
	for _, c := range claims {
		var poly int
		var pt []fr.Element
		switch {
		case c.Oracle <= piop.OracleQC: // selector j: Q(⟨j⟩, r)
			j := int(c.Oracle)
			poly, pt = polyQ, append(append([]fr.Element(nil), c.Point...), bit(j>>1), bit(j&1))
			if c.Oracle == piop.OracleQC {
				poly, pt = polyC, append(append([]fr.Element(nil), c.Point...), zero, zero)
			}
		case c.Oracle == piop.OracleSigma:
			poly, pt = polyS, c.Point
		case c.Oracle == piop.OracleW:
			poly, pt = polyW, c.Point
		default:
			return nil, nil, ErrInvalidProof
		}
		switch {
		case c.OOD:
			pt = whir.Pow(c.Z, m)
		case len(pt) != m:
			return nil, nil, ErrInvalidProof
		case c.Oracle > piop.OracleQC:
			pt = rotatePoint(pt) // s_σ and w: the PIOP has the column first
		}
		// reuse the point if it is already in the list
		k := 0
	search:
		for ; k < len(points); k++ {
			for i := range pt {
				if !points[k][i].Equal(&pt[i]) {
					continue search
				}
			}

			break
		}
		if k == len(points) {
			points = append(points, pt)
		}
		refs = append(refs, claimRef{poly, k, c.Value})
	}
	forms := whir.Points(points)

	// the merged pad constraint
	if len(linear) == 0 {
		return nil, nil, ErrInvalidProof
	}
	size := len(linear[0].T)
	merged := cbip.Constant(fr.Element{}, size)
	var pow fr.Element
	pow.SetOne()
	for _, l := range linear {
		merged = merged.Add(l.Scale(pow))
		pow.Mul(&pow, &rho)
	}
	// pad coordinate j sits in row rows[j] of column 3, entry 4·row + 3 of W
	rows := piop.PadRows(numVars)
	if len(rows) != size {
		return nil, nil, ErrInvalidProof
	}
	var padForm whir.Form
	for j := range merged.T {
		if !merged.T[j].IsZero() {
			padForm = append(padForm, whir.Term{Coef: merged.T[j], Index: 4*rows[j] + 3, AtIndex: true})
		}
	}
	if len(padForm) == 0 {
		return nil, nil, ErrInvalidProof
	}
	var want fr.Element
	want.Neg(&merged.C)
	refs = append(refs, claimRef{polyW, len(forms), want})

	return append(forms, padForm), refs, nil
}

// Prove generates a proof.
func Prove(spr *cs.SparseR1CS, pk *ProvingKey, fullWitness witness.Witness, opts ...backend.ProverOption) (*Proof, error) {
	opt, err := backend.NewProverConfig(opts...)
	if err != nil {
		return nil, err
	}
	sol, err := spr.Solve(fullWitness, opt.SolverOpts...)
	if err != nil {
		return nil, err
	}
	solution := sol.(*cs.SparseR1CSSolution)
	full, ok := fullWitness.Vector().(fr.Vector)
	if !ok || len(full) < pk.Vk.NbPublic {
		return nil, piop.ErrPublicInputs
	}
	wires, err := pk.index.Wires(solution.L, solution.R, solution.O)
	if err != nil {
		return nil, err
	}

	return proveWires(pk, full[:pk.Vk.NbPublic], wires)
}

// proveWires proves for given wire columns, valid or not (used by tests).
func proveWires(pk *ProvingKey, public []fr.Element, wires [4][]fr.Element) (*Proof, error) {
	params, err := pk.Vk.params()
	if err != nil {
		return nil, err
	}
	m := params.NumVars
	committed := []*whir.Committed{pk.committed}
	var commitErr error
	// the mask of the opening is independent of everything else: sample it
	// now and commit to it while the PIOP runs (the commitment draws no
	// randomness, so the prover's random stream is read by one goroutine)
	seed, err := whir.SampleMask(params)
	if err != nil {
		return nil, err
	}
	type maskResult struct {
		c   *whir.Committed
		err error
	}
	maskCh := make(chan maskResult, 1)
	go func() {
		c, err := seed.Commit(params)
		maskCh <- maskResult{c, err}
	}()
	// the PIOP commits to w (μ+2 variables, column first); it is committed
	// with the column last, at its natural size, with salted leaves
	commit := func(t polynomial.MultiLin) piop.Commitment {
		t = rotate(t)
		c, err := whir.CommitSalted(params, t)
		if err != nil {
			commitErr = err

			return piop.Commitment{OOD: func(fr.Element) fr.Element { return fr.Element{} }}
		}
		committed = append(committed, c)

		return piop.Commitment{
			Bytes: c.Root[:],
			OOD:   func(z fr.Element) fr.Element { return t.Evaluate(whir.Pow(z, m), nil) },
		}
	}
	p, _, tr, err := piop.ProveWires(pk.index, public, wires, commit)
	if commitErr != nil {
		return nil, commitErr
	}
	if err != nil {
		return nil, err
	}
	// The prover derives the claims and constraints as the verifier will: by
	// running the PIOP verifier on its own messages.
	claims, linear, _, err := piop.Verify(pk.Vk.index(), public, p)
	if err != nil {
		return nil, err
	}
	forms, _, err := statement(claims, linear, tr.Challenge("constraints"), pk.Vk.NumVars)
	if err != nil {
		return nil, err
	}
	proof := &Proof{PIOP: p, Values: whir.Evaluations(committed, forms)}
	mask := <-maskCh
	if mask.err != nil {
		return nil, mask.err
	}
	if proof.Opening, err = whir.OpenBatchWithMask(tr, params, committed, forms, proof.Values, mask.c); err != nil {
		return nil, err
	}

	return proof, nil
}

// Verify checks a proof against the public inputs.
func Verify(proof *Proof, vk *VerifyingKey, public fr.Vector) error {
	if proof == nil || proof.PIOP == nil || proof.Opening == nil || len(proof.PIOP.WCommit) != sha256.Size {
		return ErrInvalidProof
	}
	params, err := vk.params()
	if err != nil {
		return err
	}
	claims, linear, tr, err := piop.Verify(vk.index(), public, proof.PIOP)
	if err != nil {
		return err
	}
	forms, refs, err := statement(claims, linear, tr.Challenge("constraints"), vk.NumVars)
	if err != nil {
		return err
	}
	if len(proof.Values) != nbPolys {
		return ErrInvalidProof
	}
	for _, row := range proof.Values {
		if len(row) != len(forms) {
			return ErrInvalidProof
		}
	}
	// every value the PIOP used must be the opened value of its polynomial
	// at its point (Construction 7.4, decision phase, items 1 and 3), and
	// the merged constraint must hold for the committed pad
	for i, r := range refs {
		if !proof.Values[r.poly][r.form].Equal(&r.value) {
			if i == len(refs)-1 {
				return ErrConstraint
			}

			return ErrEvaluation
		}
	}
	roots := make([]whir.Digest, 2)
	roots[0] = vk.Root
	copy(roots[1][:], proof.PIOP.WCommit)

	return whir.VerifyBatch(tr, params, roots, []int{3, 1}, []bool{false, true}, forms, proof.Values, proof.Opening)
}
