/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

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
	"runtime"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/witness"
	cs "github.com/consensys/gnark/constraint/bn254"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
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

// maxCachedRoots caps the number of distinct VerifyingKey roots whose verified
// Merkle nodes are cached across Verify calls, bounding total memory even if
// callers (such as fuzzers) pass arbitrary synthetic keys. Oldest entries are
// evicted FIFO so synthetic keys cannot permanently exhaust the cache.
const maxCachedRoots = 16

var rootCacheStore = struct {
	mu      sync.RWMutex
	entries map[whir.Digest]*whir.RootCache
	order   []whir.Digest
}{
	entries: make(map[whir.Digest]*whir.RootCache, maxCachedRoots),
}

func (vk *VerifyingKey) getRootCache(params whir.Params) *whir.RootCache {
	rootCacheStore.mu.RLock()
	rc := rootCacheStore.entries[vk.Root]
	rootCacheStore.mu.RUnlock()
	if rc != nil {
		return rc
	}

	rootCacheStore.mu.Lock()
	defer rootCacheStore.mu.Unlock()
	if rc = rootCacheStore.entries[vk.Root]; rc != nil {
		return rc
	}
	if len(rootCacheStore.order) >= maxCachedRoots {
		oldest := rootCacheStore.order[0]
		copy(rootCacheStore.order, rootCacheStore.order[1:])
		rootCacheStore.order = rootCacheStore.order[:len(rootCacheStore.order)-1]
		delete(rootCacheStore.entries, oldest)
	}
	rc = whir.NewRootCache(vk.Root, params.Rounds[0].Leaves())
	rootCacheStore.entries[vk.Root] = rc
	rootCacheStore.order = append(rootCacheStore.order, vk.Root)

	return rc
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

// Release returns pooled backing buffers owned by the proof. Call only after
// the proof will no longer be read (for example after serializing it).
func (p *Proof) Release() {
	if p != nil && p.Opening != nil {
		p.Opening.Release()
	}
}

// cachedParams caches WHIR parameters for valid (regime, numVars) pairs so
// Verify does not recompute NewParams/Check on every call.
var cachedParams = func() [2][MaxLogSize + 3]struct {
	p  whir.Params
	ok bool
} {
	var table [2][MaxLogSize + 3]struct {
		p  whir.Params
		ok bool
	}
	for reg := range 2 {
		for m := range len(table[reg]) {
			if p, err := whir.NewParams(m, logInvRate, folding, securityBits, Regime(reg)); err == nil {
				table[reg][m].p = p
				table[reg][m].ok = true
			}
		}
	}

	return table
}()

// params returns the WHIR parameters: all polynomials have μ+2 variables.
func (vk *VerifyingKey) params() (whir.Params, error) {
	m := vk.NumVars + 2
	if (vk.Regime == UniqueDecoding || vk.Regime == Johnson) && m >= 0 && m < len(cachedParams[vk.Regime]) {
		if entry := cachedParams[vk.Regime][m]; entry.ok {
			return entry.p, nil
		}
	}
	p, err := whir.NewParams(m, logInvRate, folding, securityBits, vk.Regime)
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
//
//lint:ignore U1000 used by tests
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

// rotatePooled is rotate backed by whir's fr slice pool (released via ReleaseWithTables).
func rotatePooled(t polynomial.MultiLin) polynomial.MultiLin {
	n := len(t) / 4
	out := polynomial.MultiLin(whir.GetFrSlice(len(t), false))
	t0, t1, t2, t3 := t[0:n], t[n:2*n], t[2*n:3*n], t[3*n:4*n]
	for i := range n {
		base := 4 * i
		out[base] = t0[i]
		out[base+1] = t1[i]
		out[base+2] = t2[i]
		out[base+3] = t3[i]
	}

	return out
}

// rotatePoint maps a point (y₁, y₂, x) of the PIOP to the point (x, y₁, y₂)
// of the committed polynomial.
//
//lint:ignore U1000 used by tests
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

type verifyScratch struct {
	piopSc    piop.VerifierScratch
	idx       piop.Index
	points    [][]fr.Element
	ptArena   []fr.Element
	refs      []claimRef
	mergedT   []fr.Element
	padForm   whir.Form
	forms     []whir.Form
	formTerms []whir.Term
}

var verifyScratchPool = sync.Pool{
	New: func() any { return &verifyScratch{} },
}

//lint:ignore U1000 used by tests
func statement(claims []piop.Claim, linear []cbip.Affine, rho fr.Element, numVars int) ([]whir.Form, []claimRef, error) {
	return statementWithScratch(nil, claims, linear, rho, numVars)
}

func statementWithScratch(sc *verifyScratch, claims []piop.Claim, linear []cbip.Affine, rho fr.Element, numVars int) ([]whir.Form, []claimRef, error) {
	m := numVars + 2
	var zero, one fr.Element
	one.SetOne()
	bit := func(b int) fr.Element {
		if b != 0 {
			return one
		}

		return zero
	}
	var points [][]fr.Element
	var ptArena []fr.Element
	var refs []claimRef
	if sc != nil {
		if cap(sc.points) < len(claims) {
			sc.points = make([][]fr.Element, 0, len(claims))
		}
		points = sc.points[:0]
		if cap(sc.ptArena) < len(claims)*m {
			sc.ptArena = make([]fr.Element, 0, len(claims)*m)
		}
		ptArena = sc.ptArena[:0]
		if cap(sc.refs) < len(claims)+1 {
			sc.refs = make([]claimRef, 0, len(claims)+1)
		}
		refs = sc.refs[:0]
	} else {
		points = make([][]fr.Element, 0, len(claims))
		ptArena = make([]fr.Element, 0, len(claims)*m)
		refs = make([]claimRef, 0, len(claims)+1)
	}
	for _, c := range claims {
		var poly int
		switch {
		case c.Oracle <= piop.OracleQC:
			poly = polyQ
			if c.Oracle == piop.OracleQC {
				poly = polyC
			}
		case c.Oracle == piop.OracleSigma:
			poly = polyS
		case c.Oracle == piop.OracleW:
			poly = polyW
		default:
			return nil, nil, ErrInvalidProof
		}
		start := len(ptArena)
		var pt []fr.Element
		switch {
		case c.OOD:
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			z := c.Z
			for i := range pt {
				pt[i] = z
				z.Square(&z)
			}
		case c.Oracle <= piop.OracleQC:
			if len(c.Point) != numVars {
				return nil, nil, ErrInvalidProof
			}
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			copy(pt, c.Point)
			if c.Oracle == piop.OracleQC {
				pt[numVars] = zero
				pt[numVars+1] = zero
			} else {
				j := int(c.Oracle)
				pt[numVars] = bit(j >> 1)
				pt[numVars+1] = bit(j & 1)
			}
		default:
			if len(c.Point) != m {
				return nil, nil, ErrInvalidProof
			}
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			copy(pt, c.Point[2:])
			pt[numVars] = c.Point[0]
			pt[numVars+1] = c.Point[1]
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
		} else {
			ptArena = ptArena[:start]
		}
		refs = append(refs, claimRef{poly, k, c.Value})
	}

	var forms []whir.Form
	if sc != nil {
		if cap(sc.forms) < len(points)+1 {
			sc.forms = make([]whir.Form, len(points)+1)
		}
		forms = sc.forms[:len(points)]
		if cap(sc.formTerms) < len(points) {
			sc.formTerms = make([]whir.Term, len(points))
		}
		ft := sc.formTerms[:len(points)]
		for i, p := range points {
			ft[i] = whir.Term{Coef: one, Point: p}
			forms[i] = ft[i : i+1 : i+1]
		}
	} else {
		forms = whir.Points(points)
	}

	// the merged pad constraint
	if len(linear) == 0 {
		return nil, nil, ErrInvalidProof
	}
	size := linear[0].Size()
	var mergedT []fr.Element
	if sc != nil {
		if cap(sc.mergedT) < size {
			sc.mergedT = make([]fr.Element, size)
		}
		mergedT = sc.mergedT[:size]
		clear(mergedT)
	} else {
		mergedT = make([]fr.Element, size)
	}
	var mergedC, pow, tmp fr.Element
	pow.SetOne()
	for _, l := range linear {
		tmp.Mul(&l.C, &pow)
		mergedC.Add(&mergedC, &tmp)
		for _, tm := range l.Terms() {
			tmp.Mul(&tm.Coef, &pow)
			mergedT[tm.Idx].Add(&mergedT[tm.Idx], &tmp)
		}
		pow.Mul(&pow, &rho)
	}
	// pad coordinate j sits in row PadRow(numVars, j) of column 3, entry 4·row + 3 of W
	if piop.PadSize(numVars) != size {
		return nil, nil, ErrInvalidProof
	}
	var padForm whir.Form
	if sc != nil {
		if cap(sc.padForm) < size {
			sc.padForm = make(whir.Form, 0, size)
		}
		padForm = sc.padForm[:0]
	} else {
		padForm = make(whir.Form, 0, size)
	}
	for j := range mergedT {
		if !mergedT[j].IsZero() {
			padForm = append(padForm, whir.Term{Coef: mergedT[j], Index: 4*piop.PadRow(numVars, j) + 3, AtIndex: true})
		}
	}
	if len(padForm) == 0 {
		return nil, nil, ErrInvalidProof
	}
	var want fr.Element
	want.Neg(&mergedC)
	refs = append(refs, claimRef{polyW, len(forms), want})
	forms = append(forms, padForm)
	if sc != nil {
		sc.points = points
		sc.ptArena = ptArena
		sc.refs = refs
		sc.padForm = padForm
		sc.forms = forms
	}

	return forms, refs, nil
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
	n := 1 << pk.Vk.NumVars
	wSlab := whir.GetFrSlice(4*n, false)
	defer whir.PutFrSlice(wSlab)
	if _, err := pk.index.WiresInto(wSlab, solution.L, solution.R, solution.O); err != nil {
		return nil, err
	}

	return proveWiresSlab(pk, full[:pk.Vk.NbPublic], polynomial.MultiLin(wSlab))
}

// proveSem bounds the number of concurrent proveWires executions to
// GOMAXPROCS so heavily concurrent callers (e.g. multiple transfer workers
// spawning spend+output proofs simultaneously) keep all cores saturated
// without multiplying live prover memory and thrashing L2/L3 caches.
var proveSem = make(chan struct{}, max(1, runtime.GOMAXPROCS(0)))

// proveWires proves for given wire columns, valid or not (used by tests).
//
//lint:ignore U1000 used by tests
func proveWires(pk *ProvingKey, public []fr.Element, wires [4][]fr.Element) (*Proof, error) {
	n := 1 << pk.Vk.NumVars
	for _, col := range wires {
		if len(col) != n {
			return nil, errors.Errorf("hyperplonk: wire columns must have %d entries", n)
		}
	}
	wSlab := whir.GetFrSlice(4*n, false)
	defer whir.PutFrSlice(wSlab)
	for c, col := range wires {
		copy(wSlab[c*n:], col)
	}

	return proveWiresSlab(pk, public, polynomial.MultiLin(wSlab))
}

func proveWiresSlab(pk *ProvingKey, public []fr.Element, wSlab polynomial.MultiLin) (*Proof, error) {
	proveSem <- struct{}{}
	defer func() { <-proveSem }()
	par.Enter()
	defer par.Leave()

	params, err := pk.Vk.params()
	if err != nil {
		return nil, err
	}
	m := params.NumVars
	committed := []*whir.Committed{pk.committed}
	var commitErr error
	// the mask of the opening is independent of everything else: sample it
	// now and commit to it while the PIOP runs when spare cores are available
	// (the commitment draws no randomness, so the prover's random stream is
	// read by one goroutine)
	seed, err := whir.SampleMask(params)
	if err != nil {
		return nil, err
	}
	type maskResult struct {
		c   *whir.Committed
		err error
	}
	var maskCh chan maskResult
	if par.Claim(1) > 0 {
		maskCh = make(chan maskResult, 1)
		go func() {
			defer par.Release(1)
			c, err := seed.Commit(params)
			maskCh <- maskResult{c, err}
		}()
	}
	var mask maskResult
	maskJoined := false
	defer func() {
		if maskCh != nil && !maskJoined {
			mask = <-maskCh
			maskJoined = true
		}
		if mask.c != nil {
			mask.c.ReleaseWithTables()
		} else if !maskJoined {
			seed.Release(params)
		}
	}()
	var wCommitted *whir.Committed
	defer func() {
		if wCommitted != nil {
			wCommitted.ReleaseWithTables()
		}
	}()
	// the PIOP commits to w (μ+2 variables, column first); it is committed
	// with the column last, at its natural size, with salted leaves
	commit := func(t polynomial.MultiLin) piop.Commitment {
		t = rotatePooled(t)
		c, err := whir.CommitSalted(params, t)
		if err != nil {
			whir.PutFrSlice(t)
			commitErr = err

			return piop.Commitment{OOD: func(fr.Element) fr.Element { return fr.Element{} }}
		}
		wCommitted = c
		committed = append(committed, c)

		return piop.Commitment{
			Bytes: c.Root[:],
			OOD:   func(z fr.Element) fr.Element { return whir.EvalMultiLin(t, whir.Pow(z, m)) },
		}
	}
	p, tr, err := piop.ProveWiresInPlace(pk.index, public, wSlab, commit)
	if commitErr != nil {
		return nil, commitErr
	}
	if err != nil {
		return nil, err
	}
	// The prover derives the claims and constraints as the verifier will: by
	// running the PIOP verifier on its own messages.
	sc := verifyScratchPool.Get().(*verifyScratch)
	defer verifyScratchPool.Put(sc)
	sc.idx = piop.Index{NumVars: pk.Vk.NumVars, NbPublic: pk.Vk.NbPublic, Digest: pk.Vk.Digest}
	claims, linear, _, err := piop.VerifyWithScratch(&sc.piopSc, &sc.idx, public, p)
	if err != nil {
		return nil, err
	}
	forms, refs, err := statementWithScratch(sc, claims, linear, tr.Challenge("constraints"), pk.Vk.NumVars)
	if err != nil {
		return nil, err
	}
	known := make([]whir.KnownEval, len(refs))
	for i, r := range refs {
		known[i] = whir.KnownEval{Poly: r.poly, Form: r.form, Value: r.value}
	}
	values, maskValues := whir.EvaluationsWithMask(committed, seed.Table(), forms, known, uint64(1)<<polyC)
	proof := &Proof{PIOP: p, Values: values}
	if maskCh != nil {
		mask = <-maskCh
		maskJoined = true
	} else {
		mask.c, mask.err = seed.Commit(params)
		maskJoined = true
	}
	if mask.err != nil {
		return nil, mask.err
	}
	if proof.Opening, err = whir.OpenBatchWithMaskAndValues(tr, params, committed, forms, proof.Values, maskValues, mask.c, uint64(1)<<polyC); err != nil {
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
	sc := verifyScratchPool.Get().(*verifyScratch)
	defer verifyScratchPool.Put(sc)

	sc.idx = piop.Index{NumVars: vk.NumVars, NbPublic: vk.NbPublic, Digest: vk.Digest}
	claims, linear, tr, err := piop.VerifyWithScratch(&sc.piopSc, &sc.idx, public, proof.PIOP)
	if err != nil {
		return err
	}
	forms, refs, err := statementWithScratch(sc, claims, linear, tr.Challenge("constraints"), vk.NumVars)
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
	var roots [2]whir.Digest
	roots[0] = vk.Root
	copy(roots[1][:], proof.PIOP.WCommit)
	nbPolysArr := [2]int{3, 1}
	saltedArr := [2]bool{false, true}

	return whir.VerifyBatchWithCache(tr, params, roots[:], nbPolysArr[:], saltedArr[:], forms, proof.Values, proof.Opening, vk.getRootCache(params))
}
