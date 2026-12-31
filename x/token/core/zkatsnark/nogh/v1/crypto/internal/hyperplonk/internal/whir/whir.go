/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package whir implements WHIR (ePrint 2024/1586, Construction 5.1) as a
// commitment scheme for multilinear polynomials over the bn254 scalar field:
// commit to a polynomial, then prove evaluation claims about it.
//
// A commitment is the Merkle root of the Reed–Solomon encoding of the
// polynomial. An opening proves that the committed word is δ-close to a
// codeword whose polynomial f̂ satisfies every claim f̂(z_c) = v_c. Each claim
// is the constraint Σ_b f̂(b)·eq(z_c, b) = v_c; several claims are combined
// with powers of a challenge (Construction 5.5, Thm 5.6).
//
// One iteration: k sumcheck rounds on Σ_b f̂(b)·W(b) = σ fix the first k
// variables to α; the prover commits to the encoding of f̂(α, ·) on a domain
// of half the size; the verifier asks for its value at one point outside the
// domain and checks, at t random points, that it agrees with the folding of
// the previous word (computed from 2^k values each). Those t+1 values become
// new constraints, added to W with powers of a challenge γ. After the last
// iteration the remaining polynomial is sent in clear.
//
// Soundness: round-by-round, Thm 5.2; parameters and every error term in
// params.go. What is implemented is the non-interactive version obtained by
// Merkle commitments and Fiat–Shamir; its security argument (BCS) is not
// yet written down for our transcript (docs/hyperplonk/THEORY.md §8).
//
// Batching (Construction 7.4, Thm 7.5). Several polynomials with the same
// number of variables are opened by one proof: the verifier draws γ and the
// protocol runs on the virtual word g = Σ_j γ^j·f_j. Every polynomial must be
// given a value at every point; the constraint for point z is
// ĝ(z) = Σ_j γ^j·f̂_j(z). A query to g at a position is answered by opening
// every f_j there. Polynomials committed together share one Merkle tree whose
// leaf holds the values of all of them.
//
// Zero knowledge (docs/hyperplonk/ZK-SECURITY.md, step 3b). The opening
// follows the masking protocol of Chiesa, Fenzi, Weissenberg (ePrint
// 2026/391, Construction 7.2, Thm 7.1): the prover commits to a uniformly
// random polynomial M of the same size and states its values on all forms;
// the verifier's batching challenge then makes the combination
// h = Σ γ^j·f_j + γ^s·M uniform. In that paper h is sent in clear and
// spot-checked against the committed words. Here h is not sent: the WHIR
// protocol runs on it. Every message of that protocol is a function of h and
// of the verifier's coins, so the verifier's view is a function of the view
// in Construction 7.2, and its simulator (Lemma 7.3) simulates this protocol
// too. What the first-iteration queries reveal of each committed word is
// t₀·2^k positions; a caller that needs secrecy must commit to words that
// are uniform on that many positions (zero-knowledge encoding, Prop. 3.19 of
// the same paper) and use salted leaves.
package whir

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

// Transcript is the Fiat–Shamir transcript as WHIR uses it.
type Transcript interface {
	sumcheck.Challenger
	Append(label string, data []byte)
}

// Term is one summand of a linear form: Coef·f̂(Point), or Coef·(table entry
// Index) when AtIndex is set, which is the same as a hypercube point but
// costs nothing to evaluate.
type Term struct {
	Coef    fr.Element
	Point   []fr.Element
	Index   int
	AtIndex bool
}

// Form is a linear form on the table of a polynomial: Σ over its terms. An
// evaluation at a point is the form with one term of coefficient 1. WHIR
// proves constraints Σ_b f̂(b)·W(b) = σ for any weight W (ePrint 2024/1586,
// Def. 4.5); a form is the weight Σ Coef·eq(Point, ·).
type Form []Term

// At returns the form "evaluation at point".
func At(point []fr.Element) Form {
	var one fr.Element
	one.SetOne()

	return Form{{Coef: one, Point: point}}
}

// Points turns evaluation points into forms.
func Points(points [][]fr.Element) []Form {
	out := make([]Form, len(points))
	for i, p := range points {
		out[i] = At(p)
	}

	return out
}

// value returns the form applied to a table.
func (f Form) value(t polynomial.MultiLin) fr.Element {
	var res, x fr.Element
	for _, tm := range f {
		if tm.AtIndex {
			x = t[tm.Index]
		} else {
			x = t.Evaluate(tm.Point, nil)
		}
		x.Mul(&x, &tm.Coef)
		res.Add(&res, &x)
	}

	return res
}

// boolSuffix2 checks if pt (len >= 2) has boolean last two coordinates (0 or 1),
// returning (col, true) where col = 2*pt[m-2] + pt[m-1] ∈ {0, 1, 2, 3}.
func boolSuffix2(pt []fr.Element) (int, bool) {
	m := len(pt)
	if m < 2 {
		return 0, false
	}
	var b0, b1 int
	if pt[m-2].IsZero() {
		b0 = 0
	} else if pt[m-2].IsOne() {
		b0 = 1
	} else {
		return 0, false
	}
	if pt[m-1].IsZero() {
		b1 = 0
	} else if pt[m-1].IsOne() {
		b1 = 1
	} else {
		return 0, false
	}

	return (b0 << 1) | b1, true
}

func samePoint(a, b []fr.Element) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(&b[i]) {
			return false
		}
	}

	return true
}

// addForms adds Σ_k scale[k]·(weight of forms[k]) to w.
func addForms(w polynomial.MultiLin, forms []Form, scale []fr.Element) {
	var pts [][]fr.Element
	var coefs []fr.Element
	// Group points with boolean 2-bit suffix sharing the same prefix r:
	// eq((r, b0, b1), 4*i + col) = eq(r, i) for col = 2*b0+b1, 0 otherwise.
	type suffixGroup struct {
		prefix []fr.Element
		cols   [4]fr.Element
	}
	var groups []suffixGroup
	var t fr.Element
	for k, form := range forms {
		for _, tm := range form {
			t.Mul(&scale[k], &tm.Coef) //nolint:gosec // len(scale) == len(forms), by every caller
			if tm.AtIndex {
				w[tm.Index].Add(&w[tm.Index], &t)
			} else if col, ok := boolSuffix2(tm.Point); ok && len(w) >= 4 {
				pref := tm.Point[:len(tm.Point)-2]
				gi := -1
				for i := range groups {
					if samePoint(groups[i].prefix, pref) {
						gi = i

						break
					}
				}
				if gi < 0 {
					groups = append(groups, suffixGroup{prefix: pref})
					gi = len(groups) - 1
				}
				groups[gi].cols[col].Add(&groups[gi].cols[col], &t)
			} else {
				pts, coefs = append(pts, tm.Point), append(coefs, t)
			}
		}
	}
	for _, g := range groups {
		n := len(w) / 4
		eq := polynomial.MultiLin(getPublicFrSlice(n, false))
		eq[0].SetOne()
		if len(g.prefix) > 0 {
			frvec.Eq(eq, g.prefix)
		}
		if n < 2*(1<<12) || par.Workers() <= 1 {
			for col := range 4 {
				if g.cols[col].IsZero() {
					continue
				}
				frvec.AddScaledStrided4(w, eq, &g.cols[col], col)
			}
		} else {
			par.Range(n, 1<<12, func(start, end int) {
				for col := range 4 {
					if g.cols[col].IsZero() {
						continue
					}
					frvec.AddScaledStrided4(w[4*start:4*end], eq[start:end], &g.cols[col], col)
				}
			})
		}
		putPublicFrSlice(eq)
	}
	if len(pts) > 0 {
		addEqs(w, pts, coefs)
	}
}

// Claim states f̂(Point) = Value for the committed polynomial f̂.
type Claim struct {
	Point []fr.Element
	Value fr.Element
}

// polyMeta records static sparsity bounds for public (unsalted) polynomials.
// Salted (witness/mask) commitments never inspect polynomial values and always
// use full-range dense metadata so prover control flow is witness-independent.
type polyMeta struct {
	colMask uint8 // bit c (0..3) is 1 iff some entry 4*i+c is non-zero
	nzStart int   // first 4-aligned index with a non-zero entry
	nzEnd   int   // one past the last 4-aligned block with a non-zero entry
}

func densePolyMeta(n int) polyMeta {
	return polyMeta{colMask: 0x0f, nzStart: 0, nzEnd: n}
}

func computePolyMeta(t polynomial.MultiLin) polyMeta {
	n := len(t)
	if n < 4 || n&3 != 0 {
		return densePolyMeta(n)
	}
	var colMask uint8
	nzStart := n
	nzEnd := 0
	for i := 0; i < n; i += 4 {
		rowNZ := false
		if !t[i].IsZero() {
			colMask |= 1
			rowNZ = true
		}
		if !t[i+1].IsZero() {
			colMask |= 2
			rowNZ = true
		}
		if !t[i+2].IsZero() {
			colMask |= 4
			rowNZ = true
		}
		if !t[i+3].IsZero() {
			colMask |= 8
			rowNZ = true
		}
		if rowNZ {
			if nzStart == n {
				nzStart = i
			}
			nzEnd = i + 4
		}
	}
	if nzStart == n {
		return polyMeta{}
	}

	return polyMeta{colMask: colMask, nzStart: nzStart, nzEnd: nzEnd}
}

// Committed is the prover's side of a commitment to one or more polynomials
// with the same number of variables, in one Merkle tree.
type Committed struct {
	Root       Digest
	tables     []polynomial.MultiLin
	meta       []polyMeta // static sparsity for unsalted commitments; dense for salted
	codewords  [][]fr.Element
	cwReleases []func() // optional per-codeword release (e.g. GPU zero-copy buffer)
	tree       *merkleTree
	saltBuf    []byte // SaltSize bytes per leaf (natural order, or bit-reversed when saltBitRev is true), or nil
	saltBitRev bool   // true when saltBuf is indexed by bit-reversed leaf index leafRev
	bitRev     bool   // true when codewords are stored in bit-reversed DIF order
	stdForm    bool   // true when codewords are stored in canonical standard (non-Montgomery) form
}

// leafSalt returns the 32-byte salt for natural leaf index i, or nil if unsalted.
func (c *Committed) leafSalt(i int) []byte {
	if c.saltBuf == nil {
		return nil
	}
	saltIdx := i
	if c.saltBitRev {
		saltIdx = bitRevIdx(i, len(c.tree.levels)-1)
	}

	return c.saltBuf[saltIdx*SaltSize : (saltIdx+1)*SaltSize]
}

// Release returns temporary prover buffers (codewords, Merkle tree slab, salt
// buffer) to the internal pools. Do not call on long-lived commitments such as
// a proving key's preprocessed commitment.
func (c *Committed) Release() {
	if c == nil {
		return
	}
	for i, cw := range c.codewords {
		if i < len(c.cwReleases) && c.cwReleases[i] != nil {
			c.cwReleases[i]()
			c.cwReleases[i] = nil
		} else {
			putFrSlice(cw)
		}
		c.codewords[i] = nil
	}
	c.codewords = nil
	c.cwReleases = nil
	if c.tree != nil && c.tree.slab != nil && len(c.tree.levels) > 0 {
		putDigestSlab(c.tree.slab, len(c.tree.levels[0]))
		c.tree = nil
	}
	if c.saltBuf != nil {
		putSaltBuf(c.saltBuf, len(c.saltBuf)/SaltSize)
		c.saltBuf = nil
	}
}

// ReleaseWithTables is Release and also returns the committed polynomial tables
// to the pool (for ephemeral polynomials like the opening mask).
func (c *Committed) ReleaseWithTables() {
	if c == nil {
		return
	}
	for i, t := range c.tables {
		putFrSlice(t)
		c.tables[i] = nil
	}
	c.tables = nil
	c.Release()
}

// NbPolys is the number of polynomials in the commitment.
func (c *Committed) NbPolys() int { return len(c.tables) }

// Query is the opening of one position of an oracle. The oracle of the first
// iteration is the virtual combination of all committed polynomials, so its
// opening has one leaf and one path per commitment; later oracles have one.
// The position is derived from the transcript by the verifier.
type Query struct {
	Leaves    [][]fr.Element
	RawLeaves [][]byte // optional zero-copy canonical BE wire bytes per tree (populated by ProofDecoder after < r validation)
	Paths     [][]Digest
	Salts     [][]byte // per commitment: the leaf's salt, or empty
	StdLeaves bool     // true when Leaves holds canonical standard-form (non-Montgomery) elements
}

func queryRawLeaf(q *Query, tree int) []byte {
	if tree < len(q.RawLeaves) {
		return q.RawLeaves[tree]
	}

	return nil
}

// RoundProof holds the messages of iteration i ≥ 1.
type RoundProof struct {
	Root         Digest         // commitment to f_i
	OOD          fr.Element     // f̂_i at the out-of-domain point
	Queries      []Query        // openings of f_{i−1}
	OctopusPaths [][]Digest     // optional deduplicated batched Merkle co-paths (one per tree); nil when per-query Paths are used
	Sumcheck     [][]fr.Element // k_i sumcheck rounds
}

type querySlab struct {
	queries       []Query
	leafSlices    [][]fr.Element
	pathSlices    [][]Digest
	saltSlices    [][]byte
	leavesFlat    []fr.Element
	pathsFlat     []Digest
	saltsFlat     []byte
	octopusSlices [][]Digest
	octopusIdx    []int
	octopusPos    []int
}

type proofArena struct {
	slabs []querySlab
}

var proofArenaPool = sync.Pool{
	New: func() any { return &proofArena{} },
}

// Proof is an opening proof.
type Proof struct {
	MaskRoot          Digest              // commitment to the mask polynomial M
	MaskValues        []fr.Element        // M on every form, then M at its own out-of-domain point
	MaskOOD           []fr.Element        // every committed polynomial at M's out-of-domain point
	Initial           [][]fr.Element      // k₀ sumcheck rounds
	Round0PoWNonce    uint64              // optional Round-0 PoW nonce (used when p.Rounds[0].PoWBits > 0)
	Rounds            []RoundProof        // iterations 1..M−1
	Final             polynomial.MultiLin // f̂_M on the hypercube
	FinalQueries      []Query             // openings of f_{M−1}
	FinalOctopusPaths [][]Digest          // optional deduplicated batched Merkle co-paths for FinalQueries
	BatchedStatement  bool                // true when WHIR statement was bound via single-absorb bindStatementV2 (versionV12/v13)
	OmitTree0         bool                // true when Round-0 tree 0 leaves and Octopus co-paths are omitted (versionV13, verifier supplies LocalTree0)
	arena             *proofArena         // pooled query backing memory, released via Release
}

// Release returns pooled query backing slices owned by this Proof. Call only
// after the Proof will no longer be read (for example after serializing it).
func (p *Proof) Release() {
	if p == nil || p.arena == nil {
		return
	}
	a := p.arena
	p.arena = nil
	for i := range p.Rounds {
		p.Rounds[i].Queries = nil
		p.Rounds[i].OctopusPaths = nil
	}
	p.FinalQueries = nil
	p.FinalOctopusPaths = nil
	for i := range a.slabs {
		clear(a.slabs[i].queries)
		clear(a.slabs[i].leafSlices)
		clear(a.slabs[i].pathSlices)
		clear(a.slabs[i].saltSlices)
		clear(a.slabs[i].octopusSlices)
	}
	putProofArena(a)
}

var (
	ErrProofShape = errors.New("whir: proof has the wrong shape")
	ErrMerkle     = errors.New("whir: Merkle path does not match the commitment")
	ErrPoW        = errors.New("whir: proof-of-work nonce does not meet difficulty")
	ErrFold       = errors.New("whir: final polynomial disagrees with the folded oracle")
	ErrConstraint = errors.New("whir: final polynomial does not satisfy the constraints")
)

// product is the sumcheck summand f̂(b)·W(b).
var product = sumcheck.Gate{
	Degree: 2,
	Eval: func(v []fr.Element) fr.Element {
		var r fr.Element
		r.Mul(&v[0], &v[1])

		return r
	},
	EvalRange: func(tables []polynomial.MultiLin, start, end, half, startT int, local []fr.Element) {
		f, w := tables[0], tables[1]
		if startT == 0 {
			frvec.ProductEvalRange0(f, w, start, end, half, local)

			return
		}
		var f2, w2, p fr.Element
		for b := start; b < end; b++ {
			bh := b + half
			p.Mul(&f[bh], &w[bh])
			local[0].Add(&local[0], &p)
			f2.Double(&f[bh]).Sub(&f2, &f[b])
			w2.Double(&w[bh]).Sub(&w2, &w[b])
			p.Mul(&f2, &w2)
			local[1].Add(&local[1], &p)
		}
	},
}

// Commit encodes the polynomials given by their hypercube tables and commits
// to all of them in one tree. Each table must have 2^p.NumVars entries.
//
// Leaf i holds, for each polynomial in turn, its 2^k values on the points of
// L whose 2^k-th power is ω^(i·2^k) (see leaves).
func Commit(p Params, tables ...polynomial.MultiLin) (*Committed, error) {
	return commit(p, false, nil, tables)
}

// CommitSalted is Commit with a random salt in every leaf: the commitment
// and the paths of opened leaves then reveal nothing about unopened leaves.
func CommitSalted(p Params, tables ...polynomial.MultiLin) (*Committed, error) {
	return commit(p, true, nil, tables)
}

// commit builds the commitment. saltBytes, if not nil, are the salts to use
// (SaltSize bytes per leaf); otherwise salts are drawn when salted is set.
func commit(p Params, salted bool, saltBytes []byte, tables []polynomial.MultiLin) (*Committed, error) {
	return commitMode(p, salted, saltBytes, tables, false)
}

func commitMode(p Params, salted bool, saltBytes []byte, tables []polynomial.MultiLin, serial bool) (*Committed, error) {
	if len(p.Rounds) == 0 {
		return nil, errors.New("whir: params has no rounds")
	}
	if len(tables) == 0 {
		return nil, errors.New("whir: nothing to commit")
	}
	r0 := p.Rounds[0]
	for _, t := range tables {
		if len(t) != 1<<p.NumVars {
			return nil, errors.Errorf("whir: table must have 2^%d entries", p.NumVars)
		}
	}
	meta := make([]polyMeta, len(tables))
	for i, t := range tables {
		if salted {
			meta[i] = densePolyMeta(len(t))
		} else {
			meta[i] = computePolyMeta(t)
		}
	}
	c := &Committed{tables: tables, meta: meta, codewords: make([][]fr.Element, 0, len(tables)), bitRev: true, stdForm: true}
	nbLeaves := r0.Leaves()
	if salted {
		buf := saltBytes
		if buf == nil {
			buf = getSaltBuf(nbLeaves)
			if err := rnd.Bytes(buf); err != nil {
				putSaltBuf(buf, nbLeaves)

				return nil, err
			}
		}
		if len(buf) != SaltSize*nbLeaves {
			return nil, errors.New("whir: wrong number of salt bytes")
		}
		c.saltBuf = buf
	}
	if len(tables) == 1 {
		slab := getDigestSlab(nbLeaves)
		level := slab[:nbLeaves:nbLeaves]
		var cw []fr.Element
		var rel func()
		treeBuilt := false
		if salted {
			if !serial {
				if gcw, grel, ok := gpuEncodeBitRevAndBuildTreeZeroCopy(tables[0], r0.LogDomain, r0.Fold, slab, c.saltBuf, true); ok {
					cw, rel, treeBuilt = gcw, grel, true
				}
			}
			if !treeBuilt {
				cw, rel, c.saltBitRev = encodeBitRevAndHashWithReleaseMode(tables[0], r0.LogDomain, r0.Fold, level, c.saltBuf, true, true, serial)
			}
		} else {
			// Unsalted commitments may be long-lived (e.g., proving key preprocessed
			// commitments) and never call Release(); keep their codewords in Go-managed
			// memory so off-heap GPU buffers are never retained indefinitely.
			cw = encodeBitRevAndHash(tables[0], r0.LogDomain, r0.Fold, level, c.saltBuf, true)
		}
		c.codewords = append(c.codewords, cw)
		if rel != nil {
			c.cwReleases = []func(){rel}
			runtime.AddCleanup(c, func(fn func()) { fn() }, rel)
		}
		if treeBuilt {
			c.tree = wrapPrebuiltMerkleSlab(slab, nbLeaves)
		} else {
			c.tree = buildMerkleLevelsFromSlabMode(slab, nbLeaves, serial)
		}
		c.Root = c.tree.root()

		return c, nil
	}
	for _, t := range tables {
		c.codewords = append(c.codewords, encodeBitRevStd(t, r0.LogDomain))
	}
	c.tree = newMerkleTreeFromBitRevCodewords(c.codewords, r0.Fold, c.saltBuf, true)
	c.Root = c.tree.root()

	return c, nil
}

// commitOne commits to a single table in a tree with leaves for folding k.
func commitOne(table polynomial.MultiLin, r Round) *Committed {
	nbLeaves := r.Leaves()
	slab := getDigestSlab(nbLeaves)
	level := slab[:nbLeaves:nbLeaves]
	var cw []fr.Element
	var rel func()
	treeBuilt := false
	if gcw, grel, ok := gpuEncodeBitRevAndBuildTreeZeroCopy(table, r.LogDomain, r.Fold, slab, nil, true); ok {
		cw, rel, treeBuilt = gcw, grel, true
	} else {
		cw, rel, _ = encodeBitRevAndHashWithRelease(table, r.LogDomain, r.Fold, level, nil, true, false)
	}
	c := &Committed{tables: []polynomial.MultiLin{table}, codewords: [][]fr.Element{cw}, bitRev: true, stdForm: true}
	if rel != nil {
		c.cwReleases = []func(){rel}
	}
	if treeBuilt {
		c.tree = wrapPrebuiltMerkleSlab(slab, nbLeaves)
	} else {
		c.tree = buildMerkleLevelsFromSlab(slab, nbLeaves)
	}
	c.Root = c.tree.root()

	return c
}

// leaf returns leaf i of the commitment's tree in Montgomery form.
//
//lint:ignore U1000 used by tests
func (c *Committed) leaf(k, i int) []fr.Element {
	nb := len(c.codewords[0]) >> k
	stride := 1 << k
	out := make([]fr.Element, 0, len(c.codewords)*stride)
	if c.bitRev {
		logNb := bits.TrailingZeros(uint(nb))
		base := bitRevIdx(i, logNb) << k
		for _, cw := range c.codewords {
			for j := range stride {
				out = append(out, cw[base+bitRevIdx(j, k)])
			}
		}
	} else {
		for _, cw := range c.codewords {
			for j := range stride {
				out = append(out, cw[i+j*nb])
			}
		}
	}
	if c.stdForm {
		for idx := range out {
			out[idx].Mul(&out[idx], &twoInvPowsStdToMont[0])
		}
	}

	return out
}

// KnownEval records a precomputed value of polynomial Poly on form Form so
// EvaluationsWithMask can skip recomputing it.
type KnownEval struct {
	Poly  int
	Form  int
	Value fr.Element
}

// Evaluations returns values[j][k] = forms[k] applied to polynomial j, for
// all committed polynomials j, in commitment order.
func Evaluations(cs []*Committed, forms []Form) [][]fr.Element {
	vals, _ := EvaluationsWithMask(cs, nil, forms, nil, 0)

	return vals
}

// FormWeights caches intermediate eq / weight tables computed during
// EvaluationsWithMaskAndWeights so OpenBatchWithMaskValuesAndWeights can
// combine them into the WHIR weight polynomial without recomputing frvec.Eq.
// Callers MUST call Release when done (or pass to OpenBatchWithMaskValuesAndWeights).
// eqFactored represents scale * eq(pt, ·) in 2D tensor-product form:
//
//	scale * eq(pt, h*nLo + l) = eqHi[h] * eqLo[l],
//
// where nLo = len(eqLo) = 1<<mLo. This replaces O(2^m) eqTable builds and
// multi-MiB DRAM writes/reads with O(2^mHi + 2^mLo) L1D-resident tables and
// pre-converts eqLo to AoSoA-8 radix-2^52 once across all blocks and tables.
type eqFactored struct {
	eqHi   []fr.Element // len = 1 << (len(pt) - mLo), scaled by scale
	eqLo   []fr.Element // len = 1 << mLo
	eqLo52 []uint64     // len = 5*len(eqLo) when frvec.HasPreconvEq52() && len(eqLo) >= 8
	mLo    int
}

func makeEqFactored(pt []fr.Element, scale fr.Element, mLo int) *eqFactored {
	mHi := len(pt) - mLo
	nHi := 1 << mHi
	nLo := 1 << mLo
	backing := make([]fr.Element, nHi+nLo)
	eqHi := backing[:nHi]
	eqLo := backing[nHi:]
	eqHi[0] = scale
	frvec.Eq(eqHi, pt[:mHi])
	eqLo[0].SetOne()
	frvec.Eq(eqLo, pt[mHi:])
	var eqLo52 []uint64
	if frvec.HasPreconvEq52() && nLo >= 8 {
		eqLo52 = make([]uint64, 5*nLo)
		frvec.ToSOA52(eqLo52, eqLo)
	}

	return &eqFactored{
		eqHi:   eqHi,
		eqLo:   eqLo,
		eqLo52: eqLo52,
		mLo:    mLo,
	}
}

type FormWeights struct {
	groups     []cachedPrefGroup
	dense      []cachedDenseForm
	indexForms []int
}

type cachedPrefGroup struct {
	eq     []fr.Element
	eqF    *eqFactored
	rowLen int
	rowOff int
	items  []cachedColItem
}

type cachedColItem struct {
	formIdx  int
	col      int
	coef     fr.Element
	extraIdx []Term
}

type cachedDenseForm struct {
	formIdx int
	w       []fr.Element
	eqF     *eqFactored
}

// Release returns all pooled weight slices held by fw. Safe to call multiple times.
func (fw *FormWeights) Release() {
	if fw == nil {
		return
	}
	for i := range fw.groups {
		if fw.groups[i].eq != nil {
			putPublicFrSlice(fw.groups[i].eq)
			fw.groups[i].eq = nil
		}
		fw.groups[i].eqF = nil
	}
	fw.groups = nil
	for i := range fw.dense {
		if fw.dense[i].w != nil {
			putPublicFrSlice(fw.dense[i].w)
			fw.dense[i].w = nil
		}
		fw.dense[i].eqF = nil
	}
	fw.dense = nil
	fw.indexForms = nil
}

// combineCachedForms computes w = cLast*ood + Σ_k scale[k]*(weight of form k)
// in a single L1D-tiled pass over w using cached weight tables from fw, then
// releases fw's pooled slices. When oodEq != nil, w is initialized directly from
// oodEq (avoiding a full 2^m eqTable pass); otherwise w must already hold ood.
func combineCachedForms(w polynomial.MultiLin, cLast *fr.Element, oodEq *eqFactored, forms []Form, scale []fr.Element, fw *FormWeights) {
	defer fw.Release()
	type activeGroup struct {
		eq     polynomial.MultiLin
		eqF    *eqFactored
		lo     int // 4*rowOff
		hi     int // 4*(rowOff + rowLen)
		rowOff int
		cols   [4]fr.Element
	}
	var groupsBuf [8]activeGroup
	groups := groupsBuf[:0]
	var t fr.Element
	for i := range fw.groups {
		g := &fw.groups[i]
		var cols [4]fr.Element
		var anyCol bool
		for _, item := range g.items {
			sc := &scale[item.formIdx]
			t.Mul(sc, &item.coef)
			cols[item.col].Add(&cols[item.col], &t)
			anyCol = true
		}
		if anyCol {
			groups = append(groups, activeGroup{
				eq:     g.eq,
				eqF:    g.eqF,
				lo:     4 * g.rowOff,
				hi:     4 * (g.rowOff + g.rowLen),
				rowOff: g.rowOff,
				cols:   cols,
			})
		}
	}
	var denseFactBuf [8]cachedDenseForm
	var denseFlatBuf [8]cachedDenseForm
	activeDenseFact := denseFactBuf[:0]
	activeDenseFlat := denseFlatBuf[:0]
	for i := range fw.dense {
		df := &fw.dense[i]
		if !scale[df.formIdx].IsZero() {
			if df.eqF != nil {
				activeDenseFact = append(activeDenseFact, *df)
			} else {
				activeDenseFlat = append(activeDenseFlat, *df)
			}
		}
	}

	processRange := func(start, end int) {
		const tile = 1024 // 32 KB (256 rows = 1 strided block = 2 dense 512-elem blocks)
		var sc0, sc1 fr.Element
		for off := start; off < end; off += tile {
			tEnd := min(off+tile, end)
			if oodEq != nil {
				nLo := len(oodEq.eqLo)
				for sOff := off; sOff < tEnd; sOff += nLo {
					sEnd := min(sOff+nLo, tEnd)
					h := sOff >> oodEq.mLo
					sc0.Mul(cLast, &oodEq.eqHi[h])
					copy(w[sOff:sEnd], oodEq.eqLo[:sEnd-sOff])
					frvec.MulByConst(w[sOff:sEnd], &sc0)
				}
			} else {
				frvec.MulByConst(w[off:tEnd], cLast)
			}
			for i := 0; i < len(activeDenseFact); i += 2 {
				if i+1 < len(activeDenseFact) {
					d0, d1 := activeDenseFact[i], activeDenseFact[i+1]
					nLo := len(d0.eqF.eqLo)
					for sOff := off; sOff < tEnd; sOff += nLo {
						sEnd := min(sOff+nLo, tEnd)
						h := sOff >> d0.eqF.mLo
						sc0.Mul(&scale[d0.formIdx], &d0.eqF.eqHi[h])
						sc1.Mul(&scale[d1.formIdx], &d1.eqF.eqHi[h])
						addScaledVec2(w[sOff:sEnd], d0.eqF.eqLo[:sEnd-sOff], &sc0, d1.eqF.eqLo[:sEnd-sOff], &sc1)
					}
				} else {
					d0 := activeDenseFact[i]
					nLo := len(d0.eqF.eqLo)
					for sOff := off; sOff < tEnd; sOff += nLo {
						sEnd := min(sOff+nLo, tEnd)
						h := sOff >> d0.eqF.mLo
						sc0.Mul(&scale[d0.formIdx], &d0.eqF.eqHi[h])
						addScaledVec(w[sOff:sEnd], d0.eqF.eqLo[:sEnd-sOff], &sc0)
					}
				}
			}
			for i := 0; i < len(activeDenseFlat); i += 2 {
				if i+1 < len(activeDenseFlat) {
					d0, d1 := activeDenseFlat[i], activeDenseFlat[i+1]
					addScaledVec2(w[off:tEnd], d0.w[off:tEnd], &scale[d0.formIdx], d1.w[off:tEnd], &scale[d1.formIdx])
				} else {
					d0 := activeDenseFlat[i]
					addScaledVec(w[off:tEnd], d0.w[off:tEnd], &scale[d0.formIdx])
				}
			}
			for gi := range groups {
				g := &groups[gi]
				lo := max(off, g.lo)
				hi := min(tEnd, g.hi)
				if lo >= hi {
					continue
				}
				rLo := lo/4 - g.rowOff
				rHi := hi/4 - g.rowOff
				if g.eqF != nil {
					gh := rLo >> g.eqF.mLo
					gOff := rLo & (len(g.eqF.eqLo) - 1)
					for col := range 4 {
						if !g.cols[col].IsZero() {
							sc0.Mul(&g.cols[col], &g.eqF.eqHi[gh])
							frvec.AddScaledStrided4(w[lo:hi], g.eqF.eqLo[gOff:gOff+(rHi-rLo)], &sc0, col)
						}
					}
				} else {
					for col := range 4 {
						if !g.cols[col].IsZero() {
							frvec.AddScaledStrided4(w[lo:hi], g.eq[rLo:rHi], &g.cols[col], col)
						}
					}
				}
			}
		}
	}
	if len(w) < 2*(1<<12) || par.Workers() <= 1 || len(w)&1023 != 0 {
		processRange(0, len(w))
	} else {
		par.Range(len(w)/1024, 4, func(bStart, bEnd int) {
			processRange(bStart*1024, bEnd*1024)
		})
	}

	for _, k := range fw.indexForms {
		sc := &scale[k]
		if sc.IsZero() {
			continue
		}
		for _, tm := range forms[k] {
			t.Mul(sc, &tm.Coef)
			w[tm.Index].Add(&w[tm.Index], &t)
		}
	}
	for i := range fw.groups {
		g := &fw.groups[i]
		for _, item := range g.items {
			if len(item.extraIdx) > 0 {
				sc := &scale[item.formIdx]
				if !sc.IsZero() {
					for _, tm := range item.extraIdx {
						t.Mul(sc, &tm.Coef)
						w[tm.Index].Add(&w[tm.Index], &t)
					}
				}
			}
		}
	}
}

// EvaluationsWithMask evaluates forms on all polynomials in cs and (if mask != nil)
// on mask in a single pass, sharing eq tables across all polynomials. Any
// (Poly, Form) pair in known is copied directly without recomputing. Bit j of
// sparseCol0Mask indicates that polynomial j is zero outside column 0 (4*i).
func EvaluationsWithMask(cs []*Committed, mask polynomial.MultiLin, forms []Form, known []KnownEval, sparseCol0Mask uint64) ([][]fr.Element, []fr.Element) {
	vals, maskVals, _ := evaluationsWithMask(cs, mask, forms, known, sparseCol0Mask, false)

	return vals, maskVals
}

// EvaluationsWithMaskAndWeights is EvaluationsWithMask that also returns a
// FormWeights cache for reuse in OpenBatchWithMaskValuesAndWeights.
func EvaluationsWithMaskAndWeights(cs []*Committed, mask polynomial.MultiLin, forms []Form, known []KnownEval, sparseCol0Mask uint64) ([][]fr.Element, []fr.Element, *FormWeights) {
	return evaluationsWithMask(cs, mask, forms, known, sparseCol0Mask, true)
}

func evaluationsWithMask(cs []*Committed, mask polynomial.MultiLin, forms []Form, known []KnownEval, sparseCol0Mask uint64, keepWeights bool) ([][]fr.Element, []fr.Element, *FormWeights) {
	var tables []polynomial.MultiLin
	var metas []polyMeta
	for _, c := range cs {
		tables = append(tables, c.tables...)
		if len(c.meta) == len(c.tables) {
			metas = append(metas, c.meta...)
		} else {
			for _, t := range c.tables {
				metas = append(metas, densePolyMeta(len(t)))
			}
		}
	}
	nbCommitPolys := len(tables)
	if mask != nil {
		tables = append(tables, mask)
		metas = append(metas, densePolyMeta(len(mask)))
	}
	out := make([][]fr.Element, len(tables))
	outFlat := make([]fr.Element, len(tables)*len(forms))
	for j := range out {
		out[j] = outFlat[j*len(forms) : (j+1)*len(forms) : (j+1)*len(forms)]
	}
	knownMasks := make([]uint64, len(forms))
	for _, ke := range known {
		if ke.Poly >= 0 && ke.Poly < nbCommitPolys && ke.Form >= 0 && ke.Form < len(forms) {
			out[ke.Poly][ke.Form] = ke.Value
			if ke.Poly < 64 {
				knownMasks[ke.Form] |= uint64(1) << uint(ke.Poly)
			}
		}
	}
	size := len(tables[0])

	// Group forms that have exactly 1 non-AtIndex term with a boolean 2-bit
	// suffix (r, b0, b1) (plus optional AtIndex terms, e.g., blinded claims),
	// sharing the same prefix r. Leading boolean coordinates of r further
	// restrict eq(r) to a contiguous sub-range [rowOff, rowOff+rowLen).
	handled := make([]bool, len(forms))
	type colForm struct {
		formIdx  int
		col      int
		coef     fr.Element
		extraIdx []Term
	}
	type prefGroup struct {
		prefix []fr.Element
		items  []colForm
	}
	var groups []prefGroup
	if size >= 4 {
		for k, f := range forms {
			ptIdx := -1
			valid := true
			for ti, tm := range f {
				if !tm.AtIndex {
					if ptIdx >= 0 {
						valid = false

						break
					}
					ptIdx = ti
				}
			}
			if !valid || ptIdx < 0 {
				continue
			}
			if col, ok := boolSuffix2(f[ptIdx].Point); ok {
				pref := f[ptIdx].Point[:len(f[ptIdx].Point)-2]
				gi := -1
				for i := range groups {
					if samePoint(groups[i].prefix, pref) {
						gi = i

						break
					}
				}
				if gi < 0 {
					groups = append(groups, prefGroup{prefix: pref})
					gi = len(groups) - 1
				}
				var extra []Term
				if len(f) > 1 {
					extra = make([]Term, 0, len(f)-1)
					for ti, tm := range f {
						if ti != ptIdx {
							extra = append(extra, tm)
						}
					}
				}
				groups[gi].items = append(groups[gi].items, colForm{
					formIdx:  k,
					col:      col,
					coef:     f[ptIdx].Coef,
					extraIdx: extra,
				})
				handled[k] = true
			}
		}
	}
	var fw *FormWeights
	if keepWeights {
		fw = &FormWeights{
			groups: make([]cachedPrefGroup, 0, len(groups)),
		}
	}
	// Group all column items of g by table so each 256-row (32 KB) slice of
	// tables[j] is streamed from DRAM into L1D ONCE across all needed columns
	// (0..3) instead of 4 separate strided passes (4x DRAM bandwidth reduction).
	needMask := make([]uint8, len(tables))
	for _, g := range groups {
		n := size / 4
		leadB, leadVal := boolLeadPrefix(g.prefix)
		rowLen := n >> leadB
		rowOff := leadVal * rowLen
		remPt := g.prefix[leadB:]
		var one fr.Element
		one.SetOne()
		var eq polynomial.MultiLin
		var eqF *eqFactored
		if len(remPt) >= 12 {
			eqF = makeEqFactored(remPt, one, 10) // nLo = 1024 rows (exact 128-iter deferred-reduction chunk, 128 KB t + 40 KB eqLo52 << 2 MB L2)
		} else {
			eq = polynomial.MultiLin(getPublicFrSlice(rowLen, false))
			eqTable(eq, remPt, one)
		}

		clear(needMask)
		anyNeeded := false
		for _, item := range g.items {
			col := item.col
			colBit := uint8(1) << uint(col)
			km := knownMasks[item.formIdx]
			if col != 0 {
				km |= sparseCol0Mask
			}
			for j := range tables {
				if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
					continue
				}
				m := metas[j]
				if m.colMask&colBit == 0 || m.nzStart >= m.nzEnd {
					continue
				}
				needMask[j] |= colBit
				anyNeeded = true
			}
		}

		var colDots [][4]fr.Element
		if anyNeeded {
			if eqF != nil {
				colDots = innerProductStridedGroupOffsetFactored(tables, metas, needMask, eqF, rowLen, rowOff)
			} else {
				colDots = innerProductStridedGroupOffset(tables, metas, needMask, eq, rowOff)
			}
		}

		for _, item := range g.items {
			col := item.col
			colBit := uint8(1) << uint(col)
			km := knownMasks[item.formIdx]
			if col != 0 {
				km |= sparseCol0Mask
			}
			isOne := item.coef.IsOne()
			if anyNeeded {
				for j := range tables {
					if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
						continue
					}
					if needMask[j]&colBit == 0 {
						continue
					}
					d := colDots[j][col]
					if !isOne {
						d.Mul(&d, &item.coef)
					}
					out[j][item.formIdx] = d
				}
			}
			if len(item.extraIdx) > 0 {
				kmRaw := knownMasks[item.formIdx]
				var prod fr.Element
				for j, t := range tables {
					if j < 64 && kmRaw&(uint64(1)<<uint(j)) != 0 {
						continue
					}
					for _, tm := range item.extraIdx {
						prod.Mul(&tm.Coef, &t[tm.Index])
						out[j][item.formIdx].Add(&out[j][item.formIdx], &prod)
					}
				}
			}
		}
		if keepWeights {
			cItems := make([]cachedColItem, len(g.items))
			for idx, item := range g.items {
				cItems[idx] = cachedColItem(item)
			}
			fw.groups = append(fw.groups, cachedPrefGroup{eq: eq, eqF: eqF, rowLen: rowLen, rowOff: rowOff, items: cItems})
		} else if eq != nil {
			putPublicFrSlice(eq)
		}
	}

	// Remaining forms: collect dense forms and evaluate them together in a
	// single L1D-tiled pass over tables so each table is read from DRAM once
	// across all dense forms and each eq/w is pre-converted to radix-2^52 once.
	type denseBatchItem struct {
		formIdx   int
		knownMask uint64
		w         polynomial.MultiLin
		eqF       *eqFactored
	}
	var denseBatchBuf [8]denseBatchItem
	denseBatch := denseBatchBuf[:0]
	for k := range forms {
		if handled[k] {
			continue
		}
		km := knownMasks[k]
		onlyIndex := true
		for _, tm := range forms[k] {
			onlyIndex = onlyIndex && tm.AtIndex
		}
		if !onlyIndex {
			var w polynomial.MultiLin
			var eqF *eqFactored
			if len(forms[k]) == 1 && !forms[k][0].AtIndex {
				if size >= 2048 {
					eqF = makeEqFactored(forms[k][0].Point, forms[k][0].Coef, 10) // nLo = 1024 (exact 128-iter chunk, 40 KB eqLo52 < 48 KB L1D)
				} else {
					w = polynomial.MultiLin(getPublicFrSlice(size, false))
					eqTable(w, forms[k][0].Point, forms[k][0].Coef)
				}
			} else {
				w = polynomial.MultiLin(getPublicFrSlice(size, true))
				var one [1]fr.Element
				one[0].SetOne()
				addForms(w, forms[k:k+1], one[:])
			}
			// Evaluate any sparse col-0 polynomials inline; remaining tables
			// go into the batched dense inner product pass below.
			for j, t := range tables {
				if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
					continue
				}
				m := metas[j]
				if m.nzStart >= m.nzEnd {
					continue
				}
				if m.colMask == 1 || (j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0) {
					if eqF != nil {
						out[j][k] = sparseCol0DotFactored(t, m.nzStart, m.nzEnd, eqF)
					} else {
						var acc, x fr.Element
						for i := m.nzStart; i < m.nzEnd; i += 4 {
							x.Mul(&t[i], &w[i])
							acc.Add(&acc, &x)
						}
						out[j][k] = acc
					}
				}
			}
			denseBatch = append(denseBatch, denseBatchItem{formIdx: k, knownMask: km, w: w, eqF: eqF})

			continue
		}
		if keepWeights {
			fw.indexForms = append(fw.indexForms, k)
		}
		for j, t := range tables {
			if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
				continue
			}
			out[j][k] = forms[k].value(t)
		}
	}

	if len(denseBatch) > 0 {
		ws := make([]denseEvalWeight, len(denseBatch))
		needMasks := make([]uint64, len(tables))
		for d, item := range denseBatch {
			ws[d] = denseEvalWeight{w: item.w, eqF: item.eqF}
			for j := range tables {
				if j < 64 && item.knownMask&(uint64(1)<<uint(j)) != 0 {
					continue
				}
				m := metas[j]
				if m.nzStart >= m.nzEnd {
					continue
				}
				if m.colMask == 1 || (j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0) {
					continue
				}
				if d < 64 {
					needMasks[j] |= uint64(1) << uint(d)
				}
			}
		}
		if len(denseBatch) <= 64 {
			dots := innerProductMultiMetaBatch(tables, metas, needMasks, ws, size)
			for d, item := range denseBatch {
				bit := uint64(1) << uint(d)
				for j := range tables {
					if needMasks[j]&bit != 0 {
						out[j][item.formIdx] = dots[j*len(denseBatch)+d]
					}
				}
			}
		} else {
			subTables := make([]polynomial.MultiLin, 0, len(tables))
			subMetas := make([]polyMeta, 0, len(tables))
			subIdx := make([]int, 0, len(tables))
			for _, item := range denseBatch {
				subTables = subTables[:0]
				subMetas = subMetas[:0]
				subIdx = subIdx[:0]
				for j, t := range tables {
					if j < 64 && item.knownMask&(uint64(1)<<uint(j)) != 0 {
						continue
					}
					m := metas[j]
					if m.nzStart >= m.nzEnd {
						continue
					}
					if m.colMask == 1 || (j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0) {
						continue
					}
					subTables = append(subTables, t)
					subMetas = append(subMetas, m)
					subIdx = append(subIdx, j)
				}
				if len(subTables) > 0 {
					var dots []fr.Element
					if item.eqF != nil {
						dots = innerProductMultiMetaFactored(subTables, subMetas, item.eqF, size)
					} else {
						dots = innerProductMultiMeta(subTables, subMetas, item.w)
					}
					for m := range subTables {
						out[subIdx[m]][item.formIdx] = dots[m]
					}
				}
			}
		}
		for _, item := range denseBatch {
			if keepWeights {
				fw.dense = append(fw.dense, cachedDenseForm{formIdx: item.formIdx, w: item.w, eqF: item.eqF})
			} else if item.w != nil {
				putPublicFrSlice(item.w)
			}
		}
	}

	if mask != nil {
		return out[:nbCommitPolys], out[nbCommitPolys], fw
	}

	return out, nil, fw
}

type denseEvalWeight struct {
	w   []fr.Element
	eqF *eqFactored
}

func sparseCol0DotFactored(t []fr.Element, nzStart, nzEnd int, ef *eqFactored) fr.Element {
	var acc, sub, x fr.Element
	mLo := ef.mLo
	nLo := len(ef.eqLo)
	hStart := nzStart >> mLo
	hEnd := (nzEnd - 1) >> mLo
	for h := hStart; h <= hEnd; h++ {
		base := h << mLo
		lo := max(nzStart, base)
		if rem := lo & 3; rem != 0 {
			lo += 4 - rem
		}
		hi := min(nzEnd, base+nLo)
		sub.SetZero()
		for i := lo; i < hi; i += 4 {
			x.Mul(&t[i], &ef.eqLo[i-base])
			sub.Add(&sub, &x)
		}
		sub.Mul(&sub, &ef.eqHi[h])
		acc.Add(&acc, &sub)
	}

	return acc
}

// innerProductMultiMetaBatch computes res[j*len(ws)+d] = <tables[j], ws[d]>
// for every (j, d) with needMasks[j]&(1<<d) != 0 in a single L1D-tiled pass
// over tables. Factored eq weights reuse their L1D-resident eqLo52 across all
// blocks and tables; flat weights pre-convert once per tile.
func innerProductMultiMetaBatch(tables []polynomial.MultiLin, metas []polyMeta, needMasks []uint64, ws []denseEvalWeight, wLen int) []fr.Element {
	nbT := len(tables)
	nbD := len(ws)
	res := make([]fr.Element, nbT*nbD)
	if nbT == 0 || nbD == 0 {
		return res
	}
	const tile = 1024
	preconv := frvec.HasPreconvEq52()
	evalRange := func(start, end int, acc []fr.Element) {
		var w52Buf [5 * tile]uint64
		for off := start; off < end; off += tile {
			tEnd := min(off+tile, end)
			for d := range nbD {
				bit := uint64(1) << uint(d)
				item := ws[d]
				if ef := item.eqF; ef != nil {
					h := off >> ef.mLo
					hiScale := &ef.eqHi[h]
					use52 := len(ef.eqLo52) > 0
					for j, t := range tables {
						if needMasks[j]&bit == 0 {
							continue
						}
						lo := max(off, metas[j].nzStart)
						hi := min(tEnd, metas[j].nzEnd)
						if lo >= hi {
							continue
						}
						rel := lo - off
						var dot fr.Element
						if use52 && (rel&7) == 0 && (hi-lo) >= 8 {
							dot = frvec.InnerProdEq52(t[lo:hi], ef.eqLo52[5*rel:], ef.eqLo[rel:rel+hi-lo])
						} else {
							dot = innerProd(t[lo:hi], ef.eqLo[rel:rel+hi-lo])
						}
						dot.Mul(&dot, hiScale)
						acc[j*nbD+d].Add(&acc[j*nbD+d], &dot)
					}

					continue
				}
				wTile := item.w[off:tEnd]
				use52 := preconv && len(wTile) >= 8
				if use52 {
					frvec.ToSOA52(w52Buf[:], wTile)
				}
				for j, t := range tables {
					if needMasks[j]&bit == 0 {
						continue
					}
					lo := max(off, metas[j].nzStart)
					hi := min(tEnd, metas[j].nzEnd)
					if lo >= hi {
						continue
					}
					var dot fr.Element
					if rel := lo - off; use52 && (rel&7) == 0 && (hi-lo) >= 8 {
						dot = frvec.InnerProdEq52(t[lo:hi], w52Buf[5*rel:], item.w[lo:hi])
					} else {
						dot = innerProd(t[lo:hi], item.w[lo:hi])
					}
					acc[j*nbD+d].Add(&acc[j*nbD+d], &dot)
				}
			}
		}
	}
	if wLen < 2*(1<<12) || par.Workers() <= 1 || wLen%tile != 0 {
		evalRange(0, wLen, res)

		return res
	}
	var mu sync.Mutex
	par.Range(wLen/tile, max(1, (1<<12)/tile), func(bStart, bEnd int) {
		var accBuf [64]fr.Element
		var acc []fr.Element
		if len(res) <= len(accBuf) {
			acc = accBuf[:len(res)]
		} else {
			acc = make([]fr.Element, len(res))
		}
		evalRange(bStart*tile, bEnd*tile, acc)
		mu.Lock()
		for i := range res {
			res[i].Add(&res[i], &acc[i])
		}
		mu.Unlock()
	})

	return res
}

// innerProductMultiMetaFactored computes res[j] = <tables[j], eq> for a
// 2D-factorized eq weight (mLo=9, nLo=512), keeping eqLo52 (20 KB) L1D-resident
// across all blocks and tables.
func innerProductMultiMetaFactored(tables []polynomial.MultiLin, metas []polyMeta, ef *eqFactored, wLen int) []fr.Element {
	res := make([]fr.Element, len(tables))
	nLo := len(ef.eqLo)
	mLo := ef.mLo
	use52 := len(ef.eqLo52) > 0
	evalRange := func(start, end int, acc []fr.Element) {
		for off := start; off < end; off += nLo {
			tEnd := min(off+nLo, end)
			h := off >> mLo
			hiScale := &ef.eqHi[h]
			for j, t := range tables {
				lo := max(off, metas[j].nzStart)
				hi := min(tEnd, metas[j].nzEnd)
				if lo >= hi {
					continue
				}
				rel := lo - off
				var d fr.Element
				if use52 && (rel&7) == 0 && (hi-lo) >= 8 {
					d = frvec.InnerProdEq52(t[lo:hi], ef.eqLo52[5*rel:], ef.eqLo[rel:rel+hi-lo])
				} else {
					d = innerProd(t[lo:hi], ef.eqLo[rel:rel+hi-lo])
				}
				d.Mul(&d, hiScale)
				acc[j].Add(&acc[j], &d)
			}
		}
	}
	if wLen < 2*(1<<12) || par.Workers() <= 1 || wLen%nLo != 0 {
		evalRange(0, wLen, res)

		return res
	}
	var mu sync.Mutex
	par.Range(wLen/nLo, max(1, (1<<12)/nLo), func(bStart, bEnd int) {
		var accBuf [16]fr.Element
		var acc []fr.Element
		if len(tables) <= len(accBuf) {
			acc = accBuf[:len(tables)]
		} else {
			acc = make([]fr.Element, len(tables))
		}
		evalRange(bStart*nLo, bEnd*nLo, acc)
		mu.Lock()
		for j := range res {
			res[j].Add(&res[j], &acc[j])
		}
		mu.Unlock()
	})

	return res
}

// innerProductMultiMeta returns [Σ_i tables[j][i]·w[i]], skipping known-zero
// prefix/suffix ranges of public polynomials and tiling w in L1D-resident
// 256-element chunks with pre-converted radix-2^52 weights so w is read and
// converted once across all tables.
func innerProductMultiMeta(tables []polynomial.MultiLin, metas []polyMeta, w []fr.Element) []fr.Element {
	res := make([]fr.Element, len(tables))
	const tile = 256
	preconv := frvec.HasPreconvEq52()
	evalRange := func(start, end int, acc []fr.Element) {
		var w52Buf [5 * tile]uint64
		for off := start; off < end; off += tile {
			tEnd := min(off+tile, end)
			use52 := preconv && (tEnd-off) >= 8
			if use52 {
				frvec.ToSOA52(w52Buf[:], w[off:tEnd])
			}
			for j, t := range tables {
				lo := max(off, metas[j].nzStart)
				hi := min(tEnd, metas[j].nzEnd)
				if lo >= hi {
					continue
				}
				var d fr.Element
				if rel := lo - off; use52 && (rel&7) == 0 && (hi-lo) >= 8 {
					d = frvec.InnerProdEq52(t[lo:hi], w52Buf[5*rel:], w[lo:hi])
				} else {
					d = innerProd(t[lo:hi], w[lo:hi])
				}
				acc[j].Add(&acc[j], &d)
			}
		}
	}
	if len(w) < 2*(1<<12) || par.Workers() <= 1 {
		evalRange(0, len(w), res)

		return res
	}
	var mu sync.Mutex
	par.Range(len(w), 1<<12, func(start, end int) {
		var accBuf [16]fr.Element
		var acc []fr.Element
		if len(tables) <= len(accBuf) {
			acc = accBuf[:len(tables)]
		} else {
			acc = make([]fr.Element, len(tables))
		}
		evalRange(start, end, acc)
		mu.Lock()
		for j := range res {
			res[j].Add(&res[j], &acc[j])
		}
		mu.Unlock()
	})

	return res
}

// boolLeadPrefix returns the count and big-endian integer value of leading
// boolean (0 or 1) coordinates in pt.
func boolLeadPrefix(pt []fr.Element) (leadB, leadVal int) {
	for _, x := range pt {
		if x.IsZero() {
			leadVal <<= 1
			leadB++
		} else if x.IsOne() {
			leadVal = (leadVal << 1) | 1
			leadB++
		} else {
			break
		}
	}

	return leadB, leadVal
}

// innerProductStridedGroupOffsetFactored is innerProductStridedGroupOffset for
// a 2D-factorized eq table (mLo=8, nLo=256 rows), keeping eqLo52 (10 KB)
// L1D-resident across all blocks and tables and eliminating O(rowLen) eqTable builds.
func innerProductStridedGroupOffsetFactored(tables []polynomial.MultiLin, metas []polyMeta, needMask []uint8, ef *eqFactored, eqLen, rowOff int) [][4]fr.Element {
	res := make([][4]fr.Element, len(tables))
	nLo := len(ef.eqLo)
	mLo := ef.mLo
	use52 := len(ef.eqLo52) > 0
	evalRange := func(start, end int, acc [][4]fr.Element) {
		for off := start; off < end; off += nLo {
			tEnd := min(off+nLo, end)
			rStart := rowOff + off
			rEnd := rowOff + tEnd
			h := off >> mLo
			hiScale := &ef.eqHi[h]
			for j, t := range tables {
				mask := needMask[j]
				if mask == 0 {
					continue
				}
				lo := max(rStart, metas[j].nzStart>>2)
				hi := min(rEnd, metas[j].nzEnd>>2)
				if lo >= hi {
					continue
				}
				tSub := t[4*lo : 4*hi]
				relOff := lo - rowOff - off
				eqSub := ef.eqLo[relOff : relOff+hi-lo]
				if use52 && (relOff&7) == 0 && (hi-lo) >= 8 {
					eq52Sub := ef.eqLo52[5*relOff:]
					if mask&1 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 0)
						d.Mul(&d, hiScale)
						acc[j][0].Add(&acc[j][0], &d)
					}
					if mask&2 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 1)
						d.Mul(&d, hiScale)
						acc[j][1].Add(&acc[j][1], &d)
					}
					if mask&4 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 2)
						d.Mul(&d, hiScale)
						acc[j][2].Add(&acc[j][2], &d)
					}
					if mask&8 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 3)
						d.Mul(&d, hiScale)
						acc[j][3].Add(&acc[j][3], &d)
					}
				} else {
					if mask&1 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 0)
						d.Mul(&d, hiScale)
						acc[j][0].Add(&acc[j][0], &d)
					}
					if mask&2 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 1)
						d.Mul(&d, hiScale)
						acc[j][1].Add(&acc[j][1], &d)
					}
					if mask&4 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 2)
						d.Mul(&d, hiScale)
						acc[j][2].Add(&acc[j][2], &d)
					}
					if mask&8 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 3)
						d.Mul(&d, hiScale)
						acc[j][3].Add(&acc[j][3], &d)
					}
				}
			}
		}
	}

	if eqLen < 2*(1<<12) || par.Workers() <= 1 || eqLen%nLo != 0 {
		evalRange(0, eqLen, res)

		return res
	}
	var mu sync.Mutex
	par.Range(eqLen/nLo, max(1, (1<<12)/nLo), func(bStart, bEnd int) {
		var accBuf [16][4]fr.Element
		var acc [][4]fr.Element
		if len(tables) <= len(accBuf) {
			acc = accBuf[:len(tables)]
		} else {
			acc = make([][4]fr.Element, len(tables))
		}
		evalRange(bStart*nLo, bEnd*nLo, acc)
		mu.Lock()
		for j := range res {
			if needMask[j] == 0 {
				continue
			}
			res[j][0].Add(&res[j][0], &acc[j][0])
			res[j][1].Add(&res[j][1], &acc[j][1])
			res[j][2].Add(&res[j][2], &acc[j][2])
			res[j][3].Add(&res[j][3], &acc[j][3])
		}
		mu.Unlock()
	})

	return res
}

// innerProductStridedGroupOffset computes res[j][col] = Σ_i tables[j][4*(rowOff+i)+col]·eq[i]
// for every table j and every column col with needMask[j]&(1<<col) != 0, tiling
// each table in 256-row (32 KB) L1D-resident chunks so all needed columns of a
// table reuse the same L1D cache lines of tables[j] and eq (up to 4x DRAM BW savings).
func innerProductStridedGroupOffset(tables []polynomial.MultiLin, metas []polyMeta, needMask []uint8, eq []fr.Element, rowOff int) [][4]fr.Element {
	res := make([][4]fr.Element, len(tables))
	// 256 rows = 32 KB t + 8 KB eq = 40 KB < 48 KB Sapphire Rapids L1D,
	// so all requested columns of tables[j] reuse the same L1D cache lines
	// while innerProdStrided4IFMAAsm uses only a 576 B stack frame and defers
	// Montgomery reduction across the full tile.
	const tile = 256
	eqLen := len(eq)
	preconv := frvec.HasPreconvEq52()
	evalRange := func(start, end int, acc [][4]fr.Element) {
		var eq52 [5 * tile]uint64
		for off := start; off < end; off += tile {
			tEnd := min(off+tile, end)
			rStart := rowOff + off
			rEnd := rowOff + tEnd
			use52 := preconv && (tEnd-off) >= 8
			if use52 {
				frvec.ToSOA52(eq52[:], eq[off:tEnd])
			}
			for j, t := range tables {
				mask := needMask[j]
				if mask == 0 {
					continue
				}
				lo := max(rStart, metas[j].nzStart>>2)
				hi := min(rEnd, metas[j].nzEnd>>2)
				if lo >= hi {
					continue
				}
				tSub := t[4*lo : 4*hi]
				eqSub := eq[lo-rowOff : hi-rowOff]
				relOff := lo - rowOff - off
				if use52 && (relOff&7) == 0 && (hi-lo) >= 8 {
					eq52Sub := eq52[5*relOff:]
					if mask&1 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 0)
						acc[j][0].Add(&acc[j][0], &d)
					}
					if mask&2 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 1)
						acc[j][1].Add(&acc[j][1], &d)
					}
					if mask&4 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 2)
						acc[j][2].Add(&acc[j][2], &d)
					}
					if mask&8 != 0 {
						d := frvec.InnerProdStrided4Eq52(tSub, eq52Sub, eqSub, 3)
						acc[j][3].Add(&acc[j][3], &d)
					}
				} else {
					if mask&1 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 0)
						acc[j][0].Add(&acc[j][0], &d)
					}
					if mask&2 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 1)
						acc[j][1].Add(&acc[j][1], &d)
					}
					if mask&4 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 2)
						acc[j][2].Add(&acc[j][2], &d)
					}
					if mask&8 != 0 {
						d := frvec.InnerProdStrided4(tSub, eqSub, 3)
						acc[j][3].Add(&acc[j][3], &d)
					}
				}
			}
		}
	}

	if eqLen < 2*(1<<12) || par.Workers() <= 1 || eqLen%tile != 0 {
		evalRange(0, eqLen, res)

		return res
	}
	var mu sync.Mutex
	par.Range(eqLen/tile, max(1, (1<<12)/tile), func(bStart, bEnd int) {
		var accBuf [16][4]fr.Element
		var acc [][4]fr.Element
		if len(tables) <= len(accBuf) {
			acc = accBuf[:len(tables)]
		} else {
			acc = make([][4]fr.Element, len(tables))
		}
		evalRange(bStart*tile, bEnd*tile, acc)
		mu.Lock()
		for j := range res {
			if needMask[j] == 0 {
				continue
			}
			res[j][0].Add(&res[j][0], &acc[j][0])
			res[j][1].Add(&res[j][1], &acc[j][1])
			res[j][2].Add(&res[j][2], &acc[j][2])
			res[j][3].Add(&res[j][3], &acc[j][3])
		}
		mu.Unlock()
	})

	return res
}

func bindStatement(tr Transcript, roots []Digest, forms []Form, values [][]fr.Element) {
	var elemBuf [2]fr.Element
	bindStatementWithBuf(tr, roots, forms, values, &elemBuf)
}

func bindStatementWithBuf(tr Transcript, roots []Digest, forms []Form, values [][]fr.Element, elemBuf *[2]fr.Element) {
	for i := range roots {
		tr.Append("whir/root", roots[i][:])
	}
	for _, f := range forms {
		elemBuf[0].SetUint64(uint64(len(f)))
		tr.AppendElements("whir/form", elemBuf[:1]...)
		for _, tm := range f {
			elemBuf[0] = tm.Coef
			if tm.AtIndex {
				elemBuf[1].SetUint64(uint64(tm.Index) + 1) //nolint:gosec // 0 means "not an index"; tm.Index is non-negative
			} else {
				elemBuf[1].SetZero()
			}
			tr.AppendElements("whir/term", elemBuf[:2]...)
			tr.AppendElements("whir/point", tm.Point...)
		}
	}
	for _, row := range values {
		tr.AppendElements("whir/values", row...)
	}
}

const maxRetainedStmtBufCap = 1 << 20

var proverStmtBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 1<<16)

		return &b
	},
}

// bindStatementV2 encodes the entire WHIR statement (roots, linear forms, and
// claimed values) into a canonical, length-prefixed byte buffer and absorbs it
// into tr in a single SHA-256 call under domain separator "whir/statement/v2".
func bindStatementV2(tr Transcript, roots []Digest, forms []Form, values [][]fr.Element, buf []byte) []byte {
	buf = buf[:0]
	var u64 [8]byte
	putU64 := func(v uint64) {
		binary.BigEndian.PutUint64(u64[:], v)
		buf = append(buf, u64[:]...)
	}

	putU64(uint64(len(roots)))
	for i := range roots {
		buf = append(buf, roots[i][:]...)
	}

	putU64(uint64(len(forms)))
	for _, f := range forms {
		putU64(uint64(len(f)))
		for _, tm := range f {
			cb := tm.Coef.Bytes()
			buf = append(buf, cb[:]...)
			if tm.AtIndex {
				buf = append(buf, 1)
				putU64(uint64(tm.Index)) //nolint:gosec // tm.Index is non-negative
			} else {
				buf = append(buf, 0)
			}
			putU64(uint64(len(tm.Point)))
			for j := range tm.Point {
				pb := tm.Point[j].Bytes()
				buf = append(buf, pb[:]...)
			}
		}
	}

	putU64(uint64(len(values)))
	for _, row := range values {
		putU64(uint64(len(row)))
		for j := range row {
			vb := row[j].Bytes()
			buf = append(buf, vb[:]...)
		}
	}

	tr.Append("whir/statement/v2", buf)

	return buf
}

// powDigest computes SHA-256("whir/pow/v1" || challenge(32B) || BE64(nonce)).
func powDigest(challenge *[fr.Bytes]byte, nonce uint64) Digest {
	const dom = "whir/pow/v1"
	var buf [len(dom) + fr.Bytes + 8]byte
	copy(buf[:], dom)
	copy(buf[len(dom):len(dom)+fr.Bytes], challenge[:])
	binary.BigEndian.PutUint64(buf[len(dom)+fr.Bytes:], nonce)

	return sha256.Sum256(buf[:])
}

func leadingZeroBits(d *Digest) int {
	n := 0
	for _, b := range d {
		if b == 0 {
			n += 8

			continue
		}

		return n + bits.LeadingZeros8(b)
	}

	return n
}

func grindPoW(tr Transcript, powBits int) uint64 {
	c := tr.Challenge("whir/pow/challenge")
	ch := c.Bytes()
	var nonce uint64
	workers := par.Workers()
	if powBits < 14 || workers <= 1 {
		for ; ; nonce++ {
			d := powDigest(&ch, nonce)
			if leadingZeroBits(&d) >= powBits {
				break
			}
		}
	} else {
		var found atomic.Bool
		var winner atomic.Uint64
		par.Range(workers, 1, func(start, end int) {
			for tid := start; tid < end; tid++ {
				for cand := uint64(tid); !found.Load(); cand += uint64(workers) { //nolint:gosec // tid >= 0
					d := powDigest(&ch, cand)
					if leadingZeroBits(&d) >= powBits {
						if found.CompareAndSwap(false, true) {
							winner.Store(cand)
						}

						return
					}
				}
			}
		})
		nonce = winner.Load()
	}
	var nb [8]byte
	binary.BigEndian.PutUint64(nb[:], nonce)
	tr.Append("whir/pow/nonce", nb[:])

	return nonce
}

func verifyPoW(tr Transcript, powBits int, nonce uint64) error {
	c := tr.Challenge("whir/pow/challenge")
	ch := c.Bytes()
	d := powDigest(&ch, nonce)
	if leadingZeroBits(&d) < powBits {
		return ErrPoW
	}
	var nb [8]byte
	binary.BigEndian.PutUint64(nb[:], nonce)
	tr.Append("whir/pow/nonce", nb[:])

	return nil
}

// queryIndicesInto fills dst[:t] (growing if needed) with t query indices.
func queryIndicesInto(dst []int, tr Transcript, t, nbLeaves int) []int {
	if cap(dst) < t {
		dst = make([]int, t)
	} else {
		dst = dst[:t]
	}
	for j := range dst {
		c := tr.Challenge("whir/query")
		bits := c.Bits()
		dst[j] = int(bits[0] & uint64(nbLeaves-1)) //nolint:gosec // non-negative and bounded by the circuit size
	}

	return dst
}

// queryIndices draws t positions among nbLeaves (a power of two), each from
// the low bits of a challenge; the positions are independent and uniform up
// to nbLeaves/|F|. Sampling is with replacement, as in the analysis of
// ε_shift: (1 − δ)^t is the probability that t independent positions all miss.
func queryIndices(tr Transcript, t, nbLeaves int) []int {
	return queryIndicesInto(nil, tr, t, nbLeaves)
}

var (
	octopusProofs    atomic.Bool
	batchedStatement atomic.Bool
	localVKProofs    atomic.Bool
)

func init() {
	octopusProofs.Store(true)
	batchedStatement.Store(true)
}

// SetLocalVKProofs enables or disables emitting versionV13 proofs that omit
// Round-0 tree 0 (preprocessed verifying key) leaves and Octopus co-paths on
// the wire for pinned arities. Disabled by default so proofs remain
// self-contained for stateless light clients and unpinned arities unless
// explicitly enabled.
func SetLocalVKProofs(enabled bool) {
	localVKProofs.Store(enabled)
}

// LocalVKProofs reports whether versionV13 local-VK proof omission is enabled.
func LocalVKProofs() bool {
	return localVKProofs.Load()
}

// SetOctopusProofs enables or disables Octopus batched Merkle multi-proofs
// during proof generation. Enabled by default (versionV12+ compact wire
// format); disable only for legacy A/B comparisons.
func SetOctopusProofs(enabled bool) {
	octopusProofs.Store(enabled)
}

// OctopusProofs reports whether Octopus batched Merkle multi-proofs are
// enabled for proof generation.
func OctopusProofs() bool {
	return octopusProofs.Load()
}

// SetBatchedStatement enables or disables single-absorb batched WHIR statement
// binding (versionV12+ wire format) during proof generation. Enabled by
// default; disable only for legacy A/B comparisons.
func SetBatchedStatement(enabled bool) {
	batchedStatement.Store(enabled)
}

// BatchedStatement reports whether batched WHIR statement binding is enabled
// for proof generation.
func BatchedStatement() bool {
	return batchedStatement.Load()
}

func openQueriesInto(slab *querySlab, cs []*Committed, k int, idx []int, useOctopus, omitTree0 bool) ([]Query, [][]Digest) {
	nq := len(idx)
	nt := len(cs)
	if nq == 0 || nt == 0 {
		if useOctopus {
			return make([]Query, nq), make([][]Digest, nt)
		}

		return make([]Query, nq), nil
	}
	stride := 1 << k
	totalLeafElems := 0
	totalPathDigests := 0
	totalSaltBytes := 0
	for t, c := range cs {
		if omitTree0 && t == 0 {
			continue
		}
		totalLeafElems += len(c.codewords) * stride
		totalPathDigests += len(c.tree.levels) - 1
		if c.saltBuf != nil {
			totalSaltBytes += SaltSize
		}
	}

	var q []Query
	var leafSlices [][]fr.Element
	var pathSlices [][]Digest
	var saltSlices [][]byte
	var leavesFlat []fr.Element
	var pathsFlat []Digest
	var saltsFlat []byte
	var octopusSlices [][]Digest
	var octopusIdx []int
	var octopusPos []int
	if slab != nil {
		if cap(slab.queries) < nq {
			slab.queries = make([]Query, nq)
		}
		q = slab.queries[:nq:nq]
		clear(q)
		if cap(slab.leafSlices) < nq*nt {
			slab.leafSlices = make([][]fr.Element, nq*nt)
		}
		leafSlices = slab.leafSlices[: nq*nt : nq*nt]
		if !useOctopus {
			if cap(slab.pathSlices) < nq*nt {
				slab.pathSlices = make([][]Digest, nq*nt)
			}
			pathSlices = slab.pathSlices[: nq*nt : nq*nt]
		} else {
			if cap(slab.octopusSlices) < nt {
				slab.octopusSlices = make([][]Digest, nt)
			}
			octopusSlices = slab.octopusSlices[:nt:nt]
			if cap(slab.octopusIdx) < nq {
				slab.octopusIdx = make([]int, nq)
			}
			octopusIdx = slab.octopusIdx[:nq]
			if cap(slab.octopusPos) < nq {
				slab.octopusPos = make([]int, nq)
			}
			octopusPos = slab.octopusPos[:nq]
		}
		if cap(slab.saltSlices) < nq*nt {
			slab.saltSlices = make([][]byte, nq*nt)
		}
		saltSlices = slab.saltSlices[: nq*nt : nq*nt]
		clear(saltSlices)
		if cap(slab.leavesFlat) < nq*totalLeafElems {
			slab.leavesFlat = make([]fr.Element, nq*totalLeafElems)
		}
		leavesFlat = slab.leavesFlat[: nq*totalLeafElems : nq*totalLeafElems]
		if cap(slab.pathsFlat) < nq*totalPathDigests {
			slab.pathsFlat = make([]Digest, nq*totalPathDigests)
		}
		pathsFlat = slab.pathsFlat[: nq*totalPathDigests : nq*totalPathDigests]
		if totalSaltBytes > 0 {
			if cap(slab.saltsFlat) < nq*totalSaltBytes {
				slab.saltsFlat = make([]byte, nq*totalSaltBytes)
			}
			saltsFlat = slab.saltsFlat[: nq*totalSaltBytes : nq*totalSaltBytes]
		}
	} else {
		q = make([]Query, nq)
		leafSlices = make([][]fr.Element, nq*nt)
		if !useOctopus {
			pathSlices = make([][]Digest, nq*nt)
		} else {
			octopusSlices = make([][]Digest, nt)
			octopusIdx = make([]int, nq)
			octopusPos = make([]int, nq)
		}
		saltSlices = make([][]byte, nq*nt)
		leavesFlat = make([]fr.Element, nq*totalLeafElems)
		pathsFlat = make([]Digest, nq*totalPathDigests)
		if totalSaltBytes > 0 {
			saltsFlat = make([]byte, nq*totalSaltBytes)
		}
	}

	allStd := true
	for t, c := range cs {
		if omitTree0 && t == 0 {
			continue
		}
		if !c.stdForm {
			allStd = false

			break
		}
	}
	leafOff := 0
	pathOff := 0
	saltOff := 0
	for j, i := range idx {
		base := j * nt
		q[j].Leaves = leafSlices[base : base+nt : base+nt]
		if !useOctopus {
			q[j].Paths = pathSlices[base : base+nt : base+nt]
		}
		q[j].Salts = saltSlices[base : base+nt : base+nt]
		q[j].StdLeaves = allStd
		for t, c := range cs {
			if omitTree0 && t == 0 {
				q[j].Leaves[0] = nil
				q[j].Salts[0] = nil

				continue
			}
			nb := len(c.codewords[0]) >> k
			leafLen := len(c.codewords) * stride
			dstLeaf := leavesFlat[leafOff : leafOff+leafLen : leafOff+leafLen]
			leafOff += leafLen
			pos := 0
			if c.bitRev {
				logNb := bits.TrailingZeros(uint(nb))
				base := bitRevIdx(i, logNb) << k
				for _, cw := range c.codewords {
					if k <= 4 {
						for _, rs := range bitRevSmall[k][:stride] {
							dstLeaf[pos] = cw[base+rs]
							pos++
						}
					} else {
						for s := range stride {
							dstLeaf[pos] = cw[base+bitRevIdx(s, k)]
							pos++
						}
					}
				}
			} else {
				for _, cw := range c.codewords {
					for s := range stride {
						dstLeaf[pos] = cw[i+s*nb]
						pos++
					}
				}
			}
			if !allStd && c.stdForm {
				for p := range dstLeaf {
					dstLeaf[p].Mul(&dstLeaf[p], &twoInvPowsStdToMont[0])
				}
			}
			q[j].Leaves[t] = dstLeaf

			if !useOctopus {
				depth := len(c.tree.levels) - 1
				dstPath := pathsFlat[pathOff : pathOff+depth : pathOff+depth]
				pathOff += depth
				pIdx := i
				for lvl := range depth {
					dstPath[lvl] = c.tree.levels[lvl][pIdx^1]
					pIdx >>= 1
				}
				q[j].Paths[t] = dstPath
			}

			if salt := c.leafSalt(i); salt != nil {
				dstSalt := saltsFlat[saltOff : saltOff+SaltSize : saltOff+SaltSize]
				copy(dstSalt, salt)
				saltOff += SaltSize
				q[j].Salts[t] = dstSalt
			}
		}
	}

	if !useOctopus {
		return q, nil
	}

	copy(octopusIdx, idx)
	slices.Sort(octopusIdx)
	uniqIdx := slices.Compact(octopusIdx)

	octoOff := 0
	for t, c := range cs {
		if omitTree0 && t == 0 {
			octopusSlices[0] = nil

			continue
		}
		co := c.tree.octopusPath(pathsFlat[octoOff:octoOff:len(pathsFlat)], octopusPos, uniqIdx)
		octopusSlices[t] = co[:len(co):len(co)]
		octoOff += len(co)
	}

	return q, octopusSlices
}

func checkShape(p Params, nbPolys int, forms []Form, values [][]fr.Element) error {
	if len(forms) == 0 || nbPolys == 0 || len(values) != nbPolys {
		return errors.New("whir: need at least one polynomial and one form, and one row of values per polynomial")
	}
	for _, f := range forms {
		if len(f) == 0 {
			return errors.New("whir: empty form")
		}
		for _, tm := range f {
			if tm.AtIndex && (tm.Index < 0 || tm.Index >= 1<<p.NumVars || tm.Point != nil) {
				return errors.New("whir: term index out of range")
			}
			if !tm.AtIndex && len(tm.Point) != p.NumVars {
				return errors.New("whir: point has the wrong length")
			}
		}
	}
	for _, row := range values {
		if len(row) != len(forms) {
			return errors.New("whir: every polynomial needs a value for every form")
		}
	}

	return nil
}

// powers returns 1, γ, γ², …, γ^(n−1).
func powers(gamma fr.Element, n int) []fr.Element {
	out := make([]fr.Element, n)
	if n > 0 {
		out[0].SetOne()
	}
	for i := 1; i < n; i++ {
		out[i].Mul(&out[i-1], &gamma)
	}

	return out
}

// Open proves the claims about a commitment to a single polynomial.
func Open(tr Transcript, p Params, c *Committed, claims []Claim) (*Proof, error) {
	points, values := splitClaims(claims)

	return OpenBatch(tr, p, []*Committed{c}, Points(points), [][]fr.Element{values})
}

func splitClaims(claims []Claim) ([][]fr.Element, []fr.Element) {
	points := make([][]fr.Element, len(claims))
	values := make([]fr.Element, len(claims))
	for i, c := range claims {
		points[i], values[i] = c.Point, c.Value
	}

	return points, values
}

// MaskSeed is the randomness of the mask polynomial of one opening: its
// table and the salts of its tree.
type MaskSeed struct {
	table     polynomial.MultiLin
	salts     []byte
	committed atomic.Bool
}

// Table returns the mask polynomial's hypercube table.
func (s *MaskSeed) Table() polynomial.MultiLin { return s.table }

// SampleMask draws the randomness of a mask polynomial: a uniform table with
// 2^p.NumVars entries and its salts.
func SampleMask(p Params) (*MaskSeed, error) {
	if len(p.Rounds) == 0 {
		return nil, errors.New("whir: params has no rounds")
	}
	n := 1 << p.NumVars
	nbLeaves := p.Rounds[0].Leaves()
	s := &MaskSeed{
		table: polynomial.MultiLin(getFrSlice(n, false)),
		salts: getSaltBuf(nbLeaves),
	}
	if err := rnd.Fill(s.table); err != nil {
		putFrSlice(s.table)
		putSaltBuf(s.salts, nbLeaves)

		return nil, err
	}
	if err := rnd.Bytes(s.salts); err != nil {
		putFrSlice(s.table)
		putSaltBuf(s.salts, nbLeaves)

		return nil, err
	}

	return s, nil
}

// Release returns the pooled mask table and salt buffers to the pool if Commit
// was never called (e.g., on an early error path). It is safe and idempotent to
// call after Commit succeeds (in which case ownership transferred to *Committed).
func (s *MaskSeed) Release(p Params) {
	if s == nil || !s.committed.CompareAndSwap(false, true) {
		return
	}
	if s.table != nil {
		putFrSlice(s.table)
		s.table = nil
	}
	if s.salts != nil {
		putSaltBuf(s.salts, p.Rounds[0].Leaves())
		s.salts = nil
	}
}

// Commit commits to the mask. It draws no randomness. The mask does not
// depend on anything else, so a prover may run this while it does other work
// and pass the result to OpenBatchWithMask.
func (s *MaskSeed) Commit(p Params) (*Committed, error) {
	cm, err := commitMode(p, true, s.salts, []polynomial.MultiLin{s.table}, false)
	if err == nil {
		s.committed.Store(true)
	}

	return cm, err
}

// CommitSerial commits the sampled mask single-threaded on the caller's core,
// avoiding recursive par.Claim calls when running as a background helper
// under moderate-to-high concurrency.
func (s *MaskSeed) CommitSerial(p Params) (*Committed, error) {
	cm, err := commitMode(p, true, s.salts, []polynomial.MultiLin{s.table}, true)
	if err == nil {
		s.committed.Store(true)
	}

	return cm, err
}

// CommitMask samples a mask polynomial and commits to it.
func CommitMask(p Params) (*Committed, error) {
	s, err := SampleMask(p)
	if err != nil {
		return nil, err
	}
	cm, err := s.Commit(p)
	if err != nil {
		s.Release(p)

		return nil, err
	}

	return cm, nil
}

// OpenBatch proves, for all polynomials j of the commitments (in order) and
// all forms k, that forms[k] applied to polynomial j is values[j][k]. The
// transcript must already bind everything the caller's protocol did before.
func OpenBatch(tr Transcript, p Params, cs []*Committed, forms []Form, values [][]fr.Element) (*Proof, error) {
	cm, err := CommitMask(p)
	if err != nil {
		return nil, err
	}
	defer cm.ReleaseWithTables()

	return OpenBatchWithMask(tr, p, cs, forms, values, cm)
}

// OpenBatchWithMask is OpenBatch with a mask prepared by CommitMask. A mask
// must be used for one opening only.
func OpenBatchWithMask(tr Transcript, p Params, cs []*Committed, forms []Form, values [][]fr.Element, cm *Committed) (*Proof, error) {
	return OpenBatchWithMaskAndValues(tr, p, cs, forms, values, nil, cm, 0)
}

// OpenBatchWithMaskAndValues is OpenBatchWithMask accepting precomputed
// maskValues for forms (when non-nil, avoids recomputing the mask evaluations).
// Bit j of sparseCol0Mask indicates that polynomial j is zero outside column 0 (4*i).
func OpenBatchWithMaskAndValues(tr Transcript, p Params, cs []*Committed, forms []Form, values [][]fr.Element, maskValues []fr.Element, cm *Committed, sparseCol0Mask uint64) (*Proof, error) {
	return OpenBatchWithMaskValuesAndWeights(tr, p, cs, forms, values, maskValues, cm, sparseCol0Mask, nil)
}

// OpenBatchWithMaskValuesAndWeights is OpenBatchWithMaskAndValues accepting an
// optional FormWeights cache from EvaluationsWithMaskAndWeights.
func OpenBatchWithMaskValuesAndWeights(tr Transcript, p Params, cs []*Committed, forms []Form, values [][]fr.Element, maskValues []fr.Element, cm *Committed, sparseCol0Mask uint64, fw *FormWeights) (*Proof, error) {
	return OpenBatchWithMaskValuesWeightsAndOmitTree0(tr, p, cs, forms, values, maskValues, cm, sparseCol0Mask, fw, false)
}

// OpenBatchWithMaskValuesWeightsAndOmitTree0 is OpenBatchWithMaskValuesAndWeights
// that optionally omits Round-0 tree 0 leaves and Octopus co-paths (versionV13)
// when omitTree0 is true and Octopus + BatchedStatement are active.
func OpenBatchWithMaskValuesWeightsAndOmitTree0(tr Transcript, p Params, cs []*Committed, forms []Form, values [][]fr.Element, maskValues []fr.Element, cm *Committed, sparseCol0Mask uint64, fw *FormWeights, omitTree0 bool) (*Proof, error) {
	defer fw.Release()
	if cm == nil || len(cm.tables) != 1 || cm.saltBuf == nil || len(cm.tables[0]) != 1<<p.NumVars {
		return nil, errors.New("whir: the mask must be one salted polynomial of full size")
	}
	mask := cm.tables[0]
	var tablesIn []polynomial.MultiLin
	var metasIn []polyMeta
	roots := make([]Digest, len(cs))
	for i, c := range cs {
		tablesIn = append(tablesIn, c.tables...)
		if len(c.meta) == len(c.tables) {
			metasIn = append(metasIn, c.meta...)
		} else {
			for _, t := range c.tables {
				metasIn = append(metasIn, densePolyMeta(len(t)))
			}
		}
		roots[i] = c.Root
	}
	if err := checkShape(p, len(tablesIn), forms, values); err != nil {
		return nil, err
	}
	useBatchedStmt := batchedStatement.Load()
	if useBatchedStmt {
		bp := proverStmtBufPool.Get().(*[]byte)
		*bp = bindStatementV2(tr, roots, forms, values, *bp)
		if cap(*bp) > maxRetainedStmtBufCap {
			*bp = nil
		}
		proverStmtBufPool.Put(bp)
	} else {
		bindStatement(tr, roots, forms, values)
	}

	// the mask polynomial: uniform, committed with salted leaves, with an
	// out-of-domain sample of its own; it joins the batch as last polynomial
	arena := getProofArena()
	if len(arena.slabs) < len(p.Rounds) {
		arena.slabs = make([]querySlab, len(p.Rounds))
	}
	proof := &Proof{BatchedStatement: useBatchedStmt, arena: arena}
	proof.MaskRoot = cm.Root
	tr.Append("whir/mask", cm.Root[:])
	forms = append(append([]Form(nil), forms...), At(pow(tr.Challenge("whir/mask/ood"), p.NumVars)))
	last := len(forms) - 1
	// Evaluate mask on forms[0..last-1] (or reuse precomputed maskValues), then
	// compute the mask OOD weight ONCE and dot it against all committed
	// polynomials + mask in one pass.
	proof.MaskValues = make([]fr.Element, len(forms))
	if last > 0 {
		if len(maskValues) == last {
			copy(proof.MaskValues[:last], maskValues)
		} else {
			copy(proof.MaskValues[:last], Evaluations([]*Committed{cm}, forms[:last])[0])
		}
	}
	allForOOD := append(append([]polynomial.MultiLin(nil), tablesIn...), mask)
	allMetas := append(append([]polyMeta(nil), metasIn...), densePolyMeta(len(mask)))
	var one fr.Element
	one.SetOne()
	var oodW polynomial.MultiLin
	var oodEq *eqFactored
	if len(mask) >= 2048 {
		oodEq = makeEqFactored(forms[last][0].Point, one, 10) // nLo = 1024 (exact 128-iter chunk, 40 KB eqLo52 < 48 KB L1D)
	} else {
		oodW = polynomial.MultiLin(getPublicFrSlice(len(mask), false))
		eqTable(oodW, forms[last][0].Point, one)
	}
	proof.MaskOOD = make([]fr.Element, len(tablesIn))
	{
		var denseTablesBuf [16]polynomial.MultiLin
		var denseMetasBuf [16]polyMeta
		var denseIdxBuf [16]int
		denseTables := denseTablesBuf[:0]
		denseMetas := denseMetasBuf[:0]
		denseIdx := denseIdxBuf[:0]
		for j, tab := range allForOOD {
			m := allMetas[j]
			if m.nzStart >= m.nzEnd {
				continue
			}
			if m.colMask == 1 || (j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0) {
				var acc fr.Element
				if oodEq != nil {
					acc = sparseCol0DotFactored(tab, m.nzStart, m.nzEnd, oodEq)
				} else {
					var x fr.Element
					for i := m.nzStart; i < m.nzEnd; i += 4 {
						x.Mul(&tab[i], &oodW[i])
						acc.Add(&acc, &x)
					}
				}
				if j < len(tablesIn) {
					proof.MaskOOD[j] = acc
				} else {
					proof.MaskValues[last] = acc
				}
			} else {
				denseTables = append(denseTables, tab)
				denseMetas = append(denseMetas, m)
				denseIdx = append(denseIdx, j)
			}
		}
		if len(denseTables) > 0 {
			var dots []fr.Element
			if oodEq != nil {
				dots = innerProductMultiMetaFactored(denseTables, denseMetas, oodEq, len(mask))
			} else {
				dots = innerProductMultiMeta(denseTables, denseMetas, oodW)
			}
			for m := range denseTables {
				j := denseIdx[m]
				if j < len(tablesIn) {
					proof.MaskOOD[j] = dots[m]
				} else {
					proof.MaskValues[last] = dots[m]
				}
			}
		}
	}
	tr.AppendElements("whir/mask/values", proof.MaskValues...)
	tr.AppendElements("whir/mask/ood/values", proof.MaskOOD...)
	tablesIn = allForOOD
	metasIn = allMetas
	cs = append(append([]*Committed(nil), cs...), cm)

	// virtual polynomial ĝ = Σ_j γ^j·f̂_j (Construction 7.4).
	// batch[0] == 1, so start from a copy of tablesIn[0] (no zeroing or mul for j=0).
	// Tile in L1D-resident chunks so f stays in L1D across all polynomials.
	batch := powers(tr.Challenge("whir/batch"), len(tablesIn))
	fBuf := getFrSlice(1<<p.NumVars, false)
	defer putFrSlice(fBuf)
	f := polynomial.MultiLin(fBuf)
	combineRange := func(start, end int) {
		const tile = 2048
		var t fr.Element
		var pendTab polynomial.MultiLin
		var pendCoef *fr.Element
		for off := start; off < end; off += tile {
			tEnd := min(off+tile, end)
			copy(f[off:tEnd], tablesIn[0][off:tEnd])
			pendTab = nil
			pendCoef = nil
			for j := 1; j < len(tablesIn); j++ {
				m := metasIn[j]
				lo := max(off, m.nzStart)
				hi := min(tEnd, m.nzEnd)
				if lo >= hi {
					continue
				}
				tab := tablesIn[j]
				bj := &batch[j]
				if m.colMask == 1 || (j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0) {
					iStart := (lo + 3) &^ 3
					for i := iStart; i < hi; i += 4 {
						t.Mul(bj, &tab[i])
						f[i].Add(&f[i], &t)
					}

					continue
				}
				if lo == off && hi == tEnd {
					if pendTab == nil {
						pendTab = tab
						pendCoef = bj
					} else {
						addScaledVec2(f[off:tEnd], pendTab[off:tEnd], pendCoef, tab[off:tEnd], bj)
						pendTab = nil
						pendCoef = nil
					}
				} else {
					addScaledVec(f[lo:hi], tab[lo:hi], bj)
				}
			}
			if pendTab != nil {
				addScaledVec(f[off:tEnd], pendTab[off:tEnd], pendCoef)
			}
		}
	}
	if len(f) < 2*(1<<12) || par.Workers() <= 1 {
		combineRange(0, len(f))
	} else {
		par.Range(len(f), 1<<12, combineRange)
	}

	// combine the constraints: W = Σ_k γ₀^k · (weight of form k)
	// (Construction 5.5). When oodEq != nil, combineCachedForms initializes w
	// directly from the L1D-resident 2D-factorized eq(mask/ood).
	combine := powers(tr.Challenge("whir/combine"), len(forms))
	w := oodW
	if w == nil {
		w = polynomial.MultiLin(getPublicFrSlice(len(mask), false))
	}
	defer putPublicFrSlice(w)
	cLast := &combine[last]
	if last > 0 && fw != nil {
		combineCachedForms(w, cLast, oodEq, forms[:last], combine[:last], fw)
	} else {
		if oodEq != nil {
			eqTable(w, forms[last][0].Point, *cLast)
		} else if len(w) < 2*(1<<12) || par.Workers() <= 1 {
			frvec.MulByConst(w, cLast)
		} else {
			par.Range(len(w), 1<<12, func(start, end int) {
				frvec.MulByConst(w[start:end], cLast)
			})
		}
		if last > 0 {
			addForms(w, forms[:last], combine[:last])
		}
	}
	tables := []polynomial.MultiLin{f, w}

	var claim, tClaim fr.Element
	nbCommit := len(values)
	for k := range last {
		var sigma fr.Element
		for j := range values {
			tClaim.Mul(&batch[j], &values[j][k])
			sigma.Add(&sigma, &tClaim)
		}
		tClaim.Mul(&batch[nbCommit], &proof.MaskValues[k])
		sigma.Add(&sigma, &tClaim)
		tClaim.Mul(&combine[k], &sigma)
		claim.Add(&claim, &tClaim)
	}
	{
		var sigma fr.Element
		for j := range proof.MaskOOD {
			tClaim.Mul(&batch[j], &proof.MaskOOD[j])
			sigma.Add(&sigma, &tClaim)
		}
		tClaim.Mul(&batch[nbCommit], &proof.MaskValues[last])
		sigma.Add(&sigma, &tClaim)
		tClaim.Mul(&combine[last], &sigma)
		claim.Add(&claim, &tClaim)
	}

	proof.Initial, _, claim = sumcheck.ProveRoundsWithClaim(tr, &tables[0], &tables[1], p.Rounds[0].Fold, claim)

	useOctopus := octopusProofs.Load()
	emitOmitTree0 := omitTree0 && useOctopus && useBatchedStmt && len(cs) >= 2 && cs[0].saltBuf == nil
	proof.OmitTree0 = emitOmitTree0
	if useOctopus {
		if emitOmitTree0 {
			tr.Append("whir/merkle-format", []byte{2})
		} else {
			tr.Append("whir/merkle-format", []byte{1})
		}
	}
	prev := cs
	var prevOne [1]*Committed
	roundCommitted := make([]*Committed, 0, max(0, len(p.Rounds)-1))
	defer func() {
		for _, rc := range roundCommitted {
			rc.Release()
		}
	}()
	if len(p.Rounds) > 1 {
		proof.Rounds = make([]RoundProof, 0, len(p.Rounds)-1)
	}
	var uniqIdx []int
	var uniqCoefs []fr.Element
	var pts [][]fr.Element
	var coefs []fr.Element
	var powFlat []fr.Element
	var coef fr.Element
	for i := 1; i < len(p.Rounds); i++ {
		r, rPrev := p.Rounds[i], p.Rounds[i-1]
		// commit to f_i, the encoding of f̂_i = f̂_{i−1}(α_{i−1}, ·) on L_i.
		// encodeBitRevAndHash copies tables[0] without mutating it, and cur.tables
		// is never read after commitOne, so no Clone is needed.
		cur := commitOne(tables[0], r)
		roundCommitted = append(roundCommitted, cur)
		rp := RoundProof{Root: cur.Root}
		tr.Append("whir/root", cur.Root[:])

		// out-of-domain point and answer
		z0 := tr.Challenge("whir/ood")
		z0pow := pow(z0, r.NumVars)
		rp.OOD = evalMultiLin(tables[0], z0pow)
		tr.AppendElements("whir/ood/answer", rp.OOD)

		// shift queries on f_{i−1} and combination challenge
		if i == 1 && rPrev.PoWBits > 0 {
			proof.Round0PoWNonce = grindPoW(tr, rPrev.PoWBits)
		}
		idx := queryIndices(tr, rPrev.Queries, rPrev.Leaves())
		gamma := tr.Challenge("whir/gamma")
		rp.Queries, rp.OctopusPaths = openQueriesInto(&arena.slabs[i-1], prev, rPrev.Fold, idx, useOctopus, emitOmitTree0 && i == 1)

		// W_i = W_{i−1}(α_{i−1}, ·) + Σ_j γ^(j+1)·eq(pow(z_j), ·)
		// Deduplicate repeated query indices (summing their coefficients).
		coef = gamma
		oodCoef := coef
		if cap(uniqIdx) < len(idx) {
			uniqIdx = make([]int, 0, len(idx))
			uniqCoefs = make([]fr.Element, 0, len(idx))
		} else {
			uniqIdx = uniqIdx[:0]
			uniqCoefs = uniqCoefs[:0]
		}
		for _, ix := range idx {
			coef.Mul(&coef, &gamma)
			found := -1
			for u, prevIx := range uniqIdx {
				if prevIx == ix {
					found = u

					break
				}
			}
			if found >= 0 {
				uniqCoefs[found].Add(&uniqCoefs[found], &coef)

				continue
			}
			uniqIdx = append(uniqIdx, ix)
			uniqCoefs = append(uniqCoefs, coef)
		}
		logLq := rPrev.LogDomain - rPrev.Fold
		if logLq > r.NumVars && len(tables[1]) >= 64 && (1<<(logLq-r.NumVars))*(r.NumVars+2) < 2*len(uniqIdx) {
			eqBuf := getPublicFrSlice(max(1, len(tables[1])/2), false)
			addEqInto(tables[1], eqBuf, z0pow, oodCoef)
			putPublicFrSlice(eqBuf)
			addPowEqsFFT(tables[1], r.NumVars, logLq, uniqIdx, uniqCoefs)
		} else {
			needPts := len(uniqIdx) + 1
			if cap(pts) < needPts {
				pts = make([][]fr.Element, 0, needPts)
				coefs = make([]fr.Element, 0, needPts)
			} else {
				pts = pts[:0]
				coefs = coefs[:0]
			}
			pts, coefs = append(pts, z0pow), append(coefs, oodCoef)
			needPow := len(uniqIdx) * r.NumVars
			if cap(powFlat) < needPow {
				powFlat = make([]fr.Element, needPow)
			} else {
				powFlat = powFlat[:needPow]
			}
			powOff := 0
			for u, ix := range uniqIdx {
				y := domainElement(logLq, ix)
				pt := powFlat[powOff : powOff+r.NumVars : powOff+r.NumVars]
				powOff += r.NumVars
				fillPow(pt, y)
				pts, coefs = append(pts, pt), append(coefs, uniqCoefs[u])
			}
			addEqs(tables[1], pts, coefs)
		}

		// Update running claim with the OOD and shift query constraints:
		// σ_i = claim + γ·rp.OOD + Σ_u uniqCoefs[u]·f_i(ω_{logLq}^uniqIdx[u]).
		// When r.LogDomain >= logLq (always true for NewParams), ω_{logLq}^ix is
		// in L_i at bit-reversed index bitRevIdx(ix, logLq) of cur.codewords[0].
		tClaim.Mul(&oodCoef, &rp.OOD)
		claim.Add(&claim, &tClaim)
		for u, ix := range uniqIdx {
			var val fr.Element
			if r.LogDomain >= logLq {
				if cur.bitRev {
					val = cur.codewords[0][bitRevIdx(ix, logLq)]
				} else {
					val = cur.codewords[0][ix<<(r.LogDomain-logLq)]
				}
				if cur.stdForm {
					val.Mul(&val, &twoInvPowsStdToMont[0])
				}
			} else {
				val = evalMultiLin(tables[0], pow(domainElement(logLq, ix), r.NumVars))
			}
			tClaim.Mul(&uniqCoefs[u], &val)
			claim.Add(&claim, &tClaim)
		}

		rp.Sumcheck, _, claim = sumcheck.ProveRoundsWithClaim(tr, &tables[0], &tables[1], r.Fold, claim)
		proof.Rounds = append(proof.Rounds, rp)
		prevOne[0] = cur
		prev = prevOne[:]
	}

	// final polynomial in clear, then queries on f_{M−1}
	lastRound := p.Rounds[len(p.Rounds)-1]
	proof.Final = tables[0].Clone()
	tr.AppendElements("whir/final", proof.Final...)
	if len(p.Rounds) == 1 && lastRound.PoWBits > 0 {
		proof.Round0PoWNonce = grindPoW(tr, lastRound.PoWBits)
	}
	proof.FinalQueries, proof.FinalOctopusPaths = openQueriesInto(&arena.slabs[len(p.Rounds)-1], prev, lastRound.Fold, queryIndices(tr, lastRound.Queries, lastRound.Leaves()), useOctopus, emitOmitTree0 && len(p.Rounds) == 1)

	return proof, nil
}

// term is one summand coef·eq(point, ·) of the weight, created when `offset`
// variables had already been fixed. When atIndex is true, the point is the
// hypercube vertex with bit-encoding index (offset is always 0). When hasPow
// is true, the point is (z, z², …, z^(2^(k-1))) without materializing it.
type term struct {
	coef    fr.Element
	point   []fr.Element
	z       fr.Element
	offset  int
	index   int
	atIndex bool
	hasPow  bool
}

var parallelVerify atomic.Bool

// SetParallelVerify enables or disables multi-core sharding of Round-0 query
// verification. It is opt-in and defaults to false.
func SetParallelVerify(enabled bool) {
	parallelVerify.Store(enabled)
}

// ParallelVerify reports whether multi-core Round-0 query verification is
// enabled.
func ParallelVerify() bool {
	return parallelVerify.Load()
}

type octoIdxPair struct {
	idx int
	q   int
}

// verifyScratch holds reusable per-goroutine buffers for verifyBatch so
// repeated verifications do not re-allocate or zero large stack arrays.
type verifyScratch struct {
	caches      [3]merkleCache
	hashBuf     [maxPaddedLeafBuf]byte
	hashBuf2    [maxPaddedLeafBuf]byte
	elemBuf     [2]fr.Element
	terms       []term
	idxBuf      []int
	valsBuf     []fr.Element
	ysBuf       []fr.Element
	seen        []int
	octoPairs   []octoIdxPair
	octoUniq    []int
	octoFirstQ  []int
	octoPos     []int
	octoHashes  []Digest
	octoPending []octopusPendingRC
	stmtBuf     []byte
}

var verifyScratchPool = sync.Pool{
	New: func() any { return &verifyScratch{} },
}

func queriesEqual(a, b Query) bool {
	if a.StdLeaves != b.StdLeaves || len(a.Leaves) != len(b.Leaves) || len(a.Paths) != len(b.Paths) || len(a.Salts) != len(b.Salts) {
		return false
	}
	for t := range a.Leaves {
		if !slices.Equal(a.Leaves[t], b.Leaves[t]) ||
			!slices.Equal(a.Paths[t], b.Paths[t]) ||
			!bytes.Equal(a.Salts[t], b.Salts[t]) {
			return false
		}
	}

	return true
}

// fillEqHalfTable fills tbl[0 : 1<<len(alphas)] with the eq(b, alphas) products
// using precomputed oneMinusAlphas[k] = 1 - alphas[k].
func fillEqHalfTable(tbl, alphas, oneMinusAlphas []fr.Element) {
	tbl[0].SetOne()
	for k := range alphas {
		a := &alphas[k]
		oma := &oneMinusAlphas[k]
		for m := (1 << k) - 1; m >= 0; m-- {
			tbl[2*m+1].Mul(&tbl[m], a)
			tbl[2*m].Mul(&tbl[m], oma)
		}
	}
}

// fillPow writes (z, z², z⁴, …, z^(2^(len(dst)−1))) into dst.
func fillPow(dst []fr.Element, z fr.Element) {
	for i := range dst {
		dst[i] = z
		z.Square(&z)
	}
}

// oracle describes what the verifier knows about an oracle: the roots of the
// trees it is spread over, how many polynomials each tree holds, and the
// coefficients that combine all those polynomials into the oracle.
type oracle struct {
	roots  []Digest
	widths []int
	coefs  []fr.Element
	salted []bool
}

//lint:ignore U1000 used by tests
func single(root Digest) oracle {
	var one fr.Element
	one.SetOne()

	return oracle{[]Digest{root}, []int{1}, []fr.Element{one}, []bool{false}}
}

// checkQueries verifies the openings of an oracle with parameters r and
// returns the folded values Fold(f, alphas)(y_j) and the points y_j.
//
//lint:ignore U1000 used by tests
func checkQueries(o oracle, r Round, idx []int, queries []Query, alphas []fr.Element) ([]fr.Element, []fr.Element, error) {
	sc := verifyScratchPool.Get().(*verifyScratch)
	defer func() {
		clear(sc.terms)
		sc.terms = sc.terms[:0]
		verifyScratchPool.Put(sc)
	}()
	vals, ys, err := checkQueriesWithScratch(sc, nil, nil, o, r, idx, queries, nil, alphas, false)
	if err != nil {
		return nil, nil, err
	}

	return append([]fr.Element(nil), vals...), append([]fr.Element(nil), ys...), nil
}

func validateQueryShape(q Query, o oracle, size int) bool {
	if len(q.Leaves) != len(o.roots) || len(q.Paths) != len(o.roots) || len(q.Salts) != len(o.roots) {
		return false
	}
	for tree := range o.roots {
		if len(q.Leaves[tree]) != o.widths[tree]*size {
			return false
		}
		salt := q.Salts[tree]
		if o.salted[tree] != (len(salt) == SaltSize) || (!o.salted[tree] && len(salt) != 0) {
			return false
		}
	}

	return true
}

func validateOctopusQueryShape(q Query, o oracle, size int, omitTree0 bool) bool {
	if len(q.Leaves) != len(o.roots) || len(q.Salts) != len(o.roots) {
		return false
	}
	for _, p := range q.Paths {
		if len(p) != 0 {
			return false
		}
	}
	for tree := range o.roots {
		if omitTree0 && tree == 0 {
			if len(q.Leaves[0]) != 0 || len(q.Salts[0]) != 0 {
				return false
			}

			continue
		}
		if len(q.Leaves[tree]) != o.widths[tree]*size {
			return false
		}
		salt := q.Salts[tree]
		if o.salted[tree] != (len(salt) == SaltSize) || (!o.salted[tree] && len(salt) != 0) {
			return false
		}
	}

	return true
}

func queriesLeavesSaltsEqual(a, b Query) bool {
	if a.StdLeaves != b.StdLeaves || len(a.Leaves) != len(b.Leaves) || len(a.Salts) != len(b.Salts) {
		return false
	}
	for t := range a.Leaves {
		if !slices.Equal(a.Leaves[t], b.Leaves[t]) || !bytes.Equal(a.Salts[t], b.Salts[t]) {
			return false
		}
	}

	return true
}

func querySalt(q Query, o oracle, tree int) []byte {
	if !o.salted[tree] {
		return nil
	}

	return q.Salts[tree]
}

func combineAndFoldQuery(combined []fr.Element, o oracle, size int, firstOne bool, q Query, alphas []fr.Element, logDomain, ix int) fr.Element {
	return combineAndFoldQueryWithLocalTree0(combined, o, size, firstOne, q, alphas, logDomain, ix, nil, nil)
}

func combineAndFoldQueryWithLocalTree0(combined []fr.Element, o oracle, size int, firstOne bool, q Query, alphas []fr.Element, logDomain, ix int, lt0 *LocalTree0, montBuf []fr.Element) fr.Element {
	if !firstOne {
		clear(combined)
	}
	poly := 0
	for tree := range o.roots {
		var leaf []fr.Element
		if tree == 0 && lt0 != nil {
			leaf = lt0.Leaf(ix)
			if !q.StdLeaves {
				// LocalTree0 stores leaves in standard form; normalize to
				// Montgomery form to match wire leaves when StdLeaves=false.
				for i := range leaf {
					montBuf[i].Mul(&leaf[i], &twoInvPowsStdToMont[0])
				}
				leaf = montBuf[:len(leaf)]
			}
		} else {
			leaf = q.Leaves[tree]
		}
		for w := range o.widths[tree] {
			if poly == 0 && firstOne {
				copy(combined, leaf[w*size:(w+1)*size])
			} else {
				frvec.AddScaled(combined, leaf[w*size:(w+1)*size], &o.coefs[poly])
			}
			poly++
		}
	}

	return foldLeafInPlace(combined, alphas, logDomain, ix, q.StdLeaves)
}

func checkQueriesWithScratch(
	sc *verifyScratch,
	root0Cache *RootCache,
	localTree0 *LocalTree0,
	o oracle,
	r Round,
	idx []int,
	queries []Query,
	octopusPaths [][]Digest,
	alphas []fr.Element,
	allowParallel bool,
) ([]fr.Element, []fr.Element, error) {
	if len(queries) != len(idx) {
		return nil, nil, ErrProofShape
	}
	n := len(idx)
	if cap(sc.valsBuf) < n {
		sc.valsBuf = make([]fr.Element, n)
	}
	vals := sc.valsBuf[:n]
	if cap(sc.ysBuf) < n {
		sc.ysBuf = make([]fr.Element, n)
	}
	ys := sc.ysBuf[:n]

	if octopusPaths != nil {
		if err := checkQueriesOctopus(sc, vals, ys, root0Cache, localTree0, o, r, idx, queries, octopusPaths, alphas); err != nil {
			return nil, nil, err
		}

		return vals, ys, nil
	}
	if localTree0 != nil {
		return nil, nil, ErrProofShape
	}

	if allowParallel && parallelVerify.Load() && n >= 8 && par.Workers() > 1 {
		want := min(4, par.Workers())
		extra := par.Claim(want - 1)
		if extra > 0 {
			defer par.Release(extra)
			numShards := 1 + extra
			var errs [4]error
			var wg sync.WaitGroup
			for s := 1; s < numShards; s++ {
				start := (s * n) / numShards
				end := ((s + 1) * n) / numShards
				wg.Add(1)
				go func(shard, start, end int) {
					defer wg.Done()
					wsc := verifyScratchPool.Get().(*verifyScratch)
					defer verifyScratchPool.Put(wsc)
					errs[shard] = checkQueriesRange(wsc, vals[start:end], ys[start:end], root0Cache, o, r, idx[start:end], queries[start:end], alphas)
				}(s, start, end)
			}
			end0 := n / numShards
			errs[0] = checkQueriesRange(sc, vals[:end0], ys[:end0], root0Cache, o, r, idx[:end0], queries[:end0], alphas)
			wg.Wait()
			for s := range numShards {
				if errs[s] != nil {
					return nil, nil, errs[s]
				}
			}

			return vals, ys, nil
		}
	}

	if err := checkQueriesRange(sc, vals, ys, root0Cache, o, r, idx, queries, alphas); err != nil {
		return nil, nil, err
	}

	return vals, ys, nil
}

func checkQueriesOctopus(sc *verifyScratch, vals, ys []fr.Element, root0Cache *RootCache, localTree0 *LocalTree0, o oracle, r Round, idx []int, queries []Query, octopusPaths [][]Digest, alphas []fr.Element) error {
	if len(octopusPaths) != len(o.roots) {
		return ErrProofShape
	}
	omitTree0 := localTree0 != nil
	if omitTree0 && len(octopusPaths[0]) != 0 {
		return ErrProofShape
	}
	size := 1 << r.Fold
	n := len(idx)
	for j := range n {
		if !validateOctopusQueryShape(queries[j], o, size, omitTree0) {
			return ErrProofShape
		}
	}
	if n == 0 {
		for t := range octopusPaths {
			if len(octopusPaths[t]) != 0 {
				return ErrMerkle
			}
		}

		return nil
	}

	// Sort (idx[j], j) pairs to obtain canonical ascending unique indices, and
	// verify that any duplicate query index carries identical leaves and salts.
	if cap(sc.octoPairs) < n {
		sc.octoPairs = make([]octoIdxPair, n)
	}
	pairs := sc.octoPairs[:n]
	for j := range n {
		pairs[j] = octoIdxPair{idx: idx[j], q: j}
	}
	slices.SortFunc(pairs, func(a, b octoIdxPair) int {
		if a.idx != b.idx {
			return a.idx - b.idx
		}

		return a.q - b.q
	})

	sc.octoUniq = sc.octoUniq[:0]
	sc.octoFirstQ = sc.octoFirstQ[:0]
	for i := range n {
		if i == 0 || pairs[i].idx != pairs[i-1].idx {
			sc.octoUniq = append(sc.octoUniq, pairs[i].idx)
			sc.octoFirstQ = append(sc.octoFirstQ, pairs[i].q)
		} else if !queriesLeavesSaltsEqual(queries[pairs[i].q], queries[sc.octoFirstQ[len(sc.octoFirstQ)-1]]) {
			return ErrMerkle
		}
	}

	nbLeaves := r.Leaves()
	useBatchSHA := (hasHWSHA256 || canHashNodes16Fast()) && batchVerifySHA256.Load()
	for t := range o.roots {
		if omitTree0 && t == 0 {
			continue
		}
		var rc *RootCache
		if t == 0 {
			rc = root0Cache
		}
		var ok bool
		sc.octoPos, sc.octoHashes, sc.octoPending, ok = verifyOctopusTree(
			rc, sc.hashBuf[:], sc.hashBuf2[:],
			sc.octoPos, sc.octoHashes, sc.octoPending,
			o.roots[t], nbLeaves, sc.octoUniq, sc.octoFirstQ,
			queries, t, o.salted[t], octopusPaths[t], useBatchSHA,
		)
		if !ok {
			return ErrMerkle
		}
	}

	var combinedBuf [16]fr.Element
	var combined []fr.Element
	if size <= len(combinedBuf) {
		combined = combinedBuf[:size]
	} else {
		combined = make([]fr.Element, size)
	}
	var montStack [64]fr.Element
	var montBuf []fr.Element
	if omitTree0 && n > 0 && !queries[0].StdLeaves {
		if localTree0.LeafLen <= len(montStack) {
			montBuf = montStack[:localTree0.LeafLen]
		} else {
			montBuf = make([]fr.Element, localTree0.LeafLen)
		}
	}
	singleOne := len(o.roots) == 1 && o.widths[0] == 1 && o.coefs[0].IsOne() && !omitTree0
	firstOne := len(o.coefs) > 0 && o.coefs[0].IsOne()

	for i := 0; i < n; {
		ix := pairs[i].idx
		q := queries[pairs[i].q]
		if omitTree0 && !q.StdLeaves && len(montBuf) < localTree0.LeafLen {
			if localTree0.LeafLen <= len(montStack) {
				montBuf = montStack[:localTree0.LeafLen]
			} else {
				montBuf = make([]fr.Element, localTree0.LeafLen)
			}
		}
		var val fr.Element
		if singleOne {
			copy(combined, q.Leaves[0])
			val = foldLeafInPlace(combined, alphas, r.LogDomain, ix, q.StdLeaves)
		} else {
			val = combineAndFoldQueryWithLocalTree0(combined, o, size, firstOne, q, alphas, r.LogDomain, ix, localTree0, montBuf)
		}
		y := domainElement(r.LogDomain-r.Fold, ix)
		for i < n && pairs[i].idx == ix {
			vals[pairs[i].q] = val
			ys[pairs[i].q] = y
			i++
		}
	}

	return nil
}

func checkQueriesRange(sc *verifyScratch, vals, ys []fr.Element, root0Cache *RootCache, o oracle, r Round, idx []int, queries []Query, alphas []fr.Element) error {
	size := 1 << r.Fold
	var combinedBuf [16]fr.Element
	var combined []fr.Element
	if size <= len(combinedBuf) {
		combined = combinedBuf[:size]
	} else {
		combined = make([]fr.Element, size)
	}
	singleOne := len(o.roots) == 1 && o.widths[0] == 1 && o.coefs[0].IsOne()
	firstOne := len(o.coefs) > 0 && o.coefs[0].IsOne()
	useBatchSHA := hasHWSHA256 && batchVerifySHA256.Load()

	var caches []merkleCache
	if len(o.roots) <= len(sc.caches) {
		caches = sc.caches[:len(o.roots)]
		for i := range caches {
			caches[i].reset()
		}
	} else {
		caches = make([]merkleCache, len(o.roots))
	}

	// Deduplicate repeated query indices in small trees (common in later/final rounds).
	nbLeaves := r.Leaves()
	var seen []int
	if nbLeaves <= 4096 && len(idx) > 1 {
		if cap(sc.seen) < nbLeaves {
			sc.seen = make([]int, nbLeaves)
		}
		seen = sc.seen[:nbLeaves]
		clear(seen)
	}

	if singleOne {
		for j := 0; j < len(idx); {
			if seen == nil && j+16 <= len(idx) {
				shapeOK := true
				for k := range 16 {
					if !validateQueryShape(queries[j+k], o, size) {
						shapeOK = false

						break
					}
				}
				if shapeOK {
					if handled, ok := verifyPaths16Fast(nil, o.roots[0], nbLeaves, idx[j:j+16], queries[j:j+16], 0, o.salted[0]); handled {
						if !ok {
							return ErrMerkle
						}
						for k := range 16 {
							qk := queries[j+k]
							copy(combined, qk.Leaves[0])
							vals[j+k] = foldLeafInPlace(combined, alphas, r.LogDomain, idx[j+k], qk.StdLeaves)
							ys[j+k] = domainElement(r.LogDomain-r.Fold, idx[j+k])
						}
						j += 16

						continue
					}
				}
			}
			ix := idx[j]
			q := queries[j]
			if seen != nil {
				if prev := seen[ix]; prev != 0 && queriesEqual(q, queries[prev-1]) {
					vals[j] = vals[prev-1]
					ys[j] = ys[prev-1]
					j++

					continue
				}
			}
			if !validateQueryShape(q, o, size) {
				return ErrProofShape
			}
			if useBatchSHA && j+1 < len(idx) {
				ix1 := idx[j+1]
				q1 := queries[j+1]
				q1Dup := (seen != nil && seen[ix1] != 0 && queriesEqual(q1, queries[seen[ix1]-1])) ||
					(ix1 == ix && queriesEqual(q1, q))
				if !q1Dup && validateQueryShape(q1, o, size) {
					if !verifyPathPairWithCache(
						&caches[0], &caches[0], sc.hashBuf[:], sc.hashBuf2[:],
						o.roots[0], o.roots[0], nbLeaves, ix, ix1,
						q.Leaves[0], q1.Leaves[0],
						queryRawLeaf(&q, 0), queryRawLeaf(&q1, 0),
						querySalt(q, o, 0), querySalt(q1, o, 0),
						q.Paths[0], q1.Paths[0], q.StdLeaves, q1.StdLeaves,
					) {
						return ErrMerkle
					}
					copy(combined, q.Leaves[0])
					vals[j] = foldLeafInPlace(combined, alphas, r.LogDomain, ix, q.StdLeaves)
					ys[j] = domainElement(r.LogDomain-r.Fold, ix)
					copy(combined, q1.Leaves[0])
					vals[j+1] = foldLeafInPlace(combined, alphas, r.LogDomain, ix1, q1.StdLeaves)
					ys[j+1] = domainElement(r.LogDomain-r.Fold, ix1)
					if seen != nil {
						seen[ix] = j + 1
						seen[ix1] = j + 2
					}
					j += 2

					continue
				}
			}
			if !verifyPathWithCache(&caches[0], sc.hashBuf[:], o.roots[0], nbLeaves, ix, q.Leaves[0], queryRawLeaf(&q, 0), querySalt(q, o, 0), q.Paths[0], q.StdLeaves) {
				return ErrMerkle
			}
			copy(combined, q.Leaves[0])
			vals[j] = foldLeafInPlace(combined, alphas, r.LogDomain, ix, q.StdLeaves)
			ys[j] = domainElement(r.LogDomain-r.Fold, ix)
			if seen != nil {
				seen[ix] = j + 1
			}
			j++
		}

		return nil
	}

	for j := 0; j < len(idx); {
		if seen == nil && j+16 <= len(idx) {
			shapeOK := true
			for k := range 16 {
				if !validateQueryShape(queries[j+k], o, size) {
					shapeOK = false

					break
				}
			}
			if shapeOK {
				allHandled := true
				for tree := range o.roots {
					var rc *RootCache
					if tree == 0 {
						rc = root0Cache
					}
					handled, ok := verifyPaths16Fast(rc, o.roots[tree], nbLeaves, idx[j:j+16], queries[j:j+16], tree, o.salted[tree])
					if !handled {
						allHandled = false

						break
					}
					if !ok {
						return ErrMerkle
					}
				}
				if allHandled {
					for k := range 16 {
						vals[j+k] = combineAndFoldQuery(combined, o, size, firstOne, queries[j+k], alphas, r.LogDomain, idx[j+k])
						ys[j+k] = domainElement(r.LogDomain-r.Fold, idx[j+k])
					}
					j += 16

					continue
				}
			}
		}
		ix := idx[j]
		q := queries[j]
		if seen != nil {
			if prev := seen[ix]; prev != 0 && queriesEqual(q, queries[prev-1]) {
				vals[j] = vals[prev-1]
				ys[j] = ys[prev-1]
				j++

				continue
			}
		}
		if !validateQueryShape(q, o, size) {
			return ErrProofShape
		}
		if useBatchSHA && j+1 < len(idx) {
			ix1 := idx[j+1]
			q1 := queries[j+1]
			q1Dup := (seen != nil && seen[ix1] != 0 && queriesEqual(q1, queries[seen[ix1]-1])) ||
				(ix1 == ix && queriesEqual(q1, q))
			if !q1Dup && validateQueryShape(q1, o, size) {
				if root0Cache != nil {
					if !verifyPathPairWithRootCache(
						root0Cache, &caches[0], sc.hashBuf[:], sc.hashBuf2[:],
						o.roots[0], nbLeaves, ix, ix1,
						q.Leaves[0], q1.Leaves[0],
						queryRawLeaf(&q, 0), queryRawLeaf(&q1, 0),
						querySalt(q, o, 0), querySalt(q1, o, 0),
						q.Paths[0], q1.Paths[0], q.StdLeaves, q1.StdLeaves,
					) {
						return ErrMerkle
					}
				} else if !verifyPathPairWithCache(
					&caches[0], &caches[0], sc.hashBuf[:], sc.hashBuf2[:],
					o.roots[0], o.roots[0], nbLeaves, ix, ix1,
					q.Leaves[0], q1.Leaves[0],
					queryRawLeaf(&q, 0), queryRawLeaf(&q1, 0),
					querySalt(q, o, 0), querySalt(q1, o, 0),
					q.Paths[0], q1.Paths[0], q.StdLeaves, q1.StdLeaves,
				) {
					return ErrMerkle
				}
				if len(o.roots) == 3 {
					// Round 0 (vk.Root, W, M): W and M open the exact same index and depth;
					// hash their leaves and climb their paths in 2-way lockstep.
					if !verifyPathPairWithCache(
						&caches[1], &caches[2], sc.hashBuf[:], sc.hashBuf2[:],
						o.roots[1], o.roots[2], nbLeaves, ix, ix,
						q.Leaves[1], q.Leaves[2],
						queryRawLeaf(&q, 1), queryRawLeaf(&q, 2),
						querySalt(q, o, 1), querySalt(q, o, 2),
						q.Paths[1], q.Paths[2], q.StdLeaves, q.StdLeaves,
					) {
						return ErrMerkle
					}
					if !verifyPathPairWithCache(
						&caches[1], &caches[2], sc.hashBuf[:], sc.hashBuf2[:],
						o.roots[1], o.roots[2], nbLeaves, ix1, ix1,
						q1.Leaves[1], q1.Leaves[2],
						queryRawLeaf(&q1, 1), queryRawLeaf(&q1, 2),
						querySalt(q1, o, 1), querySalt(q1, o, 2),
						q1.Paths[1], q1.Paths[2], q1.StdLeaves, q1.StdLeaves,
					) {
						return ErrMerkle
					}
				} else {
					for tree := 1; tree < len(o.roots); tree++ {
						if !verifyPathPairWithCache(
							&caches[tree], &caches[tree], sc.hashBuf[:], sc.hashBuf2[:],
							o.roots[tree], o.roots[tree], nbLeaves, ix, ix1,
							q.Leaves[tree], q1.Leaves[tree],
							queryRawLeaf(&q, tree), queryRawLeaf(&q1, tree),
							querySalt(q, o, tree), querySalt(q1, o, tree),
							q.Paths[tree], q1.Paths[tree], q.StdLeaves, q1.StdLeaves,
						) {
							return ErrMerkle
						}
					}
				}
				vals[j] = combineAndFoldQuery(combined, o, size, firstOne, q, alphas, r.LogDomain, ix)
				ys[j] = domainElement(r.LogDomain-r.Fold, ix)
				vals[j+1] = combineAndFoldQuery(combined, o, size, firstOne, q1, alphas, r.LogDomain, ix1)
				ys[j+1] = domainElement(r.LogDomain-r.Fold, ix1)
				if seen != nil {
					seen[ix] = j + 1
					seen[ix1] = j + 2
				}
				j += 2

				continue
			}
		}

		if root0Cache != nil {
			if !verifyPathWithRootCache(root0Cache, &caches[0], sc.hashBuf[:], o.roots[0], nbLeaves, ix, q.Leaves[0], queryRawLeaf(&q, 0), querySalt(q, o, 0), q.Paths[0], q.StdLeaves) {
				return ErrMerkle
			}
		} else if !verifyPathWithCache(&caches[0], sc.hashBuf[:], o.roots[0], nbLeaves, ix, q.Leaves[0], queryRawLeaf(&q, 0), querySalt(q, o, 0), q.Paths[0], q.StdLeaves) {
			return ErrMerkle
		}
		if useBatchSHA && len(o.roots) == 3 {
			if !verifyPathPairWithCache(
				&caches[1], &caches[2], sc.hashBuf[:], sc.hashBuf2[:],
				o.roots[1], o.roots[2], nbLeaves, ix, ix,
				q.Leaves[1], q.Leaves[2],
				queryRawLeaf(&q, 1), queryRawLeaf(&q, 2),
				querySalt(q, o, 1), querySalt(q, o, 2),
				q.Paths[1], q.Paths[2], q.StdLeaves, q.StdLeaves,
			) {
				return ErrMerkle
			}
		} else {
			for tree := 1; tree < len(o.roots); tree++ {
				if !verifyPathWithCache(&caches[tree], sc.hashBuf[:], o.roots[tree], nbLeaves, ix, q.Leaves[tree], queryRawLeaf(&q, tree), querySalt(q, o, tree), q.Paths[tree], q.StdLeaves) {
					return ErrMerkle
				}
			}
		}
		vals[j] = combineAndFoldQuery(combined, o, size, firstOne, q, alphas, r.LogDomain, ix)
		ys[j] = domainElement(r.LogDomain-r.Fold, ix)
		if seen != nil {
			seen[ix] = j + 1
		}
		j++
	}

	return nil
}

// Verify checks an opening proof for a commitment to a single polynomial.
func Verify(tr Transcript, p Params, root Digest, claims []Claim, proof *Proof) error {
	points, values := splitClaims(claims)

	return VerifyBatch(tr, p, []Digest{root}, []int{1}, []bool{false}, Points(points), [][]fr.Element{values}, proof)
}

// VerifyBatch checks a batched opening proof: for the commitments roots[i],
// holding nbPolys[i] polynomials each, forms[k] applied to polynomial j is
// values[j][k]. salted[i] says whether commitment i was made with
// CommitSalted.
func VerifyBatch(tr Transcript, p Params, roots []Digest, nbPolys []int, salted []bool, forms []Form, values [][]fr.Element, proof *Proof) error {
	return verifyBatch(tr, p, roots, nbPolys, salted, forms, values, proof, nil, nil, nil)
}

// VerifyBatchWithCache is VerifyBatch that uses root0Cache (if non-nil) to
// accelerate repeated Merkle path verifications against roots[0].
func VerifyBatchWithCache(tr Transcript, p Params, roots []Digest, nbPolys []int, salted []bool, forms []Form, values [][]fr.Element, proof *Proof, root0Cache *RootCache) error {
	return verifyBatch(tr, p, roots, nbPolys, salted, forms, values, proof, nil, root0Cache, nil)
}

// VerifyBatchWithLocalTree0 is VerifyBatchWithCache that also accepts a
// precomputed LocalTree0 codeword for roots[0], enabling verification of
// versionV13 proofs with proof.OmitTree0 == true.
func VerifyBatchWithLocalTree0(tr Transcript, p Params, roots []Digest, nbPolys []int, salted []bool, forms []Form, values [][]fr.Element, proof *Proof, root0Cache *RootCache, localTree0 *LocalTree0) error {
	return verifyBatch(tr, p, roots, nbPolys, salted, forms, values, proof, nil, root0Cache, localTree0)
}

// Revealed describes what an accepted opening shows of the committed words
// beyond the values on the caller's forms: the leaves opened in the first
// iteration and the mask's out-of-domain point, at which every polynomial is
// evaluated. Tests use it to check that a blinded word stays hidden.
type Revealed struct {
	Leaves    []int        // leaf indices, with repetitions
	MaskPoint []fr.Element // pow(z) for the mask's out-of-domain sample z
}

// Reveal verifies the proof like VerifyBatch and reports what it revealed.
func Reveal(tr Transcript, p Params, roots []Digest, nbPolys []int, salted []bool, forms []Form, values [][]fr.Element, proof *Proof) (Revealed, error) {
	var r Revealed
	err := verifyBatch(tr, p, roots, nbPolys, salted, forms, values, proof, &r, nil, nil)

	return r, err
}

func verifyBatch(tr Transcript, p Params, roots []Digest, nbPolys []int, salted []bool, forms []Form, values [][]fr.Element, proof *Proof, rec *Revealed, root0Cache *RootCache, localTree0 *LocalTree0) error {
	total := 0
	for _, n := range nbPolys {
		if n < 1 {
			return errors.New("whir: a commitment holds at least one polynomial")
		}
		total += n
	}
	if len(roots) != len(nbPolys) || len(salted) != len(roots) {
		return errors.New("whir: one polynomial count and one salt flag per commitment")
	}
	if err := checkShape(p, total, forms, values); err != nil {
		return err
	}
	if len(p.Rounds) == 0 {
		return ErrProofShape
	}
	if proof == nil || len(proof.Rounds) != len(p.Rounds)-1 || len(proof.Final) != 1<<p.FinalVars || len(proof.Initial) != p.Rounds[0].Fold {
		return ErrProofShape
	}
	if len(proof.MaskValues) != len(forms)+1 || len(proof.MaskOOD) != total {
		return ErrProofShape
	}

	sc := verifyScratchPool.Get().(*verifyScratch)
	defer func() {
		clear(sc.terms)
		sc.terms = sc.terms[:0]
		if cap(sc.stmtBuf) > maxRetainedStmtBufCap {
			sc.stmtBuf = nil
		}
		verifyScratchPool.Put(sc)
	}()

	if proof.BatchedStatement {
		sc.stmtBuf = bindStatementV2(tr, roots, forms, values, sc.stmtBuf)
	} else {
		bindStatementWithBuf(tr, roots, forms, values, &sc.elemBuf)
	}

	// the mask polynomial joins the batch: one more commitment, one more
	// form (its out-of-domain point), one more row and column of values
	tr.Append("whir/mask", proof.MaskRoot[:])
	maskZ := tr.Challenge("whir/mask/ood")
	if rec != nil {
		rec.MaskPoint = pow(maskZ, p.NumVars)
	}
	tr.AppendElements("whir/mask/values", proof.MaskValues...)
	tr.AppendElements("whir/mask/ood/values", proof.MaskOOD...)

	var rootsBuf [4]Digest
	var nbPolysBuf [4]int
	var saltedBuf [4]bool
	var allRoots []Digest
	var allNbPolys []int
	var allSalted []bool
	if len(roots)+1 <= len(rootsBuf) {
		allRoots = append(rootsBuf[:0], roots...)
		allRoots = append(allRoots, proof.MaskRoot)
		allNbPolys = append(nbPolysBuf[:0], nbPolys...)
		allNbPolys = append(allNbPolys, 1)
		allSalted = append(saltedBuf[:0], salted...)
		allSalted = append(allSalted, true)
	} else {
		allRoots = append(append([]Digest(nil), roots...), proof.MaskRoot)
		allNbPolys = append(append([]int(nil), nbPolys...), 1)
		allSalted = append(append([]bool(nil), salted...), true)
	}
	totalWithMask := total + 1
	nbForms := len(forms) + 1

	var batchBuf [8]fr.Element
	var batch []fr.Element
	if totalWithMask <= len(batchBuf) {
		batch = batchBuf[:totalWithMask]
	} else {
		batch = make([]fr.Element, totalWithMask)
	}
	gammaBatch := tr.Challenge("whir/batch")
	batch[0].SetOne()
	for i := 1; i < totalWithMask; i++ {
		batch[i].Mul(&batch[i-1], &gammaBatch)
	}

	var combineBuf [32]fr.Element
	var combine []fr.Element
	if nbForms <= len(combineBuf) {
		combine = combineBuf[:nbForms]
	} else {
		combine = make([]fr.Element, nbForms)
	}
	gammaCombine := tr.Challenge("whir/combine")
	combine[0].SetOne()
	for i := 1; i < nbForms; i++ {
		combine[i].Mul(&combine[i-1], &gammaCombine)
	}

	termCap := 1 // mask OOD form
	for _, f := range forms {
		termCap += len(f)
	}
	for i := 1; i < len(p.Rounds); i++ {
		termCap += p.Rounds[i-1].Queries + 1
	}
	if cap(sc.terms) < termCap {
		sc.terms = make([]term, 0, termCap)
	}
	terms := sc.terms[:0]

	var claim, coef, t fr.Element
	hasAtIndex := false
	for k, form := range forms {
		// σ_k = Σ_j γ^j·values[j][k] + γ^total·proof.MaskValues[k]
		var sigma fr.Element
		for j := range values {
			t.Mul(&batch[j], &values[j][k])
			sigma.Add(&sigma, &t)
		}
		t.Mul(&batch[total], &proof.MaskValues[k])
		sigma.Add(&sigma, &t)
		for _, tm := range form {
			t.Mul(&combine[k], &tm.Coef)
			if tm.AtIndex {
				hasAtIndex = true
				terms = append(terms, term{coef: t, index: tm.Index, atIndex: true})
			} else {
				terms = append(terms, term{coef: t, point: tm.Point, offset: 0})
			}
		}
		t.Mul(&combine[k], &sigma)
		claim.Add(&claim, &t)
	}
	// Mask OOD form (k = len(forms))
	{
		k := len(forms)
		var sigma fr.Element
		for j := range total {
			t.Mul(&batch[j], &proof.MaskOOD[j])
			sigma.Add(&sigma, &t)
		}
		t.Mul(&batch[total], &proof.MaskValues[k])
		sigma.Add(&sigma, &t)
		terms = append(terms, term{coef: combine[k], z: maskZ, offset: 0, hasPow: true})
		t.Mul(&combine[k], &sigma)
		claim.Add(&claim, &t)
	}

	var allAlphasBuf [32]fr.Element
	var allAlphas []fr.Element
	totalAlphas := p.NumVars - p.FinalVars
	if totalAlphas <= len(allAlphasBuf) {
		allAlphas = allAlphasBuf[:totalAlphas]
	} else {
		allAlphas = make([]fr.Element, totalAlphas)
	}
	alphaPos := 0
	alphas := allAlphas[alphaPos : alphaPos+len(proof.Initial)]
	claim, err := sumcheck.VerifyRoundsInto(alphas, tr, claim, product.Degree, proof.Initial)
	if err != nil {
		return errors.Errorf("whir: initial sumcheck: %w", err)
	}
	alphaPos += len(proof.Initial)

	useOctopus := proof.FinalOctopusPaths != nil
	for i := range proof.Rounds {
		if (proof.Rounds[i].OctopusPaths != nil) != useOctopus {
			return ErrProofShape
		}
	}
	var round0LocalTree0 *LocalTree0
	if proof.OmitTree0 {
		if !useOctopus || !proof.BatchedStatement || allSalted[0] {
			return ErrProofShape
		}
		if localTree0 == nil ||
			localTree0.Root != allRoots[0] ||
			localTree0.NbLeaves != p.Rounds[0].Leaves() ||
			localTree0.LeafLen != allNbPolys[0]*(1<<p.Rounds[0].Fold) ||
			len(localTree0.Leaves) != localTree0.NbLeaves*localTree0.LeafLen {
			return ErrProofShape
		}
		round0LocalTree0 = localTree0
		tr.Append("whir/merkle-format", []byte{2})
	} else if useOctopus {
		tr.Append("whir/merkle-format", []byte{1})
	}

	var oodBuf [1]fr.Element
	var singleRoot [1]Digest
	singleWidth := [1]int{1}
	var singleCoef [1]fr.Element
	singleCoef[0].SetOne()
	singleSalted := [1]bool{false}

	prev := oracle{allRoots, allNbPolys, batch, allSalted}
	for i := 1; i < len(p.Rounds); i++ {
		r, rPrev := p.Rounds[i], p.Rounds[i-1]
		rp := proof.Rounds[i-1]
		if len(rp.Sumcheck) != r.Fold {
			return ErrProofShape
		}
		tr.Append("whir/root", rp.Root[:])
		z0 := tr.Challenge("whir/ood")
		oodBuf[0] = rp.OOD
		tr.AppendElements("whir/ood/answer", oodBuf[:]...)
		if i == 1 && rPrev.PoWBits > 0 {
			if err := verifyPoW(tr, rPrev.PoWBits, proof.Round0PoWNonce); err != nil {
				return err
			}
		}
		sc.idxBuf = queryIndicesInto(sc.idxBuf, tr, rPrev.Queries, rPrev.Leaves())
		idx := sc.idxBuf
		gamma := tr.Challenge("whir/gamma")
		if rec != nil && i == 1 {
			rec.Leaves = append([]int(nil), idx...)
		}

		var rc *RootCache
		var lt0 *LocalTree0
		if i == 1 {
			rc = root0Cache
			lt0 = round0LocalTree0
		}
		folded, ys, err := checkQueriesWithScratch(sc, rc, lt0, prev, rPrev, idx, rp.Queries, rp.OctopusPaths, alphas, i == 1)
		if err != nil {
			return errors.Errorf("whir: iteration %d: %w", i, err)
		}

		// new claim and new weight terms:
		// σ_i = ĥ(α) + γ·y₀ + Σ_j γ^(j+1)·Fold(f_{i−1}, α)(z_j)
		offset := alphaPos
		coef = gamma
		t.Mul(&coef, &rp.OOD)
		claim.Add(&claim, &t)
		terms = append(terms, term{coef: coef, z: z0, offset: offset, hasPow: true})
		for j := range folded {
			coef.Mul(&coef, &gamma)
			t.Mul(&coef, &folded[j])
			claim.Add(&claim, &t)
			terms = append(terms, term{coef: coef, z: ys[j], offset: offset, hasPow: true})
		}

		alphas = allAlphas[alphaPos : alphaPos+len(rp.Sumcheck)]
		claim, err = sumcheck.VerifyRoundsInto(alphas, tr, claim, product.Degree, rp.Sumcheck)
		if err != nil {
			return errors.Errorf("whir: iteration %d sumcheck: %w", i, err)
		}
		alphaPos += len(rp.Sumcheck)
		singleRoot[0] = rp.Root
		prev = oracle{singleRoot[:], singleWidth[:], singleCoef[:], singleSalted[:]}
	}

	// Convert proof.Final once to univariate form for Horner evaluation at pow(z).
	var finalUnivarBuf [64]fr.Element
	var finalUnivar []fr.Element
	if len(proof.Final) <= len(finalUnivarBuf) {
		finalUnivar = finalUnivarBuf[:len(proof.Final)]
	} else {
		finalUnivar = make([]fr.Element, len(proof.Final))
	}
	multiLinToUnivar(finalUnivar, proof.Final)

	// final polynomial against the last oracle
	last := p.Rounds[len(p.Rounds)-1]
	tr.AppendElements("whir/final", proof.Final...)
	if len(p.Rounds) == 1 && last.PoWBits > 0 {
		if err := verifyPoW(tr, last.PoWBits, proof.Round0PoWNonce); err != nil {
			return err
		}
	}
	sc.idxBuf = queryIndicesInto(sc.idxBuf, tr, last.Queries, last.Leaves())
	idx := sc.idxBuf
	if rec != nil && len(p.Rounds) == 1 {
		rec.Leaves = append([]int(nil), idx...)
	}
	var finalRC *RootCache
	var finalLT0 *LocalTree0
	if len(p.Rounds) == 1 {
		finalRC = root0Cache
		finalLT0 = round0LocalTree0
	}
	folded, ys, err := checkQueriesWithScratch(sc, finalRC, finalLT0, prev, last, idx, proof.FinalQueries, proof.FinalOctopusPaths, alphas, len(p.Rounds) == 1)
	if err != nil {
		return errors.Errorf("whir: final queries: %w", err)
	}
	for j := range folded {
		if got := evalUnivar(finalUnivar, ys[j]); !got.Equal(&folded[j]) {
			return ErrFold
		}
	}

	// final constraint: Σ_b W(α, b)·f̂_M(b) = claim. Each term of W is
	// coef·eq(point, (α', b)) = coef·eq(head, α')·eq(tail, b), and
	// Σ_b eq(tail, b)·f̂_M(b) = f̂_M(tail).
	var one fr.Element
	one.SetOne()
	var oneMinusBuf, twoMinusOneBuf [32]fr.Element
	var oneMinusAlphas, twoAlphaMinusOne []fr.Element
	if len(allAlphas) <= len(oneMinusBuf) {
		oneMinusAlphas = oneMinusBuf[:len(allAlphas)]
		twoAlphaMinusOne = twoMinusOneBuf[:len(allAlphas)]
	} else {
		oneMinusAlphas = make([]fr.Element, len(allAlphas))
		twoAlphaMinusOne = make([]fr.Element, len(allAlphas))
	}
	for i := range allAlphas {
		oneMinusAlphas[i].Sub(&one, &allAlphas[i])
		twoAlphaMinusOne[i].Double(&allAlphas[i])
		twoAlphaMinusOne[i].Sub(&twoAlphaMinusOne[i], &one)
	}

	tailMask := (1 << p.FinalVars) - 1
	fullSplit := p.NumVars - p.FinalVars
	// Two-half lookup table for tm.atIndex terms: 1 mul per term instead of fullSplit muls.
	useHalfTables := hasAtIndex && fullSplit > 2 && fullSplit <= 16
	var hiTableBuf, loTableBuf [256]fr.Element
	var hiBits, loBits, loMask int
	if useHalfTables {
		hiBits = fullSplit / 2
		loBits = fullSplit - hiBits
		loMask = (1 << loBits) - 1
		fillEqHalfTable(hiTableBuf[:1<<hiBits], allAlphas[:hiBits], oneMinusAlphas[:hiBits])
		fillEqHalfTable(loTableBuf[:1<<loBits], allAlphas[hiBits:fullSplit], oneMinusAlphas[hiBits:fullSplit])
	}

	var sum fr.Element
	for i := range terms {
		tm := &terms[i]
		var e, v fr.Element
		switch {
		case tm.atIndex:
			headBits := tm.index >> p.FinalVars
			if useHalfTables {
				e.Mul(&hiTableBuf[headBits>>loBits], &loTableBuf[headBits&loMask])
			} else {
				e = one
				for k := range fullSplit {
					if (headBits>>(fullSplit-1-k))&1 != 0 {
						e.Mul(&e, &allAlphas[k])
					} else {
						e.Mul(&e, &oneMinusAlphas[k])
					}
				}
			}
			v = proof.Final[tm.index&tailMask]
		case tm.hasPow:
			var zTail fr.Element
			e, zTail = evalEqPowPrecomp(tm.z, twoAlphaMinusOne[tm.offset:], oneMinusAlphas[tm.offset:])
			v = evalUnivar(finalUnivar, zTail)
		default:
			split := len(tm.point) - p.FinalVars
			e = evalEqPrecomp(tm.point[:split], twoAlphaMinusOne[tm.offset:], oneMinusAlphas[tm.offset:])
			v = evalMultiLin(proof.Final, tm.point[split:])
		}
		e.Mul(&e, &v).Mul(&e, &tm.coef)
		sum.Add(&sum, &e)
	}
	sc.terms = terms
	if !sum.Equal(&claim) {
		return ErrConstraint
	}

	return nil
}
