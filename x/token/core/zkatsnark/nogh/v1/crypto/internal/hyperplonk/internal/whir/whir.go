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
	"math/bits"
	"slices"
	"sync"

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
		eq := polynomial.MultiLin(getFrSlice(n, true))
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
		putFrSlice(eq)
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

// Committed is the prover's side of a commitment to one or more polynomials
// with the same number of variables, in one Merkle tree.
type Committed struct {
	Root      Digest
	tables    []polynomial.MultiLin
	codewords [][]fr.Element
	tree      *merkleTree
	saltBuf   []byte // SaltSize bytes per leaf in natural order, or nil
	bitRev    bool   // true when codewords are stored in bit-reversed DIF order
	stdForm   bool   // true when codewords are stored in canonical standard (non-Montgomery) form
}

// Release returns temporary prover buffers (codewords, Merkle tree slab, salt
// buffer) to the internal pools. Do not call on long-lived commitments such as
// a proving key's preprocessed commitment.
func (c *Committed) Release() {
	if c == nil {
		return
	}
	for i, cw := range c.codewords {
		putFrSlice(cw)
		c.codewords[i] = nil
	}
	c.codewords = nil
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
	Paths     [][]Digest
	Salts     [][]byte // per commitment: the leaf's salt, or empty
	StdLeaves bool     // true when Leaves holds canonical standard-form (non-Montgomery) elements
}

// RoundProof holds the messages of iteration i ≥ 1.
type RoundProof struct {
	Root     Digest         // commitment to f_i
	OOD      fr.Element     // f̂_i at the out-of-domain point
	Queries  []Query        // openings of f_{i−1}
	Sumcheck [][]fr.Element // k_i sumcheck rounds
}

type querySlab struct {
	queries    []Query
	leafSlices [][]fr.Element
	pathSlices [][]Digest
	saltSlices [][]byte
	leavesFlat []fr.Element
	pathsFlat  []Digest
	saltsFlat  []byte
}

type proofArena struct {
	slabs []querySlab
}

var proofArenaPool = sync.Pool{
	New: func() any { return &proofArena{} },
}

// Proof is an opening proof.
type Proof struct {
	MaskRoot     Digest              // commitment to the mask polynomial M
	MaskValues   []fr.Element        // M on every form, then M at its own out-of-domain point
	MaskOOD      []fr.Element        // every committed polynomial at M's out-of-domain point
	Initial      [][]fr.Element      // k₀ sumcheck rounds
	Rounds       []RoundProof        // iterations 1..M−1
	Final        polynomial.MultiLin // f̂_M on the hypercube
	FinalQueries []Query             // openings of f_{M−1}
	arena        *proofArena         // pooled query backing memory, released via Release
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
	}
	p.FinalQueries = nil
	for i := range a.slabs {
		clear(a.slabs[i].queries)
		clear(a.slabs[i].leafSlices)
		clear(a.slabs[i].pathSlices)
		clear(a.slabs[i].saltSlices)
	}
	proofArenaPool.Put(a)
}

var (
	ErrProofShape = errors.New("whir: proof has the wrong shape")
	ErrMerkle     = errors.New("whir: Merkle path does not match the commitment")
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
	if len(tables) == 0 {
		return nil, errors.New("whir: nothing to commit")
	}
	r0 := p.Rounds[0]
	for _, t := range tables {
		if len(t) != 1<<p.NumVars {
			return nil, errors.Errorf("whir: table must have 2^%d entries", p.NumVars)
		}
	}
	c := &Committed{tables: tables, codewords: make([][]fr.Element, 0, len(tables)), bitRev: true, stdForm: true}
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
		c.codewords = append(c.codewords, encodeBitRevAndHash(tables[0], r0.LogDomain, r0.Fold, level, c.saltBuf, true))
		c.tree = buildMerkleLevelsFromSlab(slab, nbLeaves)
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
	cw := encodeBitRevAndHash(table, r.LogDomain, r.Fold, level, nil, true)
	c := &Committed{tables: []polynomial.MultiLin{table}, codewords: [][]fr.Element{cw}, bitRev: true, stdForm: true}
	c.tree = buildMerkleLevelsFromSlab(slab, nbLeaves)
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

// EvaluationsWithMask evaluates forms on all polynomials in cs and (if mask != nil)
// on mask in a single pass, sharing eq tables across all polynomials. Any
// (Poly, Form) pair in known is copied directly without recomputing. Bit j of
// sparseCol0Mask indicates that polynomial j is zero outside column 0 (4*i).
func EvaluationsWithMask(cs []*Committed, mask polynomial.MultiLin, forms []Form, known []KnownEval, sparseCol0Mask uint64) ([][]fr.Element, []fr.Element) {
	var tables []polynomial.MultiLin
	for _, c := range cs {
		tables = append(tables, c.tables...)
	}
	nbCommitPolys := len(tables)
	if mask != nil {
		tables = append(tables, mask)
	}
	out := make([][]fr.Element, len(tables))
	for j := range out {
		out[j] = make([]fr.Element, len(forms))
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

	// Group single-term forms whose point has a boolean 2-bit suffix (r, b0, b1)
	// sharing the same prefix r: compute eq(r) of size/4 ONCE and dot only the
	// non-zero column (4x fewer muls, 16x smaller Eq table).
	handled := make([]bool, len(forms))
	type colForm struct {
		formIdx int
		col     int
		coef    fr.Element
	}
	type prefGroup struct {
		prefix []fr.Element
		items  []colForm
	}
	var groups []prefGroup
	if size >= 4 {
		for k, f := range forms {
			if len(f) == 1 && !f[0].AtIndex {
				if col, ok := boolSuffix2(f[0].Point); ok {
					pref := f[0].Point[:len(f[0].Point)-2]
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
					groups[gi].items = append(groups[gi].items, colForm{formIdx: k, col: col, coef: f[0].Coef})
					handled[k] = true
				}
			}
		}
	}
	for _, g := range groups {
		n := size / 4
		eq := polynomial.MultiLin(getFrSlice(n, true))
		eq[0].SetOne()
		if len(g.prefix) > 0 {
			frvec.Eq(eq, g.prefix)
		}
		for _, item := range g.items {
			col := item.col
			km := knownMasks[item.formIdx]
			if col != 0 {
				km |= sparseCol0Mask
			}
			var subTablesBuf [8]polynomial.MultiLin
			var subIdxBuf [8]int
			subTables := subTablesBuf[:0]
			subIdx := subIdxBuf[:0]
			for j, t := range tables {
				if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
					continue
				}
				if len(subTables) < cap(subTables) {
					subTables = append(subTables, t)
					subIdx = append(subIdx, j)
				}
			}
			nSub := len(subTables)
			if nSub == 0 {
				continue
			}
			isOne := item.coef.IsOne()
			var dots []fr.Element
			if len(tables) <= len(subTablesBuf) {
				dots = innerProductStridedMulti(subTables, eq, col)
				for m := range nSub {
					if !isOne {
						dots[m].Mul(&dots[m], &item.coef)
					}
					out[subIdx[m]][item.formIdx] = dots[m]
				}
			} else {
				dots = innerProductStridedMulti(tables, eq, col)
				for j := range tables {
					if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
						continue
					}
					if !isOne {
						dots[j].Mul(&dots[j], &item.coef)
					}
					out[j][item.formIdx] = dots[j]
				}
			}
		}
		putFrSlice(eq)
	}

	// Remaining forms: one weight table per form, fused inner product across all tables.
	evalForm := func(k int) {
		if handled[k] {
			return
		}
		km := knownMasks[k]
		onlyIndex := true
		for _, tm := range forms[k] {
			onlyIndex = onlyIndex && tm.AtIndex
		}
		if !onlyIndex {
			w := polynomial.MultiLin(getFrSlice(size, true))
			var one [1]fr.Element
			one[0].SetOne()
			addForms(w, forms[k:k+1], one[:])
			var subTables [8]polynomial.MultiLin
			var subIdx [8]int
			nSub := 0
			for j, t := range tables {
				if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
					continue
				}
				if j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0 {
					var acc, x fr.Element
					for i := 0; i < size; i += 4 {
						x.Mul(&t[i], &w[i])
						acc.Add(&acc, &x)
					}
					out[j][k] = acc

					continue
				}
				if nSub < len(subTables) {
					subTables[nSub] = t
					subIdx[nSub] = j
					nSub++
				}
			}
			if nSub > 0 && len(tables) <= len(subTables) {
				dots := innerProductMulti(subTables[:nSub], w)
				for m := range nSub {
					out[subIdx[m]][k] = dots[m]
				}
			} else if len(tables) > len(subTables) {
				dots := innerProductMulti(tables, w)
				for j := range tables {
					if j < 64 && (km|sparseCol0Mask)&(uint64(1)<<uint(j)) != 0 {
						continue
					}
					out[j][k] = dots[j]
				}
			}
			putFrSlice(w)

			return
		}
		for j, t := range tables {
			if j < 64 && km&(uint64(1)<<uint(j)) != 0 {
				continue
			}
			out[j][k] = forms[k].value(t)
		}
	}

	if len(forms) < 2 || par.Workers() <= 1 {
		for k := range forms {
			evalForm(k)
		}
	} else {
		par.Range(len(forms), 1, func(start, end int) {
			for k := start; k < end; k++ {
				evalForm(k)
			}
		})
	}

	if mask != nil {
		return out[:nbCommitPolys], out[nbCommitPolys]
	}

	return out, nil
}

// innerProductMulti returns [Σ_i tables[j][i]·w[i]].
func innerProductMulti(tables []polynomial.MultiLin, w []fr.Element) []fr.Element {
	res := make([]fr.Element, len(tables))
	if len(w) < 2*(1<<12) || par.Workers() <= 1 {
		for j, t := range tables {
			res[j] = innerProd(t, w)
		}

		return res
	}
	var mu sync.Mutex
	par.Range(len(w), 1<<12, func(start, end int) {
		var accBuf [8]fr.Element
		var acc []fr.Element
		if len(tables) <= len(accBuf) {
			acc = accBuf[:len(tables)]
		} else {
			acc = make([]fr.Element, len(tables))
		}
		wChunk := w[start:end]
		for j, t := range tables {
			acc[j] = innerProd(t[start:end], wChunk)
		}
		mu.Lock()
		for j := range res {
			res[j].Add(&res[j], &acc[j])
		}
		mu.Unlock()
	})

	return res
}

// innerProductStridedMulti returns [Σ_i tables[j][4*i + col]·eq[i]].
func innerProductStridedMulti(tables []polynomial.MultiLin, eq []fr.Element, col int) []fr.Element {
	res := make([]fr.Element, len(tables))
	if len(eq) < 2*(1<<12) || par.Workers() <= 1 {
		for j, t := range tables {
			res[j] = frvec.InnerProdStrided4(t, eq, col)
		}

		return res
	}
	var mu sync.Mutex
	par.Range(len(eq), 1<<12, func(start, end int) {
		var accBuf [8]fr.Element
		var acc []fr.Element
		if len(tables) <= len(accBuf) {
			acc = accBuf[:len(tables)]
		} else {
			acc = make([]fr.Element, len(tables))
		}
		eqChunk := eq[start:end]
		for j, t := range tables {
			acc[j] = frvec.InnerProdStrided4(t[4*start:4*end], eqChunk, col)
		}
		mu.Lock()
		for j := range res {
			res[j].Add(&res[j], &acc[j])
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

func openQueriesInto(slab *querySlab, cs []*Committed, k int, idx []int) []Query {
	nq := len(idx)
	nt := len(cs)
	if nq == 0 || nt == 0 {
		return make([]Query, nq)
	}
	stride := 1 << k
	totalLeafElems := 0
	totalPathDigests := 0
	totalSaltBytes := 0
	for _, c := range cs {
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
		if cap(slab.pathSlices) < nq*nt {
			slab.pathSlices = make([][]Digest, nq*nt)
		}
		pathSlices = slab.pathSlices[: nq*nt : nq*nt]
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
		pathSlices = make([][]Digest, nq*nt)
		saltSlices = make([][]byte, nq*nt)
		leavesFlat = make([]fr.Element, nq*totalLeafElems)
		pathsFlat = make([]Digest, nq*totalPathDigests)
		if totalSaltBytes > 0 {
			saltsFlat = make([]byte, nq*totalSaltBytes)
		}
	}

	allStd := true
	for _, c := range cs {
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
		q[j].Paths = pathSlices[base : base+nt : base+nt]
		q[j].Salts = saltSlices[base : base+nt : base+nt]
		q[j].StdLeaves = allStd
		for t, c := range cs {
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

			depth := len(c.tree.levels) - 1
			dstPath := pathsFlat[pathOff : pathOff+depth : pathOff+depth]
			pathOff += depth
			pIdx := i
			for lvl := range depth {
				dstPath[lvl] = c.tree.levels[lvl][pIdx^1]
				pIdx >>= 1
			}
			q[j].Paths[t] = dstPath

			if c.saltBuf != nil {
				dstSalt := saltsFlat[saltOff : saltOff+SaltSize : saltOff+SaltSize]
				copy(dstSalt, c.saltBuf[i*SaltSize:(i+1)*SaltSize])
				saltOff += SaltSize
				q[j].Salts[t] = dstSalt
			}
		}
	}

	return q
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
	table polynomial.MultiLin
	salts []byte
}

// Table returns the mask polynomial's hypercube table.
func (s *MaskSeed) Table() polynomial.MultiLin { return s.table }

// SampleMask draws the randomness of a mask polynomial: a uniform table with
// 2^p.NumVars entries and its salts.
func SampleMask(p Params) (*MaskSeed, error) {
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
// was never called (e.g., on an early error path).
func (s *MaskSeed) Release(p Params) {
	if s == nil {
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
	return commit(p, true, s.salts, []polynomial.MultiLin{s.table})
}

// CommitMask samples a mask polynomial and commits to it.
func CommitMask(p Params) (*Committed, error) {
	s, err := SampleMask(p)
	if err != nil {
		return nil, err
	}

	return s.Commit(p)
}

// OpenBatch proves, for all polynomials j of the commitments (in order) and
// all forms k, that forms[k] applied to polynomial j is values[j][k]. The
// transcript must already bind everything the caller's protocol did before.
func OpenBatch(tr Transcript, p Params, cs []*Committed, forms []Form, values [][]fr.Element) (*Proof, error) {
	cm, err := CommitMask(p)
	if err != nil {
		return nil, err
	}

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
	if cm == nil || len(cm.tables) != 1 || cm.saltBuf == nil || len(cm.tables[0]) != 1<<p.NumVars {
		return nil, errors.New("whir: the mask must be one salted polynomial of full size")
	}
	mask := cm.tables[0]
	var tablesIn []polynomial.MultiLin
	roots := make([]Digest, len(cs))
	for i, c := range cs {
		tablesIn = append(tablesIn, c.tables...)
		roots[i] = c.Root
	}
	if err := checkShape(p, len(tablesIn), forms, values); err != nil {
		return nil, err
	}
	bindStatement(tr, roots, forms, values)

	// the mask polynomial: uniform, committed with salted leaves, with an
	// out-of-domain sample of its own; it joins the batch as last polynomial
	arena := proofArenaPool.Get().(*proofArena)
	if len(arena.slabs) < len(p.Rounds) {
		arena.slabs = make([]querySlab, len(p.Rounds))
	}
	proof := &Proof{arena: arena}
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
	oodW := polynomial.MultiLin(getFrSlice(len(mask), true))
	var oneArr [1]fr.Element
	oneArr[0].SetOne()
	addForms(oodW, forms[last:last+1], oneArr[:])
	proof.MaskOOD = make([]fr.Element, len(tablesIn))
	if sparseCol0Mask != 0 && len(allForOOD) <= 8 {
		var denseTables [8]polynomial.MultiLin
		var denseIdx [8]int
		nDense := 0
		for j, tab := range allForOOD {
			if j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0 {
				var acc, x fr.Element
				for i := 0; i < len(oodW); i += 4 {
					x.Mul(&tab[i], &oodW[i])
					acc.Add(&acc, &x)
				}
				if j < len(tablesIn) {
					proof.MaskOOD[j] = acc
				} else {
					proof.MaskValues[last] = acc
				}
			} else {
				denseTables[nDense] = tab
				denseIdx[nDense] = j
				nDense++
			}
		}
		if nDense > 0 {
			dots := innerProductMulti(denseTables[:nDense], oodW)
			for m := range nDense {
				j := denseIdx[m]
				if j < len(tablesIn) {
					proof.MaskOOD[j] = dots[m]
				} else {
					proof.MaskValues[last] = dots[m]
				}
			}
		}
	} else {
		oodDots := innerProductMulti(allForOOD, oodW)
		copy(proof.MaskOOD, oodDots[:len(tablesIn)])
		proof.MaskValues[last] = oodDots[len(tablesIn)]
	}
	tr.AppendElements("whir/mask/values", proof.MaskValues...)
	tr.AppendElements("whir/mask/ood/values", proof.MaskOOD...)
	tablesIn = allForOOD
	cs = append(append([]*Committed(nil), cs...), cm)

	// virtual polynomial ĝ = Σ_j γ^j·f̂_j (Construction 7.4).
	// batch[0] == 1, so start from a copy of tablesIn[0] (no zeroing or mul for j=0).
	batch := powers(tr.Challenge("whir/batch"), len(tablesIn))
	fBuf := getFrSlice(1<<p.NumVars, false)
	defer putFrSlice(fBuf)
	f := polynomial.MultiLin(fBuf)
	copy(f, tablesIn[0])
	if len(f) < 2*(1<<12) || par.Workers() <= 1 {
		var t fr.Element
		for j := 1; j < len(tablesIn); j++ {
			tab := tablesIn[j]
			bj := &batch[j]
			if j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0 {
				for i := 0; i < len(f); i += 4 {
					t.Mul(bj, &tab[i])
					f[i].Add(&f[i], &t)
				}
			} else {
				addScaledVec(f, tab, bj)
			}
		}
	} else {
		par.Range(len(f), 1<<12, func(start, end int) {
			var t fr.Element
			for j := 1; j < len(tablesIn); j++ {
				tab := tablesIn[j]
				bj := &batch[j]
				if j < 64 && sparseCol0Mask&(uint64(1)<<uint(j)) != 0 {
					iStart := (start + 3) &^ 3
					for i := iStart; i < end; i += 4 {
						t.Mul(bj, &tab[i])
						f[i].Add(&f[i], &t)
					}
				} else {
					addScaledVec(f[start:end], tab[start:end], bj)
				}
			}
		})
	}

	// combine the constraints: W = Σ_k γ₀^k · (weight of form k)
	// (Construction 5.5). Reuse oodW directly for forms[last] instead of recomputing eq(mask/ood).
	combine := powers(tr.Challenge("whir/combine"), len(forms))
	w := oodW
	defer putFrSlice(w)
	cLast := &combine[last]
	if len(w) < 2*(1<<12) || par.Workers() <= 1 {
		frvec.MulByConst(w, cLast)
	} else {
		par.Range(len(w), 1<<12, func(start, end int) {
			frvec.MulByConst(w[start:end], cLast)
		})
	}
	if last > 0 {
		addForms(w, forms[:last], combine[:last])
	}
	tables := []polynomial.MultiLin{f, w}

	proof.Initial, _ = sumcheck.ProveRounds(tr, tables, product, p.Rounds[0].Fold)

	prev := cs
	var roundCommitted []*Committed
	defer func() {
		for _, rc := range roundCommitted {
			rc.Release()
		}
	}()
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
		idx := queryIndices(tr, rPrev.Queries, rPrev.Leaves())
		gamma := tr.Challenge("whir/gamma")
		rp.Queries = openQueriesInto(&arena.slabs[i-1], prev, rPrev.Fold, idx)

		// W_i = W_{i−1}(α_{i−1}, ·) + Σ_j γ^(j+1)·eq(pow(z_j), ·)
		// Deduplicate repeated query indices (summing their coefficients).
		coef = gamma
		oodCoef := coef
		uniqIdx := make([]int, 0, len(idx))
		uniqCoefs := make([]fr.Element, 0, len(idx))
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
			eqBuf := getFrSlice(max(1, len(tables[1])/2), false)
			addEqInto(tables[1], eqBuf, z0pow, oodCoef)
			putFrSlice(eqBuf)
			addPowEqsFFT(tables[1], r.NumVars, logLq, uniqIdx, uniqCoefs)
		} else {
			pts := make([][]fr.Element, 0, len(uniqIdx)+1)
			coefs := make([]fr.Element, 0, len(uniqIdx)+1)
			pts, coefs = append(pts, z0pow), append(coefs, oodCoef)
			powFlat := make([]fr.Element, len(uniqIdx)*r.NumVars)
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

		rp.Sumcheck, _ = sumcheck.ProveRounds(tr, tables, product, r.Fold)
		proof.Rounds = append(proof.Rounds, rp)
		prev = []*Committed{cur}
	}

	// final polynomial in clear, then queries on f_{M−1}
	lastRound := p.Rounds[len(p.Rounds)-1]
	proof.Final = tables[0].Clone()
	tr.AppendElements("whir/final", proof.Final...)
	proof.FinalQueries = openQueriesInto(&arena.slabs[len(p.Rounds)-1], prev, lastRound.Fold, queryIndices(tr, lastRound.Queries, lastRound.Leaves()))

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

// verifyScratch holds reusable per-goroutine buffers for verifyBatch so
// repeated verifications do not re-allocate or zero large stack arrays.
type verifyScratch struct {
	caches  [3]merkleCache
	hashBuf [maxStackLeafBuf]byte
	elemBuf [2]fr.Element
	terms   []term
	idxBuf  []int
	valsBuf []fr.Element
	ysBuf   []fr.Element
	seen    []int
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
	vals, ys, err := checkQueriesWithScratch(sc, nil, o, r, idx, queries, alphas)
	if err != nil {
		return nil, nil, err
	}

	return append([]fr.Element(nil), vals...), append([]fr.Element(nil), ys...), nil
}

func checkQueriesWithScratch(sc *verifyScratch, root0Cache *RootCache, o oracle, r Round, idx []int, queries []Query, alphas []fr.Element) ([]fr.Element, []fr.Element, error) {
	if len(queries) != len(idx) {
		return nil, nil, ErrProofShape
	}
	size := 1 << r.Fold
	if cap(sc.valsBuf) < len(idx) {
		sc.valsBuf = make([]fr.Element, len(idx))
	}
	vals := sc.valsBuf[:len(idx)]
	if cap(sc.ysBuf) < len(idx) {
		sc.ysBuf = make([]fr.Element, len(idx))
	}
	ys := sc.ysBuf[:len(idx)]

	var combinedBuf [16]fr.Element
	var combined []fr.Element
	if size <= len(combinedBuf) {
		combined = combinedBuf[:size]
	} else {
		combined = make([]fr.Element, size)
	}
	singleOne := len(o.roots) == 1 && o.widths[0] == 1 && o.coefs[0].IsOne()
	firstOne := len(o.coefs) > 0 && o.coefs[0].IsOne()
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

	var t fr.Element
	for j, ix := range idx {
		q := queries[j]
		if seen != nil {
			if prev := seen[ix]; prev != 0 {
				if queriesEqual(q, queries[prev-1]) {
					vals[j] = vals[prev-1]
					ys[j] = ys[prev-1]

					continue
				}
			}
		}
		if len(q.Leaves) != len(o.roots) || len(q.Paths) != len(o.roots) || len(q.Salts) != len(o.roots) {
			return nil, nil, ErrProofShape
		}
		if singleOne {
			leaf := q.Leaves[0]
			if len(leaf) != size {
				return nil, nil, ErrProofShape
			}
			salt := q.Salts[0]
			if o.salted[0] != (len(salt) == SaltSize) || (!o.salted[0] && len(salt) != 0) {
				return nil, nil, ErrProofShape
			}
			if !o.salted[0] {
				salt = nil
			}
			if !verifyPathWithCache(&caches[0], sc.hashBuf[:], o.roots[0], nbLeaves, ix, leaf, salt, q.Paths[0], q.StdLeaves) {
				return nil, nil, ErrMerkle
			}
			copy(combined, leaf)
			vals[j] = foldLeafInPlace(combined, alphas, r.LogDomain, ix, q.StdLeaves)
			ys[j] = domainElement(r.LogDomain-r.Fold, ix)
			if seen != nil {
				seen[ix] = j + 1
			}

			continue
		}
		if !firstOne {
			clear(combined)
		}
		poly := 0
		for tree := range o.roots {
			leaf := q.Leaves[tree]
			if len(leaf) != o.widths[tree]*size {
				return nil, nil, ErrProofShape
			}
			salt := q.Salts[tree]
			if o.salted[tree] != (len(salt) == SaltSize) || (!o.salted[tree] && len(salt) != 0) {
				return nil, nil, ErrProofShape
			}
			if !o.salted[tree] {
				salt = nil
			}
			if tree == 0 && root0Cache != nil {
				if !verifyPathWithRootCache(root0Cache, &caches[tree], sc.hashBuf[:], o.roots[tree], nbLeaves, ix, leaf, salt, q.Paths[tree], q.StdLeaves) {
					return nil, nil, ErrMerkle
				}
			} else if !verifyPathWithCache(&caches[tree], sc.hashBuf[:], o.roots[tree], nbLeaves, ix, leaf, salt, q.Paths[tree], q.StdLeaves) {
				return nil, nil, ErrMerkle
			}
			// the oracle's value is the combination of the polynomials' values
			for w := range o.widths[tree] {
				if poly == 0 && firstOne {
					copy(combined, leaf[w*size:(w+1)*size])
				} else {
					c := &o.coefs[poly]
					src := leaf[w*size : (w+1)*size]
					_ = combined[size-1]
					for i := range size {
						t.Mul(c, &src[i])
						combined[i].Add(&combined[i], &t)
					}
				}
				poly++
			}
		}
		vals[j] = foldLeafInPlace(combined, alphas, r.LogDomain, ix, q.StdLeaves)
		ys[j] = domainElement(r.LogDomain-r.Fold, ix)
		if seen != nil {
			seen[ix] = j + 1
		}
	}

	return vals, ys, nil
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
	return verifyBatch(tr, p, roots, nbPolys, salted, forms, values, proof, nil, nil)
}

// VerifyBatchWithCache is VerifyBatch that uses root0Cache (if non-nil) to
// accelerate repeated Merkle path verifications against roots[0].
func VerifyBatchWithCache(tr Transcript, p Params, roots []Digest, nbPolys []int, salted []bool, forms []Form, values [][]fr.Element, proof *Proof, root0Cache *RootCache) error {
	return verifyBatch(tr, p, roots, nbPolys, salted, forms, values, proof, nil, root0Cache)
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
	err := verifyBatch(tr, p, roots, nbPolys, salted, forms, values, proof, &r, nil)

	return r, err
}

func verifyBatch(tr Transcript, p Params, roots []Digest, nbPolys []int, salted []bool, forms []Form, values [][]fr.Element, proof *Proof, rec *Revealed, root0Cache *RootCache) error {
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
		verifyScratchPool.Put(sc)
	}()

	bindStatementWithBuf(tr, roots, forms, values, &sc.elemBuf)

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
		sc.idxBuf = queryIndicesInto(sc.idxBuf, tr, rPrev.Queries, rPrev.Leaves())
		idx := sc.idxBuf
		gamma := tr.Challenge("whir/gamma")
		if rec != nil && i == 1 {
			rec.Leaves = append([]int(nil), idx...)
		}

		var rc *RootCache
		if i == 1 {
			rc = root0Cache
		}
		folded, ys, err := checkQueriesWithScratch(sc, rc, prev, rPrev, idx, rp.Queries, alphas)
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
	sc.idxBuf = queryIndicesInto(sc.idxBuf, tr, last.Queries, last.Leaves())
	idx := sc.idxBuf
	if rec != nil && len(p.Rounds) == 1 {
		rec.Leaves = append([]int(nil), idx...)
	}
	var finalRC *RootCache
	if len(p.Rounds) == 1 {
		finalRC = root0Cache
	}
	folded, ys, err := checkQueriesWithScratch(sc, finalRC, prev, last, idx, proof.FinalQueries, alphas)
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
