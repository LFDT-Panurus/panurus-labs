/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/bits"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/gvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/transcript"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/internal/fastsha256"
)

// ErrInvalidProof is returned when a Goldilocks WHIR proof fails verification.
var ErrInvalidProof = errors.New("goldilocks/whir: invalid proof")

// Term is one summand of a linear form: Coef * f̂(Point), or Coef * f[Index]
// when AtIndex is true (used for CBIP pad constraints).
type Term struct {
	Coef    e4.E4
	Point   []e4.E4
	Index   int
	AtIndex bool
}

// Form is a linear form on a multilinear table of size 2^m.
type Form []Term

// At returns the single-point evaluation form f̂(point).
func At(point []e4.E4) Form {
	return Form{{Coef: e4.One(), Point: point}}
}

// EvalBase evaluates form f on base-field table t ∈ F_p^{2^m}.
func (f Form) EvalBase(t []fr.Element) e4.E4 {
	var res, x, term e4.E4
	for _, tm := range f {
		if tm.AtIndex {
			x.SetBase(&t[tm.Index])
		} else {
			x = EvalMultiLinBase(t, tm.Point)
		}
		term.Mul(&x, &tm.Coef)
		res.Add(&res, &term)
	}

	return res
}

// EvalE4 evaluates form f on extension-field table t ∈ F_{p^4}^{2^m}.
func (f Form) EvalE4(t []e4.E4) e4.E4 {
	var res, x, term e4.E4
	for _, tm := range f {
		if tm.AtIndex {
			x = t[tm.Index]
		} else {
			x = EvalMultiLinE4(t, tm.Point)
		}
		term.Mul(&x, &tm.Coef)
		res.Add(&res, &term)
	}

	return res
}

// CommittedBase is the prover's commitment to one or more base-field
// polynomials (e.g., preprocessed Q/C/S or salted witness W).
type CommittedBase struct {
	Root      Digest
	Tables    [][]fr.Element
	codewords [][]fr.Element
	tree      *merkleTree
	saltBuf   []byte // nil if unsalted
	k0        int
	logDomain int
}

// Release wipes and releases secret buffers on a salted CommittedBase.
func (c *CommittedBase) Release() {
	if c == nil {
		return
	}
	for i := range c.codewords {
		putBaseSlab(c.codewords[i], c.logDomain)
		c.codewords[i] = nil
	}
	if c.saltBuf != nil {
		clear(c.saltBuf)
		c.saltBuf = nil
	}
	c.tree = nil
}

// CommittedE4 is the prover's commitment to a single F_{p^4} polynomial
// (Round-0 salted ZK mask M, or unsalted folded rounds f_1..f_{M-1}).
type CommittedE4 struct {
	Root      Digest
	Table     []e4.E4
	codeword  []e4.E4
	tree      *merkleTree
	saltBuf   []byte
	k         int
	logDomain int
}

// Release wipes and releases secret buffers on a CommittedE4.
func (c *CommittedE4) Release() {
	if c == nil {
		return
	}
	clear(c.Table)
	putE4Slab(c.codeword, c.logDomain)
	if c.saltBuf != nil {
		clear(c.saltBuf)
		c.saltBuf = nil
	}
	c.Table = nil
	c.codeword = nil
	c.tree = nil
}

// CommitBase commits to one or more base-field polynomials in one unsalted
// Merkle tree (used for preprocessed setup polynomials Q, C, S).
func CommitBase(params Params, tables ...[]fr.Element) (*CommittedBase, error) {
	return commitBase(params, false, tables...)
}

// CommitBaseSalted commits to one base-field polynomial with fresh 32-byte
// per-leaf salts (used for HVZK witness W).
func CommitBaseSalted(params Params, table []fr.Element) (*CommittedBase, error) {
	return commitBase(params, true, table)
}

func commitBase(params Params, salted bool, tables ...[]fr.Element) (*CommittedBase, error) {
	if len(tables) == 0 || len(params.Rounds) == 0 {
		return nil, errors.New("goldilocks/whir: empty tables or params")
	}
	r0 := params.Rounds[0]
	nTable := 1 << params.NumVars
	codewords := make([][]fr.Element, len(tables))
	for i, t := range tables {
		if len(t) != nTable {
			return nil, errors.Errorf("goldilocks/whir: table %d len %d != %d", i, len(t), nTable)
		}
		codewords[i] = encodeBase(t, r0.LogDomain)
	}
	leaves := r0.Leaves()
	leafLen := 1 << r0.Fold
	var saltBuf []byte
	if salted {
		var err error
		saltBuf, err = sampleSalts(leaves)
		if err != nil {
			return nil, err
		}
	}
	digests := make([]Digest, leaves)
	par.Range(leaves, 256, func(start, end int) {
		leafA := make([]fr.Element, len(tables)*leafLen)
		leafB := make([]fr.Element, len(tables)*leafLen)
		var bufA, bufB []byte
		defer func() {
			clear(leafA)
			clear(leafB)
			if salted {
				clear(bufA)
				clear(bufB)
			}
		}()
		fill := func(dst []fr.Element, idx int) {
			pos := 0
			for p := range tables {
				cw := codewords[p]
				for j := range leafLen {
					dst[pos] = cw[idx+j*leaves]
					pos++
				}
			}
		}
		idx := start
		for ; idx+1 < end; idx += 2 {
			fill(leafA, idx)
			fill(leafB, idx+1)
			var saltA, saltB []byte
			if salted {
				saltA = saltBuf[idx*SaltSize : (idx+1)*SaltSize]
				saltB = saltBuf[(idx+1)*SaltSize : (idx+2)*SaltSize]
			}
			bufA = fillBaseLeafBuf(bufA, leafA, saltA)
			bufB = fillBaseLeafBuf(bufB, leafB, saltB)
			digests[idx], digests[idx+1] = fastsha256.Sum256Pair(bufA, bufB)
		}
		if idx < end {
			fill(leafA, idx)
			var saltA []byte
			if salted {
				saltA = saltBuf[idx*SaltSize : (idx+1)*SaltSize]
			}
			bufA = fillBaseLeafBuf(bufA, leafA, saltA)
			digests[idx] = fastsha256.Sum256(bufA)
		}
	})
	tree := buildMerkleTree(digests)

	return &CommittedBase{
		Root:      tree.root(),
		Tables:    tables,
		codewords: codewords,
		tree:      tree,
		saltBuf:   saltBuf,
		k0:        r0.Fold,
		logDomain: r0.LogDomain,
	}, nil
}

// SampleAndCommitMask samples a uniform full-size F_{p^4} ZK mask M ([CFW26]
// Construction 7.2) and commits to it with salted Round-0 Merkle leaves.
func SampleAndCommitMask(params Params) (*CommittedE4, error) {
	if len(params.Rounds) == 0 {
		return nil, errors.New("goldilocks/whir: empty params")
	}
	n := 1 << params.NumVars
	table := make([]e4.E4, n)
	// Draw uniform 64-bit limbs in one CSPRNG read with rejection sampling for
	// values >= p (p = 2^64 - 2^32 + 1, so rejection probability is ~2^-32).
	const goldilocksP uint64 = 0xffffffff00000001
	raw := make([]byte, n*4*8)
	defer clear(raw)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		clear(table)

		return nil, err
	}
	var fallback [8]byte
	nextLimb := func(off int) (uint64, error) {
		u := binary.LittleEndian.Uint64(raw[off : off+8])
		for u >= goldilocksP {
			if _, err := io.ReadFull(rand.Reader, fallback[:]); err != nil {
				return 0, err
			}
			u = binary.LittleEndian.Uint64(fallback[:])
		}

		return u, nil
	}
	for i := range n {
		base := i * 32
		u0, err := nextLimb(base)
		if err != nil {
			clear(table)

			return nil, err
		}
		u1, err := nextLimb(base + 8)
		if err != nil {
			clear(table)

			return nil, err
		}
		u2, err := nextLimb(base + 16)
		if err != nil {
			clear(table)

			return nil, err
		}
		u3, err := nextLimb(base + 24)
		if err != nil {
			clear(table)

			return nil, err
		}
		table[i].B0.A0.SetUint64(u0)
		table[i].B0.A1.SetUint64(u1)
		table[i].B1.A0.SetUint64(u2)
		table[i].B1.A1.SetUint64(u3)
	}
	clear(fallback[:])

	return commitE4(table, params.Rounds[0].LogDomain, params.Rounds[0].Fold, true)
}

func commitE4(table []e4.E4, logDomain, k int, salted bool) (*CommittedE4, error) {
	cw := encodeE4(table, logDomain)
	leaves := 1 << (logDomain - k)
	leafLen := 1 << k
	var saltBuf []byte
	if salted {
		var err error
		saltBuf, err = sampleSalts(leaves)
		if err != nil {
			clear(cw)

			return nil, err
		}
	}
	digests := make([]Digest, leaves)
	par.Range(leaves, 256, func(start, end int) {
		leafA := make([]e4.E4, leafLen)
		leafB := make([]e4.E4, leafLen)
		var bufA, bufB []byte
		defer func() {
			clear(leafA)
			clear(leafB)
			if salted {
				clear(bufA)
				clear(bufB)
			}
		}()
		idx := start
		for ; idx+1 < end; idx += 2 {
			for j := range leafLen {
				leafA[j] = cw[idx+j*leaves]
				leafB[j] = cw[idx+1+j*leaves]
			}
			var saltA, saltB []byte
			if salted {
				saltA = saltBuf[idx*SaltSize : (idx+1)*SaltSize]
				saltB = saltBuf[(idx+1)*SaltSize : (idx+2)*SaltSize]
			}
			bufA = fillE4LeafBuf(bufA, leafA, saltA)
			bufB = fillE4LeafBuf(bufB, leafB, saltB)
			digests[idx], digests[idx+1] = fastsha256.Sum256Pair(bufA, bufB)
		}
		if idx < end {
			for j := range leafLen {
				leafA[j] = cw[idx+j*leaves]
			}
			var saltA []byte
			if salted {
				saltA = saltBuf[idx*SaltSize : (idx+1)*SaltSize]
			}
			bufA = fillE4LeafBuf(bufA, leafA, saltA)
			digests[idx] = fastsha256.Sum256(bufA)
		}
	})
	tree := buildMerkleTree(digests)

	return &CommittedE4{
		Root:      tree.root(),
		Table:     table,
		codeword:  cw,
		tree:      tree,
		saltBuf:   saltBuf,
		k:         k,
		logDomain: logDomain,
	}, nil
}

// SumcheckRound holds (s(1), s(2)) for one degree-2 WHIR sumcheck round
// (s(0) = claim - s(1) is derived by the verifier).
type SumcheckRound struct {
	S1, S2 e4.E4
}

// BaseOpening holds the Octopus-authenticated Round-0 leaves for base-field
// trees and the salted E4 mask tree.
type BaseOpening struct {
	BaseLeaves  [][][]fr.Element // [tree][query][nbPolys * 2^k0]
	BaseSalts   [][][]byte       // [tree][query] (empty if unsalted)
	BaseOctopus [][]Digest       // [tree] deduplicated co-path digests
	MaskLeaves  [][]e4.E4        // [query][2^k0]
	MaskSalts   [][]byte         // [query] (32 bytes)
	MaskOctopus []Digest
}

// E4Opening holds the Octopus-authenticated leaves for a single folded E4 tree.
type E4Opening struct {
	Leaves  [][]e4.E4 // [query][2^k]
	Octopus []Digest
}

// RoundProof holds messages for iteration i >= 1.
type RoundProof struct {
	Root     Digest
	OOD      e4.E4
	Sumcheck []SumcheckRound
	BaseOpen *BaseOpening // non-nil only when i == 1 (opens Round 0)
	E4Open   *E4Opening   // non-nil when i > 1 (opens Round i-1)
}

// Proof is a batched, HVZK, Octopus-authenticated Goldilocks WHIR opening proof.
type Proof struct {
	MaskRoot   Digest
	MaskValues []e4.E4
	Round0SC   []SumcheckRound
	Rounds     []RoundProof // len == len(params.Rounds) - 1
	Final      []e4.E4      // len == 1 << params.FinalVars
	FinalBase  *BaseOpening // non-nil iff len(params.Rounds) == 1
	FinalE4    *E4Opening   // non-nil iff len(params.Rounds) > 1
}

// bindStatement absorbs roots, forms, values, and maskValues into tr in a
// SINGLE batched SHA-256 call (eliminating per-term transcript overhead).
func bindStatement(tr *transcript.Transcript, roots []Digest, maskRoot Digest, forms []Form, values [][]e4.E4, maskValues []e4.E4) {
	// Estimate capacity to avoid reallocations.
	est := (len(roots)+1)*32 + len(maskValues)*e4.Bytes + 64
	for _, f := range forms {
		est += 4 + len(f)*(e4.Bytes+9)
	}
	for _, row := range values {
		est += len(row) * e4.Bytes
	}
	buf := make([]byte, 0, est)
	for i := range roots {
		buf = append(buf, roots[i][:]...)
	}
	buf = append(buf, maskRoot[:]...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(forms))) //nolint:gosec // bounded
	for _, f := range forms {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(f))) //nolint:gosec // bounded
		for _, tm := range f {
			cb := tm.Coef.Bytes()
			buf = append(buf, cb[:]...)
			if tm.AtIndex {
				buf = append(buf, 1)
				buf = binary.BigEndian.AppendUint64(buf, uint64(tm.Index)) //nolint:gosec // non-negative
			} else {
				buf = append(buf, 0)
				buf = binary.BigEndian.AppendUint32(buf, uint32(len(tm.Point))) //nolint:gosec // bounded
				for j := range tm.Point {
					pb := tm.Point[j].Bytes()
					buf = append(buf, pb[:]...)
				}
			}
		}
	}
	for _, row := range values {
		for j := range row {
			vb := row[j].Bytes()
			buf = append(buf, vb[:]...)
		}
	}
	for j := range maskValues {
		mb := maskValues[j].Bytes()
		buf = append(buf, mb[:]...)
	}
	tr.Append("whir/statement", buf)
}

func sampleQueryIndices(tr *transcript.Transcript, label string, count, nLeaves int) []int {
	raw := tr.ChallengeBytes(label, count*8)
	mask := uint64(nLeaves - 1) //nolint:gosec // power of two >= 1
	idxs := make([]int, count)
	for i := range count {
		u := binary.BigEndian.Uint64(raw[i*8 : (i+1)*8])
		idxs[i] = int(u & mask) //nolint:gosec // < nLeaves
	}

	return idxs
}

func addScaledEqFactored(w []e4.E4, pt []e4.E4, c e4.E4) {
	m := len(pt)
	if m <= 10 {
		eq := make([]e4.E4, len(w))
		gvec.Eq(eq, pt)
		gvec.AddScaled(w, eq, c)

		return
	}
	mLo := m / 2
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi
	eqLo := make([]e4.E4, nLo)
	eqHi := make([]e4.E4, nHi)
	gvec.Eq(eqLo, pt[:mLo])
	gvec.Eq(eqHi, pt[mLo:])
	par.Range(nHi, max(1, nHi/max(1, par.Workers())), func(h0, h1 int) {
		var rowScale, prod e4.E4
		for hi := h0; hi < h1; hi++ {
			rowScale.Mul(&c, &eqHi[hi])
			dst := w[hi*nLo : (hi+1)*nLo]
			for lo := range nLo {
				prod.Mul(&eqLo[lo], &rowScale)
				dst[lo].Add(&dst[lo], &prod)
			}
		}
	})
}

func evalFormWeights(w []e4.E4, forms []Form, gammaForm e4.E4) {
	scale := e4.One()
	var c e4.E4
	for _, f := range forms {
		for _, tm := range f {
			c.Mul(&scale, &tm.Coef)
			if tm.AtIndex {
				w[tm.Index].Add(&w[tm.Index], &c)
			} else {
				addScaledEqFactored(w, tm.Point, c)
			}
		}
		scale.Mul(&scale, &gammaForm)
	}
}

func evalFormAtPoint(f Form, pt []e4.E4) e4.E4 {
	var res, val, term e4.E4
	one := e4.One()
	// Precompute 4-bit eq chunk tables when evaluating large AtIndex forms
	// (e.g. CBIP pad constraints with hundreds of AtIndex terms).
	var chunks [][16]e4.E4
	if len(f) >= 8 {
		nChunks := (len(pt) + 3) / 4
		chunks = make([][16]e4.E4, nChunks)
		for c := range nChunks {
			lo := c * 4
			hi := min(lo+4, len(pt))
			gvec.Eq(chunks[c][:1<<(hi-lo)], pt[lo:hi])
		}
	}
	for _, tm := range f {
		if tm.AtIndex {
			if chunks != nil {
				val = chunks[0][tm.Index&0xf]
				for c := 1; c < len(chunks); c++ {
					val.Mul(&val, &chunks[c][(tm.Index>>(4*uint(c)))&0xf])
				}
			} else {
				val = eqIndex(pt, tm.Index, one)
			}
		} else {
			val = eqPoints(pt, tm.Point, one)
		}
		term.Mul(&val, &tm.Coef)
		res.Add(&res, &term)
	}

	return res
}

func eqPoints(a, b []e4.E4, one e4.E4) e4.E4 {
	res := one
	var ab, na, nb, nanb, factor e4.E4
	for i := range a {
		ab.Mul(&a[i], &b[i])
		na.Sub(&one, &a[i])
		nb.Sub(&one, &b[i])
		nanb.Mul(&na, &nb)
		factor.Add(&ab, &nanb)
		res.Mul(&res, &factor)
	}

	return res
}

func eqIndex(pt []e4.E4, idx int, one e4.E4) e4.E4 {
	res := one
	var factor e4.E4
	for i := range pt {
		bit := (idx >> uint(i)) & 1
		if bit == 1 {
			factor = pt[i]
		} else {
			factor.Sub(&one, &pt[i])
		}
		res.Mul(&res, &factor)
	}

	return res
}

// EvaluationsWithMask computes values[poly][form] for all base-field committed
// polynomials and maskValues[form] for mask M, fusing 2D-factorized eq tables
// across all polynomials for each single-point At(pt) form.
func EvaluationsWithMask(committed []*CommittedBase, mask *CommittedE4, forms []Form) ([][]e4.E4, []e4.E4) {
	var allTables [][]fr.Element
	for _, c := range committed {
		allTables = append(allTables, c.Tables...)
	}
	totalPolys := len(allTables)
	values := make([][]e4.E4, totalPolys)
	for p := range totalPolys {
		values[p] = make([]e4.E4, len(forms))
	}
	maskValues := make([]e4.E4, len(forms))

	for k, f := range forms {
		if len(f) == 1 && !f[0].AtIndex && f[0].Coef.IsOne() && len(f[0].Point) > 10 {
			pt := f[0].Point
			m := len(pt)
			mLo := m / 2
			mHi := m - mLo
			nLo := 1 << mLo
			nHi := 1 << mHi
			eqLo := make([]e4.E4, nLo)
			eqHi := make([]e4.E4, nHi)
			gvec.Eq(eqLo, pt[:mLo])
			gvec.Eq(eqHi, pt[mLo:])

			chunks := min(par.Workers(), max(1, nHi/8))
			partials := make([][]e4.E4, chunks)
			for c := range chunks {
				partials[c] = make([]e4.E4, totalPolys+1)
			}
			par.Range(chunks, 1, func(cStart, cEnd int) {
				var rowSum, prod e4.E4
				for c := cStart; c < cEnd; c++ {
					h0 := c * nHi / chunks
					h1 := (c + 1) * nHi / chunks
					loc := partials[c]
					for hi := h0; hi < h1; hi++ {
						base := hi * nLo
						eh := eqHi[hi]
						for p, t := range allTables {
							rowSum = e4.E4{}
							for lo := range nLo {
								prod.MulByBase(&eqLo[lo], &t[base+lo])
								rowSum.Add(&rowSum, &prod)
							}
							prod.Mul(&rowSum, &eh)
							loc[p].Add(&loc[p], &prod)
						}
						rowSum = e4.E4{}
						mt := mask.Table[base : base+nLo]
						for lo := range nLo {
							prod.Mul(&mt[lo], &eqLo[lo])
							rowSum.Add(&rowSum, &prod)
						}
						prod.Mul(&rowSum, &eh)
						loc[totalPolys].Add(&loc[totalPolys], &prod)
					}
				}
			})
			for c := range chunks {
				for p := range totalPolys {
					values[p][k].Add(&values[p][k], &partials[c][p])
				}
				maskValues[k].Add(&maskValues[k], &partials[c][totalPolys])
			}

			continue
		}
		for p, t := range allTables {
			values[p][k] = f.EvalBase(t)
		}
		maskValues[k] = f.EvalE4(mask.Table)
	}

	return values, maskValues
}

// OpenBatchWithMask produces a batched, HVZK, Octopus-authenticated WHIR proof.
func OpenBatchWithMask(
	tr *transcript.Transcript,
	params Params,
	committed []*CommittedBase,
	forms []Form,
	values [][]e4.E4,
	maskValues []e4.E4,
	mask *CommittedE4,
) (*Proof, error) {
	roots := make([]Digest, len(committed))
	for i, c := range committed {
		roots[i] = c.Root
	}
	bindStatement(tr, roots, mask.Root, forms, values, maskValues)

	gammaPoly := tr.Challenge("whir/batch")
	gammaForm := tr.Challenge("whir/combine")

	n := 1 << params.NumVars
	h := make([]e4.E4, n)
	defer clear(h)

	// h = Σ_p gammaPoly^p * f_p + gammaPoly^s * M
	powPoly := e4.One()
	for _, c := range committed {
		for _, t := range c.Tables {
			gvec.AddScaledBase(h, t, powPoly)
			powPoly.Mul(&powPoly, &gammaPoly)
		}
	}
	gvec.AddScaled(h, mask.Table, powPoly)

	// Combined weight W and initial claim sigma.
	w := make([]e4.E4, n)
	evalFormWeights(w, forms, gammaForm)

	var claim e4.E4
	powForm := e4.One()
	for k := range forms {
		var combinedVal, term e4.E4
		pp := e4.One()
		for p := range values {
			term.Mul(&values[p][k], &pp)
			combinedVal.Add(&combinedVal, &term)
			pp.Mul(&pp, &gammaPoly)
		}
		term.Mul(&maskValues[k], &pp)
		combinedVal.Add(&combinedVal, &term)

		term.Mul(&combinedVal, &powForm)
		claim.Add(&claim, &term)
		powForm.Mul(&powForm, &gammaForm)
	}

	proof := &Proof{
		MaskRoot:   mask.Root,
		MaskValues: append([]e4.E4(nil), maskValues...),
		Rounds:     make([]RoundProof, 0, len(params.Rounds)-1),
	}

	runSumcheck := func(k int, label string) ([]SumcheckRound, []e4.E4) {
		sc := make([]SumcheckRound, k)
		alphas := make([]e4.E4, k)
		for s := range k {
			s1, s2 := gvec.ProductEval12(h, w)
			sc[s] = SumcheckRound{S1: s1, S2: s2}
			tr.AppendE4(label, s1, s2)
			alpha := tr.Challenge(label + "/alpha")
			alphas[s] = alpha
			claim = evalDeg2(claim, s1, s2, alpha)
			gvec.Fold(h, h, alpha)
			gvec.Fold(w, w, alpha)
			h = h[:len(h)/2]
			w = w[:len(w)/2]
		}

		return sc, alphas
	}

	openRound0 := func(idxs []int) *BaseOpening {
		r0 := params.Rounds[0]
		leaves := r0.Leaves()
		leafLen := 1 << r0.Fold
		bo := &BaseOpening{
			BaseLeaves:  make([][][]fr.Element, len(committed)),
			BaseSalts:   make([][][]byte, len(committed)),
			BaseOctopus: make([][]Digest, len(committed)),
			MaskLeaves:  make([][]e4.E4, len(idxs)),
			MaskSalts:   make([][]byte, len(idxs)),
			MaskOctopus: mask.tree.openOctopus(idxs),
		}
		for ti, c := range committed {
			bo.BaseLeaves[ti] = make([][]fr.Element, len(idxs))
			bo.BaseSalts[ti] = make([][]byte, len(idxs))
			bo.BaseOctopus[ti] = c.tree.openOctopus(idxs)
			for qi, idx := range idxs {
				leaf := make([]fr.Element, len(c.codewords)*leafLen)
				pos := 0
				for p := range c.codewords {
					cw := c.codewords[p]
					for j := range leafLen {
						leaf[pos] = cw[idx+j*leaves]
						pos++
					}
				}
				bo.BaseLeaves[ti][qi] = leaf
				if c.saltBuf != nil {
					s := make([]byte, SaltSize)
					copy(s, c.saltBuf[idx*SaltSize:(idx+1)*SaltSize])
					bo.BaseSalts[ti][qi] = s
				}
			}
		}
		for qi, idx := range idxs {
			ml := make([]e4.E4, leafLen)
			for j := range leafLen {
				ml[j] = mask.codeword[idx+j*leaves]
			}
			bo.MaskLeaves[qi] = ml
			s := make([]byte, SaltSize)
			copy(s, mask.saltBuf[idx*SaltSize:(idx+1)*SaltSize])
			bo.MaskSalts[qi] = s
		}

		return bo
	}

	openE4Round := func(prev *CommittedE4, idxs []int) *E4Opening {
		leaves := 1 << (prev.logDomain - prev.k)
		leafLen := 1 << prev.k
		eo := &E4Opening{
			Leaves:  make([][]e4.E4, len(idxs)),
			Octopus: prev.tree.openOctopus(idxs),
		}
		for qi, idx := range idxs {
			lf := make([]e4.E4, leafLen)
			for j := range leafLen {
				lf[j] = prev.codeword[idx+j*leaves]
			}
			eo.Leaves[qi] = lf
		}

		return eo
	}

	// Round 0 sumcheck
	var prevAlphas []e4.E4
	proof.Round0SC, prevAlphas = runSumcheck(params.Rounds[0].Fold, "whir/sc/0")
	_ = prevAlphas

	var prevCommitted *CommittedE4
	defer func() {
		if prevCommitted != nil {
			prevCommitted.Release()
		}
	}()

	for i := 1; i < len(params.Rounds); i++ {
		r := params.Rounds[i]
		prevR := params.Rounds[i-1]

		// Commit folded polynomial h onto L_i
		curCommitted, err := commitE4(append([]e4.E4(nil), h...), r.LogDomain, r.Fold, false)
		if err != nil {
			return nil, err
		}
		tr.Append("whir/round/root", curCommitted.Root[:])
		zOOD := tr.Challenge("whir/round/ood")
		oodPt := Pow(zOOD, r.NumVars)
		yOOD := EvalMultiLinE4(h, oodPt)
		tr.AppendE4("whir/round/ood_val", yOOD)

		idxs := sampleQueryIndices(tr, "whir/round/queries", prevR.Queries, prevR.Leaves())
		rp := RoundProof{
			Root: curCommitted.Root,
			OOD:  yOOD,
		}
		if i == 1 {
			rp.BaseOpen = openRound0(idxs)
		} else {
			rp.E4Open = openE4Round(prevCommitted, idxs)
		}
		if prevCommitted != nil {
			prevCommitted.Release()
		}
		prevCommitted = curCommitted

		// Shift constraints: OOD + t_{i-1} folded query points.
		gammaShift := tr.Challenge("whir/round/shift")
		scale := gammaShift
		eq := make([]e4.E4, len(w))
		gvec.Eq(eq, oodPt)
		gvec.AddScaled(w, eq, scale)
		var term e4.E4
		term.Mul(&yOOD, &scale)
		claim.Add(&claim, &term)

		prevDR := getDomainRoots(prevR.LogDomain)
		for _, idx := range idxs {
			scale.Mul(&scale, &gammaShift)
			z := e4.FromBase(powFr(prevDR.gen, uint64(idx)<<uint(prevR.Fold))) //nolint:gosec // non-negative
			qPt := Pow(z, r.NumVars)
			qVal := EvalMultiLinE4(h, qPt)
			gvec.Eq(eq, qPt)
			gvec.AddScaled(w, eq, scale)
			term.Mul(&qVal, &scale)
			claim.Add(&claim, &term)
		}

		rp.Sumcheck, _ = runSumcheck(r.Fold, "whir/sc")
		proof.Rounds = append(proof.Rounds, rp)
	}

	// Final polynomial in clear
	proof.Final = append([]e4.E4(nil), h...)
	tr.AppendE4("whir/final", proof.Final...)
	lastR := params.Rounds[len(params.Rounds)-1]
	finalIdxs := sampleQueryIndices(tr, "whir/final/queries", lastR.Queries, lastR.Leaves())
	if len(params.Rounds) == 1 {
		proof.FinalBase = openRound0(finalIdxs)
	} else {
		proof.FinalE4 = openE4Round(prevCommitted, finalIdxs)
	}

	return proof, nil
}

// VerifyBatchWithCache verifies a batched Goldilocks WHIR opening proof.
func VerifyBatchWithCache(
	tr *transcript.Transcript,
	params Params,
	roots []Digest,
	nbPolys []int,
	salted []bool,
	forms []Form,
	values [][]e4.E4,
	proof *Proof,
	rc0 *RootCache,
) error {
	if proof == nil || len(params.Rounds) == 0 || len(roots) != len(nbPolys) || len(roots) != len(salted) {
		return ErrInvalidProof
	}
	totalPolys := 0
	for _, n := range nbPolys {
		totalPolys += n
	}
	if len(values) != totalPolys || len(proof.MaskValues) != len(forms) ||
		len(proof.Rounds) != len(params.Rounds)-1 || len(proof.Final) != 1<<params.FinalVars {
		return ErrInvalidProof
	}
	for _, row := range values {
		if len(row) != len(forms) {
			return ErrInvalidProof
		}
	}

	bindStatement(tr, roots, proof.MaskRoot, forms, values, proof.MaskValues)
	gammaPoly := tr.Challenge("whir/batch")
	gammaForm := tr.Challenge("whir/combine")

	var claim e4.E4
	powForm := e4.One()
	for k := range forms {
		var combinedVal, term e4.E4
		pp := e4.One()
		for p := range values {
			term.Mul(&values[p][k], &pp)
			combinedVal.Add(&combinedVal, &term)
			pp.Mul(&pp, &gammaPoly)
		}
		term.Mul(&proof.MaskValues[k], &pp)
		combinedVal.Add(&combinedVal, &term)
		term.Mul(&combinedVal, &powForm)
		claim.Add(&claim, &term)
		powForm.Mul(&powForm, &gammaForm)
	}

	verifySC := func(sc []SumcheckRound, k int, label string) ([]e4.E4, error) {
		if len(sc) != k {
			return nil, ErrInvalidProof
		}
		alphas := make([]e4.E4, k)
		for s := range k {
			tr.AppendE4(label, sc[s].S1, sc[s].S2)
			alpha := tr.Challenge(label + "/alpha")
			alphas[s] = alpha
			claim = evalDeg2(claim, sc[s].S1, sc[s].S2, alpha)
		}

		return alphas, nil
	}

	verifyBaseOpening := func(bo *BaseOpening, idxs []int, alphas []e4.E4) ([]e4.E4, error) {
		r0 := params.Rounds[0]
		depth := r0.LogDomain - r0.Fold
		leafLen := 1 << r0.Fold
		if bo == nil || len(bo.BaseLeaves) != len(roots) || len(bo.BaseSalts) != len(roots) ||
			len(bo.BaseOctopus) != len(roots) || len(bo.MaskLeaves) != len(idxs) || len(bo.MaskSalts) != len(idxs) {
			return nil, ErrInvalidProof
		}
		// Verify Merkle trees for each base commitment.
		for ti := range roots {
			if len(bo.BaseLeaves[ti]) != len(idxs) || len(bo.BaseSalts[ti]) != len(idxs) {
				return nil, ErrInvalidProof
			}
			digests := make([]Digest, len(idxs))
			wantLen := nbPolys[ti] * leafLen
			for qi := range idxs {
				if len(bo.BaseLeaves[ti][qi]) != wantLen {
					return nil, ErrInvalidProof
				}
				if salted[ti] {
					if len(bo.BaseSalts[ti][qi]) != SaltSize {
						return nil, ErrInvalidProof
					}
				} else if len(bo.BaseSalts[ti][qi]) != 0 {
					return nil, ErrInvalidProof
				}
				digests[qi] = hashBaseLeaf(bo.BaseLeaves[ti][qi], bo.BaseSalts[ti][qi])
			}
			var rc *RootCache
			if ti == 0 {
				rc = rc0
			}
			if err := verifyOctopus(roots[ti], depth, idxs, digests, bo.BaseOctopus[ti], rc); err != nil {
				return nil, err
			}
		}
		// Verify salted E4 mask Merkle tree.
		maskDigs := make([]Digest, len(idxs))
		for qi := range idxs {
			if len(bo.MaskLeaves[qi]) != leafLen || len(bo.MaskSalts[qi]) != SaltSize {
				return nil, ErrInvalidProof
			}
			maskDigs[qi] = hashE4Leaf(bo.MaskLeaves[qi], bo.MaskSalts[qi])
		}
		if err := verifyOctopus(proof.MaskRoot, depth, idxs, maskDigs, bo.MaskOctopus, nil); err != nil {
			return nil, err
		}

		// Combine leaves with gammaPoly and fold each query coset.
		folded := make([]e4.E4, len(idxs))
		comb := make([]e4.E4, leafLen)
		var term e4.E4
		for qi, idx := range idxs {
			clear(comb)
			pp := e4.One()
			for ti := range roots {
				raw := bo.BaseLeaves[ti][qi]
				for p := range nbPolys[ti] {
					slice := raw[p*leafLen : (p+1)*leafLen]
					for j := range leafLen {
						term.MulByBase(&pp, &slice[j])
						comb[j].Add(&comb[j], &term)
					}
					pp.Mul(&pp, &gammaPoly)
				}
			}
			ml := bo.MaskLeaves[qi]
			for j := range leafLen {
				term.Mul(&ml[j], &pp)
				comb[j].Add(&comb[j], &term)
			}
			folded[qi] = foldLeafE4(comb, idx, r0.LogDomain, r0.Fold, alphas)
		}

		return folded, nil
	}

	verifyE4Opening := func(eo *E4Opening, root Digest, r Round, idxs []int, alphas []e4.E4) ([]e4.E4, error) {
		depth := r.LogDomain - r.Fold
		leafLen := 1 << r.Fold
		if eo == nil || len(eo.Leaves) != len(idxs) {
			return nil, ErrInvalidProof
		}
		digs := make([]Digest, len(idxs))
		for qi := range idxs {
			if len(eo.Leaves[qi]) != leafLen {
				return nil, ErrInvalidProof
			}
			digs[qi] = hashE4Leaf(eo.Leaves[qi], nil)
		}
		if err := verifyOctopus(root, depth, idxs, digs, eo.Octopus, nil); err != nil {
			return nil, err
		}
		folded := make([]e4.E4, len(idxs))
		for qi, idx := range idxs {
			folded[qi] = foldLeafE4(eo.Leaves[qi], idx, r.LogDomain, r.Fold, alphas)
		}

		return folded, nil
	}

	// Track all folding challenges and shift constraints for final weight evaluation.
	allAlphas := make([]e4.E4, 0, params.NumVars-params.FinalVars)
	type shiftConstraint struct {
		roundOffset int // number of variables already folded
		z           e4.E4
		scale       e4.E4
	}
	var shifts []shiftConstraint

	prevAlphas, err := verifySC(proof.Round0SC, params.Rounds[0].Fold, "whir/sc/0")
	if err != nil {
		return err
	}
	allAlphas = append(allAlphas, prevAlphas...)

	var prevRoot Digest
	for i := 1; i < len(params.Rounds); i++ {
		r := params.Rounds[i]
		prevR := params.Rounds[i-1]
		rp := &proof.Rounds[i-1]

		tr.Append("whir/round/root", rp.Root[:])
		zOOD := tr.Challenge("whir/round/ood")
		tr.AppendE4("whir/round/ood_val", rp.OOD)

		idxs := sampleQueryIndices(tr, "whir/round/queries", prevR.Queries, prevR.Leaves())
		var folded []e4.E4
		if i == 1 {
			folded, err = verifyBaseOpening(rp.BaseOpen, idxs, prevAlphas)
		} else {
			folded, err = verifyE4Opening(rp.E4Open, prevRoot, prevR, idxs, prevAlphas)
		}
		if err != nil {
			return err
		}

		gammaShift := tr.Challenge("whir/round/shift")
		scale := gammaShift
		shifts = append(shifts, shiftConstraint{roundOffset: len(allAlphas), z: zOOD, scale: scale})
		var term e4.E4
		term.Mul(&rp.OOD, &scale)
		claim.Add(&claim, &term)

		prevDR := getDomainRoots(prevR.LogDomain)
		for qi, idx := range idxs {
			scale.Mul(&scale, &gammaShift)
			z := e4.FromBase(powFr(prevDR.gen, uint64(idx)<<uint(prevR.Fold))) //nolint:gosec // non-negative
			shifts = append(shifts, shiftConstraint{roundOffset: len(allAlphas), z: z, scale: scale})
			term.Mul(&folded[qi], &scale)
			claim.Add(&claim, &term)
		}

		prevAlphas, err = verifySC(rp.Sumcheck, r.Fold, "whir/sc")
		if err != nil {
			return err
		}
		allAlphas = append(allAlphas, prevAlphas...)
		prevRoot = rp.Root
	}

	// Final polynomial check
	tr.AppendE4("whir/final", proof.Final...)
	lastR := params.Rounds[len(params.Rounds)-1]
	finalIdxs := sampleQueryIndices(tr, "whir/final/queries", lastR.Queries, lastR.Leaves())
	var finalFolded []e4.E4
	if len(params.Rounds) == 1 {
		finalFolded, err = verifyBaseOpening(proof.FinalBase, finalIdxs, prevAlphas)
	} else {
		finalFolded, err = verifyE4Opening(proof.FinalE4, prevRoot, lastR, finalIdxs, prevAlphas)
	}
	if err != nil {
		return err
	}

	// Check every final query agrees with Final(Pow(z, FinalVars)).
	lastDR := getDomainRoots(lastR.LogDomain)
	for qi, idx := range finalIdxs {
		z := e4.FromBase(powFr(lastDR.gen, uint64(idx)<<uint(lastR.Fold))) //nolint:gosec // non-negative
		want := EvalMultiLinE4(proof.Final, Pow(z, params.FinalVars))
		if !want.Equal(&finalFolded[qi]) {
			return ErrInvalidProof
		}
	}

	// Check final sumcheck claim: Σ_{b ∈ {0,1}^{FinalVars}} Final[b] * W(allAlphas, b) == claim.
	wFinal := make([]e4.E4, len(proof.Final))
	one := e4.One()
	pt := make([]e4.E4, params.NumVars)
	copy(pt, allAlphas)
	for b := range len(proof.Final) {
		for j := range params.FinalVars {
			if (b>>uint(j))&1 == 1 {
				pt[len(allAlphas)+j] = one
			} else {
				pt[len(allAlphas)+j].SetZero()
			}
		}
		var wb, term e4.E4
		pf := one
		for _, f := range forms {
			fv := evalFormAtPoint(f, pt)
			term.Mul(&fv, &pf)
			wb.Add(&wb, &term)
			pf.Mul(&pf, &gammaForm)
		}
		for _, sh := range shifts {
			tail := pt[sh.roundOffset:]
			sv := eqPoints(tail, Pow(sh.z, len(tail)), one)
			term.Mul(&sv, &sh.scale)
			wb.Add(&wb, &term)
		}
		wFinal[b] = wb
	}
	gotClaim := gvec.InnerProd(proof.Final, wFinal)
	if !gotClaim.Equal(&claim) {
		return ErrInvalidProof
	}

	return nil
}

// evalDeg2 evaluates the unique degree-2 polynomial s(X) with s(0) = claim - s1,
// s(1) = s1, s(2) = s2 at X = alpha:
//
//	s(alpha) = s0*(alpha-1)*(alpha-2)/2 - s1*alpha*(alpha-2) + s2*alpha*(alpha-1)/2.
func evalDeg2(claim, s1, s2, alpha e4.E4) e4.E4 {
	var s0 e4.E4
	s0.Sub(&claim, &s1)

	one := e4.One()
	two := e4.FromUint64(2)
	inv2 := fr.NewElement(2)
	inv2.Inverse(&inv2)

	var am1, am2, t0, t1, t2, res e4.E4
	am1.Sub(&alpha, &one)
	am2.Sub(&alpha, &two)

	// t0 = s0 * (alpha - 1) * (alpha - 2) / 2
	t0.Mul(&am1, &am2)
	t0.MulByBase(&t0, &inv2)
	t0.Mul(&t0, &s0)

	// t1 = -s1 * alpha * (alpha - 2)
	t1.Mul(&alpha, &am2)
	t1.Mul(&t1, &s1)
	t1.Neg(&t1)

	// t2 = s2 * alpha * (alpha - 1) / 2
	t2.Mul(&alpha, &am1)
	t2.MulByBase(&t2, &inv2)
	t2.Mul(&t2, &s2)

	res.Add(&t0, &t1)
	res.Add(&res, &t2)

	return res
}

// Ensure bits import stays used if needed in future optimizations.
var _ = bits.TrailingZeros
