/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/aes"
	"crypto/cipher"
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
	putE4Slab(c.Table, lenToLog(len(c.Table)))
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
	msgLen := 1 + len(tables)*leafLen*fr.Bytes
	if salted {
		msgLen += SaltSize
	}
	nBlocks := (msgLen + 9 + 63) / 64
	stride := nBlocks * 64
	par.Range(leaves, 256, func(start, end int) {
		idx := start
		if fastsha256.HasAVX512() && end-idx >= 16 {
			msgs := make([]byte, 16*stride)
			defer func() {
				if salted {
					clear(msgs)
				}
			}()
			prefix := prefixLeaf
			if salted {
				prefix = prefixSaltedLeaf
			}
			for lane := range 16 {
				off := lane * stride
				msgs[off] = prefix
				msgs[off+msgLen] = 0x80
				binary.BigEndian.PutUint64(msgs[off+stride-8:off+stride], uint64(msgLen)*8) //nolint:gosec // bounded
			}
			var out [16]Digest
			for ; idx+16 <= end; idx += 16 {
				for lane := range 16 {
					off := lane * stride
					pos := off + 1
					if salted {
						copy(msgs[pos:pos+SaltSize], saltBuf[(idx+lane)*SaltSize:(idx+lane+1)*SaltSize])
						pos += SaltSize
					}
					for p := range tables {
						cw := codewords[p]
						for j := range leafLen {
							binary.BigEndian.PutUint64(msgs[pos:pos+8], cw[idx+lane+j*leaves].Uint64())
							pos += 8
						}
					}
				}
				fastsha256.Sum256Sixteen(&out, msgs, stride, nBlocks)
				copy(digests[idx:idx+16], out[:])
			}
		}
		if idx < end {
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
			fill := func(dst []fr.Element, i int) {
				pos := 0
				for p := range tables {
					cw := codewords[p]
					for j := range leafLen {
						dst[pos] = cw[i+j*leaves]
						pos++
					}
				}
			}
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
// Uses a fresh 256-bit OS CSPRNG seed expanded in parallel with AES-256-CTR
// (hardware AES-NI) and unbiased rejection sampling mod p.
func SampleAndCommitMask(params Params) (*CommittedE4, error) {
	if len(params.Rounds) == 0 {
		return nil, errors.New("goldilocks/whir: empty params")
	}
	n := 1 << params.NumVars
	table := getE4Slab(params.NumVars)
	var seed [32]byte
	defer clear(seed[:])
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		putE4Slab(table, params.NumVars)

		return nil, err
	}
	blk, err := aes.NewCipher(seed[:])
	if err != nil {
		putE4Slab(table, params.NumVars)

		return nil, err
	}
	const goldilocksP uint64 = 0xffffffff00000001
	par.Range(n, max(1024, n/max(1, par.Workers())), func(start, end int) {
		var iv [aes.BlockSize]byte
		// Distinct counter per chunk: high 64 bits = start index, low 64 bits = block counter.
		binary.LittleEndian.PutUint64(iv[0:8], uint64(start)) //nolint:gosec // non-negative
		stream := cipher.NewCTR(blk, iv[:])
		var buf [4096]byte
		defer clear(buf[:])
		var extra [8]byte
		defer clear(extra[:])
		nextLimb := func(raw []byte) uint64 {
			u := binary.LittleEndian.Uint64(raw)
			for u >= goldilocksP {
				clear(extra[:])
				stream.XORKeyStream(extra[:], extra[:])
				u = binary.LittleEndian.Uint64(extra[:])
			}

			return u
		}
		const elemsPerBuf = len(buf) / 32
		for i := start; i < end; i += elemsPerBuf {
			cnt := min(elemsPerBuf, end-i)
			slice := buf[:cnt*32]
			clear(slice)
			stream.XORKeyStream(slice, slice)
			for j := range cnt {
				base := j * 32
				table[i+j].B0.A0.SetUint64(nextLimb(slice[base : base+8]))
				table[i+j].B0.A1.SetUint64(nextLimb(slice[base+8 : base+16]))
				table[i+j].B1.A0.SetUint64(nextLimb(slice[base+16 : base+24]))
				table[i+j].B1.A1.SetUint64(nextLimb(slice[base+24 : base+32]))
			}
		}
	})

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
	msgLen := 1 + leafLen*e4.Bytes
	if salted {
		msgLen += SaltSize
	}
	nBlocks := (msgLen + 9 + 63) / 64
	stride := nBlocks * 64
	par.Range(leaves, 256, func(start, end int) {
		idx := start
		if fastsha256.HasAVX512() && end-idx >= 16 {
			msgs := make([]byte, 16*stride)
			defer func() {
				if salted {
					clear(msgs)
				}
			}()
			prefix := prefixLeaf
			if salted {
				prefix = prefixSaltedLeaf
			}
			for lane := range 16 {
				off := lane * stride
				msgs[off] = prefix
				msgs[off+msgLen] = 0x80
				binary.BigEndian.PutUint64(msgs[off+stride-8:off+stride], uint64(msgLen)*8) //nolint:gosec // bounded
			}
			var out [16]Digest
			for ; idx+16 <= end; idx += 16 {
				for lane := range 16 {
					off := lane * stride
					pos := off + 1
					if salted {
						copy(msgs[pos:pos+SaltSize], saltBuf[(idx+lane)*SaltSize:(idx+lane+1)*SaltSize])
						pos += SaltSize
					}
					for j := range leafLen {
						e := &cw[idx+lane+j*leaves]
						binary.BigEndian.PutUint64(msgs[pos:pos+8], e.B0.A0.Uint64())
						binary.BigEndian.PutUint64(msgs[pos+8:pos+16], e.B0.A1.Uint64())
						binary.BigEndian.PutUint64(msgs[pos+16:pos+24], e.B1.A0.Uint64())
						binary.BigEndian.PutUint64(msgs[pos+24:pos+32], e.B1.A1.Uint64())
						pos += 32
					}
				}
				fastsha256.Sum256Sixteen(&out, msgs, stride, nBlocks)
				copy(digests[idx:idx+16], out[:])
			}
		}
		if idx < end {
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

func isBitE4(x e4.E4) (int, bool) {
	if x.IsZero() {
		return 0, true
	}
	if x.IsOne() {
		return 1, true
	}

	return 0, false
}

// isColForm reports whether f is a single-point At(pt) form with Coef == 1
// whose low 2 coordinates pt[0], pt[1] are Boolean column selectors {0, 1}.
// isHighColForm reports whether f is a single-point At(pt) form with Coef == 1
// whose HIGH 2 coordinates pt[m-2], pt[m-1] are Boolean column selectors {0, 1}
// (matching appendColBits for column-major tables [col0 | col1 | col2 | col3]).
func isHighColForm(f Form) (col int, rowPt []e4.E4, ok bool) {
	if len(f) != 1 || f[0].AtIndex || !f[0].Coef.IsOne() || len(f[0].Point) <= 12 {
		return 0, nil, false
	}
	m := len(f[0].Point)
	b0, ok0 := isBitE4(f[0].Point[m-2])
	if !ok0 {
		return 0, nil, false
	}
	b1, ok1 := isBitE4(f[0].Point[m-1])
	if !ok1 {
		return 0, nil, false
	}

	return b0 | (b1 << 1), f[0].Point[:m-2], true
}

func isColForm(f Form) (col int, rowPt []e4.E4, ok bool) {
	if len(f) != 1 || f[0].AtIndex || !f[0].Coef.IsOne() || len(f[0].Point) <= 12 {
		return 0, nil, false
	}
	b0, ok0 := isBitE4(f[0].Point[0])
	if !ok0 {
		return 0, nil, false
	}
	b1, ok1 := isBitE4(f[0].Point[1])
	if !ok1 {
		return 0, nil, false
	}

	return b0 | (b1 << 1), f[0].Point[2:], true
}

func pointsEqual(a, b []e4.E4) bool {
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

// addScaledEqBaseBatch accumulates Σ_q scales[q] * eq(PowBase(zList[q], m))
// into w in a single L1-tiled parallel pass using base-field eq tables and
// MulByBase (4× fewer base muls and Q× fewer passes over w).
func addScaledEqBaseBatch(w []e4.E4, m int, zList []fr.Element, scales []e4.E4) {
	nQ := len(zList)
	if nQ == 0 {
		return
	}
	if m <= 10 {
		eq := make([]fr.Element, len(w))
		for q := range nQ {
			eqBase(eq, PowBase(zList[q], m))
			gvec.AddScaledBase(w, eq, scales[q])
		}

		return
	}
	mLo := m / 2
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi

	eqLo := make([]fr.Element, nQ*nLo)
	eqHi := make([]fr.Element, nQ*nHi)
	par.Range(nQ, max(1, nQ/max(1, par.Workers())), func(q0, q1 int) {
		for q := q0; q < q1; q++ {
			pt := PowBase(zList[q], m)
			eqBase(eqLo[q*nLo:(q+1)*nLo], pt[:mLo])
			eqBase(eqHi[q*nHi:(q+1)*nHi], pt[mLo:])
		}
	})

	par.Range(nHi, max(1, nHi/max(1, par.Workers())), func(h0, h1 int) {
		rowScales := make([]e4.E4, nQ)
		for hi := h0; hi < h1; hi++ {
			for q := range nQ {
				rowScales[q].MulByBase(&scales[q], &eqHi[q*nHi+hi])
			}
			dst := w[hi*nLo : (hi+1)*nLo]
			for q := range nQ {
				gvec.AddScaledBaseSerial(dst, eqLo[q*nLo:(q+1)*nLo], rowScales[q])
			}
		}
	})
}

func evalFormWeights(w []e4.E4, forms []Form, gammaForm e4.E4) {
	type colGroup struct {
		rowPt  []e4.E4
		active [4]bool
		scales [4]e4.E4
	}
	var groups []colGroup
	handled := make([]bool, len(forms))

	scale := e4.One()
	for k, f := range forms {
		if col, rowPt, ok := isColForm(f); ok {
			handled[k] = true
			gIdx := -1
			for g := range groups {
				if pointsEqual(groups[g].rowPt, rowPt) {
					gIdx = g

					break
				}
			}
			if gIdx < 0 {
				gIdx = len(groups)
				groups = append(groups, colGroup{rowPt: rowPt})
			}
			groups[gIdx].active[col] = true
			groups[gIdx].scales[col].Add(&groups[gIdx].scales[col], &scale)
		}
		scale.Mul(&scale, &gammaForm)
	}

	// Process grouped 4-column forms in one strided pass per unique rowPt.
	for g := range groups {
		grp := &groups[g]
		var cols [4]int
		nCols := 0
		for col := range 4 {
			if grp.active[col] {
				cols[nCols] = col
				nCols++
			}
		}
		mRow := len(grp.rowPt)
		mLo := mRow / 2
		mHi := mRow - mLo
		nLo := 1 << mLo
		nHi := 1 << mHi
		eqLo := make([]e4.E4, nLo)
		eqHi := make([]e4.E4, nHi)
		gvec.Eq(eqLo, grp.rowPt[:mLo])
		gvec.Eq(eqHi, grp.rowPt[mLo:])
		par.Range(nHi, max(1, nHi/max(1, par.Workers())), func(h0, h1 int) {
			var rowScales [4]e4.E4
			var prod e4.E4
			for hi := h0; hi < h1; hi++ {
				eh := eqHi[hi]
				for ci := range nCols {
					col := cols[ci]
					rowScales[ci].Mul(&grp.scales[col], &eh)
				}
				base := hi * nLo * 4
				for lo := range nLo {
					el := eqLo[lo]
					off := base + lo*4
					for ci := range nCols {
						col := cols[ci]
						prod.Mul(&el, &rowScales[ci])
						w[off+col].Add(&w[off+col], &prod)
					}
				}
			}
		})
	}

	// Group high-col forms (pt[m-2], pt[m-1] ∈ {0, 1}, contiguous quarter-slices)
	// sharing identical rowPt.
	var highGroups []colGroup
	scale = e4.One()
	for k, f := range forms {
		if !handled[k] {
			if col, rowPt, ok := isHighColForm(f); ok {
				handled[k] = true
				gIdx := -1
				for g := range highGroups {
					if pointsEqual(highGroups[g].rowPt, rowPt) {
						gIdx = g

						break
					}
				}
				if gIdx < 0 {
					gIdx = len(highGroups)
					highGroups = append(highGroups, colGroup{rowPt: rowPt})
				}
				highGroups[gIdx].active[col] = true
				highGroups[gIdx].scales[col].Add(&highGroups[gIdx].scales[col], &scale)
			}
		}
		scale.Mul(&scale, &gammaForm)
	}
	for g := range highGroups {
		grp := &highGroups[g]
		var cols [4]int
		nCols := 0
		for col := range 4 {
			if grp.active[col] {
				cols[nCols] = col
				nCols++
			}
		}
		mRow := len(grp.rowPt)
		qLen := 1 << mRow
		mLo := mRow / 2
		mHi := mRow - mLo
		nLo := 1 << mLo
		nHi := 1 << mHi
		eqLo := make([]e4.E4, nLo)
		eqHi := make([]e4.E4, nHi)
		gvec.Eq(eqLo, grp.rowPt[:mLo])
		gvec.Eq(eqHi, grp.rowPt[mLo:])
		par.Range(nHi, max(1, nHi/max(1, par.Workers())), func(h0, h1 int) {
			var rowScale e4.E4
			for hi := h0; hi < h1; hi++ {
				eh := eqHi[hi]
				rowOff := hi * nLo
				for ci := range nCols {
					col := cols[ci]
					rowScale.Mul(&grp.scales[col], &eh)
					dst := w[col*qLen+rowOff : col*qLen+rowOff+nLo]
					gvec.AddScaledSerial(dst, eqLo, rowScale)
				}
			}
		})
	}

	// Handle any remaining non-column forms.
	scale = e4.One()
	var c e4.E4
	for k, f := range forms {
		if !handled[k] {
			for _, tm := range f {
				c.Mul(&scale, &tm.Coef)
				if tm.AtIndex {
					w[tm.Index].Add(&w[tm.Index], &c)
				} else {
					addScaledEqFactored(w, tm.Point, c)
				}
			}
		}
		scale.Mul(&scale, &gammaForm)
	}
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

// eqPointsBase computes eq(a, b) where a ∈ E4^m and b ∈ F_p^m using MulByBase.
func eqPointsBase(a []e4.E4, b []fr.Element, one e4.E4) e4.E4 {
	res := one
	oneBase := fr.One()
	var ab, na, nanb, factor e4.E4
	var nb fr.Element
	for i := range a {
		ab.MulByBase(&a[i], &b[i])
		na.Sub(&one, &a[i])
		nb.Sub(&oneBase, &b[i])
		nanb.MulByBase(&na, &nb)
		factor.Add(&ab, &nanb)
		res.Mul(&res, &factor)
	}

	return res
}

// EvaluationsWithMask computes values[poly][form] for all base-field committed
// polynomials and maskValues[form] for mask M, grouping 4-column PIOP forms
// that share the same row point into a single strided pass (~16× less work).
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

	// Group col-selector forms (pt[0], pt[1] ∈ {0, 1}) sharing identical rowPt.
	type evalGroup struct {
		rowPt   []e4.E4
		formIdx [4][]int // form indices per column (handles duplicate forms cleanly)
	}
	var groups []evalGroup
	handled := make([]bool, len(forms))
	for k, f := range forms {
		if col, rowPt, ok := isColForm(f); ok {
			handled[k] = true
			gIdx := -1
			for g := range groups {
				if pointsEqual(groups[g].rowPt, rowPt) {
					gIdx = g

					break
				}
			}
			if gIdx < 0 {
				gIdx = len(groups)
				groups = append(groups, evalGroup{rowPt: rowPt})
			}
			groups[gIdx].formIdx[col] = append(groups[gIdx].formIdx[col], k)
		}
	}

	for g := range groups {
		grp := &groups[g]
		var cols [4]int
		nCols := 0
		for col := range 4 {
			if len(grp.formIdx[col]) > 0 {
				cols[nCols] = col
				nCols++
			}
		}
		mRow := len(grp.rowPt)
		mLo := mRow / 2
		mHi := mRow - mLo
		nLo := 1 << mLo
		nHi := 1 << mHi
		eqLo := make([]e4.E4, nLo)
		eqHi := make([]e4.E4, nHi)
		gvec.Eq(eqLo, grp.rowPt[:mLo])
		gvec.Eq(eqHi, grp.rowPt[mLo:])

		chunks := min(par.Workers(), max(1, nHi/8))
		stride := (totalPolys + 1) * nCols
		partials := make([][]e4.E4, chunks)
		for c := range chunks {
			partials[c] = make([]e4.E4, stride)
		}
		par.Range(chunks, 1, func(cStart, cEnd int) {
			var baseColBuf [4][]fr.Element
			var maskColBuf [4][]e4.E4
			for ci := range nCols {
				baseColBuf[ci] = make([]fr.Element, nLo)
				maskColBuf[ci] = make([]e4.E4, nLo)
			}
			var rowSum, prod e4.E4
			for c := cStart; c < cEnd; c++ {
				h0 := c * nHi / chunks
				h1 := (c + 1) * nHi / chunks
				loc := partials[c]
				for hi := h0; hi < h1; hi++ {
					base := hi * nLo * 4
					eh := eqHi[hi]
					for p, t := range allTables {
						for lo := range nLo {
							off := base + lo*4
							for ci := range nCols {
								baseColBuf[ci][lo] = t[off+cols[ci]]
							}
						}
						locBase := p * nCols
						for ci := range nCols {
							rowSum = gvec.InnerProdBaseExtSerial(baseColBuf[ci], eqLo)
							prod.Mul(&rowSum, &eh)
							loc[locBase+ci].Add(&loc[locBase+ci], &prod)
						}
					}
					mt := mask.Table
					for lo := range nLo {
						off := base + lo*4
						for ci := range nCols {
							maskColBuf[ci][lo] = mt[off+cols[ci]]
						}
					}
					locBase := totalPolys * nCols
					for ci := range nCols {
						rowSum = gvec.InnerProdSerial(maskColBuf[ci], eqLo)
						prod.Mul(&rowSum, &eh)
						loc[locBase+ci].Add(&loc[locBase+ci], &prod)
					}
				}
			}
		})
		for ci := range nCols {
			col := cols[ci]
			for p := range totalPolys {
				var sum e4.E4
				for c := range chunks {
					sum.Add(&sum, &partials[c][p*nCols+ci])
				}
				for _, k := range grp.formIdx[col] {
					values[p][k] = sum
				}
			}
			var mSum e4.E4
			for c := range chunks {
				mSum.Add(&mSum, &partials[c][totalPolys*nCols+ci])
			}
			for _, k := range grp.formIdx[col] {
				maskValues[k] = mSum
			}
		}
	}

	// Group high-col forms (pt[m-2], pt[m-1] ∈ {0, 1}, contiguous quarter-slices)
	// sharing identical rowPt.
	var highGroups []evalGroup
	for k, f := range forms {
		if !handled[k] {
			if col, rowPt, ok := isHighColForm(f); ok {
				handled[k] = true
				gIdx := -1
				for g := range highGroups {
					if pointsEqual(highGroups[g].rowPt, rowPt) {
						gIdx = g

						break
					}
				}
				if gIdx < 0 {
					gIdx = len(highGroups)
					highGroups = append(highGroups, evalGroup{rowPt: rowPt})
				}
				highGroups[gIdx].formIdx[col] = append(highGroups[gIdx].formIdx[col], k)
			}
		}
	}
	for g := range highGroups {
		grp := &highGroups[g]
		var cols [4]int
		nCols := 0
		for col := range 4 {
			if len(grp.formIdx[col]) > 0 {
				cols[nCols] = col
				nCols++
			}
		}
		mRow := len(grp.rowPt)
		qLen := 1 << mRow
		mLo := mRow / 2
		mHi := mRow - mLo
		nLo := 1 << mLo
		nHi := 1 << mHi
		eqLo := make([]e4.E4, nLo)
		eqHi := make([]e4.E4, nHi)
		gvec.Eq(eqLo, grp.rowPt[:mLo])
		gvec.Eq(eqHi, grp.rowPt[mLo:])

		chunks := min(par.Workers(), max(1, nHi/8))
		stride := (totalPolys + 1) * nCols
		partials := make([][]e4.E4, chunks)
		for c := range chunks {
			partials[c] = make([]e4.E4, stride)
		}
		par.Range(chunks, 1, func(cStart, cEnd int) {
			var rowSum, prod e4.E4
			for c := cStart; c < cEnd; c++ {
				h0 := c * nHi / chunks
				h1 := (c + 1) * nHi / chunks
				loc := partials[c]
				for hi := h0; hi < h1; hi++ {
					rowOff := hi * nLo
					eh := eqHi[hi]
					for p, t := range allTables {
						locBase := p * nCols
						for ci := range nCols {
							col := cols[ci]
							src := t[col*qLen+rowOff : col*qLen+rowOff+nLo]
							rowSum = gvec.InnerProdBaseExtSerial(src, eqLo)
							prod.Mul(&rowSum, &eh)
							loc[locBase+ci].Add(&loc[locBase+ci], &prod)
						}
					}
					locBase := totalPolys * nCols
					for ci := range nCols {
						col := cols[ci]
						msrc := mask.Table[col*qLen+rowOff : col*qLen+rowOff+nLo]
						rowSum = gvec.InnerProdSerial(msrc, eqLo)
						prod.Mul(&rowSum, &eh)
						loc[locBase+ci].Add(&loc[locBase+ci], &prod)
					}
				}
			}
		})
		for ci := range nCols {
			col := cols[ci]
			for p := range totalPolys {
				var sum e4.E4
				for c := range chunks {
					sum.Add(&sum, &partials[c][p*nCols+ci])
				}
				for _, k := range grp.formIdx[col] {
					values[p][k] = sum
				}
			}
			var mSum e4.E4
			for c := range chunks {
				mSum.Add(&mSum, &partials[c][totalPolys*nCols+ci])
			}
			for _, k := range grp.formIdx[col] {
				maskValues[k] = mSum
			}
		}
	}

	for k, f := range forms {
		if handled[k] {
			continue
		}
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
							rowSum = gvec.InnerProdBaseExtSerial(t[base:base+nLo], eqLo)
							prod.Mul(&rowSum, &eh)
							loc[p].Add(&loc[p], &prod)
						}
						mt := mask.Table[base : base+nLo]
						rowSum = gvec.InnerProdSerial(mt, eqLo)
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

	hFull := getE4Slab(params.NumVars)
	defer putE4Slab(hFull, params.NumVars)
	h := hFull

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
	wFull := getE4Slab(params.NumVars)
	defer putE4Slab(wFull, params.NumVars)
	w := wFull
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
		addScaledEqFactored(w, oodPt, scale)
		var term e4.E4
		term.Mul(&yOOD, &scale)
		claim.Add(&claim, &term)

		prevDR := getDomainRoots(prevR.LogDomain)
		curDR := getDomainRoots(r.LogDomain)
		prevFoldedLogDom := prevR.LogDomain - prevR.Fold
		cwDirect := false
		cwStep := 0
		cwMask := (1 << r.LogDomain) - 1
		if r.LogDomain >= prevFoldedLogDom {
			cwStep = 1 << (r.LogDomain - prevFoldedLogDom)
			lhs := powFr(curDR.gen, uint64(cwStep))         //nolint:gosec // non-negative
			rhs := powFr(prevDR.gen, uint64(1)<<prevR.Fold)
			cwDirect = lhs.Equal(&rhs)
		}
		zList := make([]fr.Element, len(idxs))
		qScales := make([]e4.E4, len(idxs))
		for qi, idx := range idxs {
			scale.Mul(&scale, &gammaShift)
			zBase := powFr(prevDR.gen, uint64(idx)<<uint(prevR.Fold)) //nolint:gosec // non-negative
			zList[qi] = zBase
			qScales[qi] = scale
			var qVal e4.E4
			if cwDirect {
				qVal = curCommitted.codeword[(idx*cwStep)&cwMask]
			} else {
				qVal = EvalMultiLinE4(h, Pow(e4.FromBase(zBase), r.NumVars))
			}
			term.Mul(&qVal, &scale)
			claim.Add(&claim, &term)
		}
		addScaledEqBaseBatch(w, r.NumVars, zList, qScales)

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

	var verifyLeafBuf []byte
	var verifyFoldBuf []e4.E4

	verifyBaseOpening := func(bo *BaseOpening, idxs []int, alphas []e4.E4) ([]e4.E4, error) {
		r0 := params.Rounds[0]
		depth := r0.LogDomain - r0.Fold
		leafLen := 1 << r0.Fold
		if cap(verifyFoldBuf) < leafLen {
			verifyFoldBuf = make([]e4.E4, leafLen)
		}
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
				verifyLeafBuf = fillBaseLeafBuf(verifyLeafBuf, bo.BaseLeaves[ti][qi], bo.BaseSalts[ti][qi])
				digests[qi] = fastsha256.Sum256(verifyLeafBuf)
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
			verifyLeafBuf = fillE4LeafBuf(verifyLeafBuf, bo.MaskLeaves[qi], bo.MaskSalts[qi])
			maskDigs[qi] = fastsha256.Sum256(verifyLeafBuf)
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
			folded[qi] = foldLeafE4Into(verifyFoldBuf, comb, idx, r0.LogDomain, r0.Fold, alphas)
		}

		return folded, nil
	}

	verifyE4Opening := func(eo *E4Opening, root Digest, r Round, idxs []int, alphas []e4.E4) ([]e4.E4, error) {
		depth := r.LogDomain - r.Fold
		leafLen := 1 << r.Fold
		if cap(verifyFoldBuf) < leafLen {
			verifyFoldBuf = make([]e4.E4, leafLen)
		}
		if eo == nil || len(eo.Leaves) != len(idxs) {
			return nil, ErrInvalidProof
		}
		digs := make([]Digest, len(idxs))
		for qi := range idxs {
			if len(eo.Leaves[qi]) != leafLen {
				return nil, ErrInvalidProof
			}
			verifyLeafBuf = fillE4LeafBuf(verifyLeafBuf, eo.Leaves[qi], nil)
			digs[qi] = fastsha256.Sum256(verifyLeafBuf)
		}
		if err := verifyOctopus(root, depth, idxs, digs, eo.Octopus, nil); err != nil {
			return nil, err
		}
		folded := make([]e4.E4, len(idxs))
		for qi, idx := range idxs {
			folded[qi] = foldLeafE4Into(verifyFoldBuf, eo.Leaves[qi], idx, r.LogDomain, r.Fold, alphas)
		}

		return folded, nil
	}

	// Track all folding challenges and shift constraints for final weight evaluation.
	allAlphas := make([]e4.E4, 0, params.NumVars-params.FinalVars)
	type shiftConstraint struct {
		roundOffset int // number of variables already folded
		isBase      bool
		zBase       fr.Element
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
			zBase := powFr(prevDR.gen, uint64(idx)<<uint(prevR.Fold)) //nolint:gosec // non-negative
			shifts = append(shifts, shiftConstraint{roundOffset: len(allAlphas), isBase: true, zBase: zBase, scale: scale})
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
	// Exploit tensor factorization W(allAlphas, b) = prefix(allAlphas) * suffix(b)
	// so every form and shift constraint is evaluated ONCE on allAlphas (instead of
	// 2^FinalVars = 64 times).
	nFinal := len(proof.Final)
	wFinal := make([]e4.E4, nFinal)
	one := e4.One()
	kPrefix := len(allAlphas)
	prefixMask := (1 << kPrefix) - 1

	// Precompute 2-table split for allAlphas (bits 0..mLo-1 and mLo..kPrefix-1)
	// so every AtIndex term evaluates eq(allAlphas, idx & prefixMask) in 1 E4.Mul.
	var alphaLo, alphaHi []e4.E4
	mLo := kPrefix / 2
	loMask := (1 << mLo) - 1
	alphaLo = make([]e4.E4, 1<<mLo)
	alphaHi = make([]e4.E4, 1<<(kPrefix-mLo))
	gvec.Eq(alphaLo, allAlphas[:mLo])
	gvec.Eq(alphaHi, allAlphas[mLo:])

	eqSuffix := make([]e4.E4, nFinal)
	pf := one
	var val, term e4.E4
	for _, f := range forms {
		for _, tm := range f {
			if tm.AtIndex {
				b := tm.Index >> uint(kPrefix)
				if b >= 0 && b < nFinal {
					lowIdx := tm.Index & prefixMask
					val.Mul(&alphaLo[lowIdx&loMask], &alphaHi[lowIdx>>uint(mLo)])
					term.Mul(&val, &tm.Coef)
					term.Mul(&term, &pf)
					wFinal[b].Add(&wFinal[b], &term)
				}
			} else {
				pref := eqPoints(allAlphas, tm.Point[:kPrefix], one)
				term.Mul(&pref, &tm.Coef)
				term.Mul(&term, &pf)
				gvec.Eq(eqSuffix, tm.Point[kPrefix:])
				gvec.AddScaled(wFinal, eqSuffix, term)
			}
		}
		pf.Mul(&pf, &gammaForm)
	}
	eqSuffixBase := make([]fr.Element, nFinal)
	for _, sh := range shifts {
		nTail := params.NumVars - sh.roundOffset
		tailPrefixLen := kPrefix - sh.roundOffset
		if sh.isBase {
			qPtBase := PowBase(sh.zBase, nTail)
			pref := eqPointsBase(allAlphas[sh.roundOffset:], qPtBase[:tailPrefixLen], one)
			term.Mul(&pref, &sh.scale)
			eqBase(eqSuffixBase, qPtBase[tailPrefixLen:])
			gvec.AddScaledBase(wFinal, eqSuffixBase, term)
		} else {
			qPt := Pow(sh.z, nTail)
			pref := eqPoints(allAlphas[sh.roundOffset:], qPt[:tailPrefixLen], one)
			term.Mul(&pref, &sh.scale)
			gvec.Eq(eqSuffix, qPt[tailPrefixLen:])
			gvec.AddScaled(wFinal, eqSuffix, term)
		}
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
