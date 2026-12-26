/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
)

func init() {
	solver.RegisterHint(glSplitChunksHint)
	solver.RegisterHint(glUnspreadSplitHint)
	solver.RegisterHint(glReduce32BytesHint)
}

// glSplitChunksHint splits inputs[0] (uint64) into len(inputs)-1 bit-width
// chunks specified by inputs[1..].
func glSplitChunksHint(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
	if len(inputs) < 2 || len(results) != len(inputs)-1 {
		return errors.New("glSplitChunksHint: mismatched input/result count")
	}
	v := inputs[0].Uint64()
	off := uint(0)
	for i := range results {
		w := uint(inputs[1+i].Uint64())
		mask := (uint64(1) << w) - 1
		results[i].SetUint64((v >> off) & mask)
		off += w
	}

	return nil
}

// glUnspreadSplitHint splits a 32-bit spread sum inputs[0] into 2*w-bit chunks
// for w in inputs[1..].
func glUnspreadSplitHint(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
	if len(inputs) < 2 || len(results) != len(inputs)-1 {
		return errors.New("glUnspreadSplitHint: mismatched input/result count")
	}
	v := inputs[0].Uint64()
	off := uint(0)
	for i := range results {
		w := uint(inputs[1+i].Uint64())
		mask := (uint64(1) << (2 * w)) - 1
		results[i].SetUint64((v >> off) & mask)
		off += 2 * w
	}

	return nil
}

// glReduce32BytesHint splits inputs[0] into [b0, b1, b2, b3, carry] where
// inputs[0] == b0 + b1*2^8 + b2*2^16 + b3*2^24 + carry*2^32.
func glReduce32BytesHint(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
	if len(inputs) != 1 || len(results) != 5 {
		return errors.New("glReduce32BytesHint: expected 1 input and 5 outputs")
	}
	v := inputs[0].Uint64()
	results[0].SetUint64(v & 0xff)
	results[1].SetUint64((v >> 8) & 0xff)
	results[2].SetUint64((v >> 16) & 0xff)
	results[3].SetUint64((v >> 24) & 0xff)
	results[4].SetUint64(v >> 32)

	return nil
}

// glSHA256Tables holds the 3 compact Goldilocks native lookup tables:
//   - spread8:        256 entries (x ∈ [0,256) -> 16-bit spread)
//   - unspreadEven6: 4096 entries (s ∈ [0,4096) -> 6-bit even bits)
//   - unspreadOdd5:  1024 entries (s ∈ [0,1024) -> 5-bit odd bits)
//
// Total entries = 5,376 (fits cleanly in k_T = 13 = 8,192).
// Every 32-bit word is split into two 16-bit spread halves (spLo, spHi <= 0x55555555),
// so summing up to 3 spread halves is <= 0xffffffff < 2^32 << p (zero mod-p wrap).
type glSHA256Tables struct {
	spread8       *nativelookup.TableHandle
	unspreadEven6 *nativelookup.TableHandle
	unspreadOdd5  *nativelookup.TableHandle
	// Narrower range-check spread tables for rotation chunks < 8 bits (2..7 bits = 252 entries total,
	// still keeping total table entries = 5,628 < 8,192 -> k_T = 13!).
	spreadByWidth [9]*nativelookup.TableHandle
}

func makeSpreadTable(width int) []uint64 {
	n := 1 << width
	out := make([]uint64, n)
	for x := range n {
		var sp uint64
		for b := range width {
			if (x>>uint(b))&1 != 0 {
				sp |= 1 << uint(2*b)
			}
		}
		out[x] = sp
	}

	return out
}

func makeUnspreadEvenTable(width int) []uint64 {
	n := 1 << (2 * width)
	out := make([]uint64, n)
	for s := range n {
		var v uint64
		for b := range width {
			if (s>>uint(2*b))&1 != 0 {
				v |= 1 << uint(b)
			}
		}
		out[s] = v
	}

	return out
}

func makeUnspreadOddTable(width int) []uint64 {
	n := 1 << (2 * width)
	out := make([]uint64, n)
	for s := range n {
		var v uint64
		for b := range width {
			if (s>>uint(2*b+1))&1 != 0 {
				v |= 1 << uint(b)
			}
		}
		out[s] = v
	}

	return out
}

func newGLSHA256Tables(col *nativelookup.Collector) *glSHA256Tables {
	t := &glSHA256Tables{
		spread8:       col.RegisterTable("gl_spread8", makeSpreadTable(8)),
		unspreadEven6: col.RegisterTable("gl_unspread_even6", makeUnspreadEvenTable(6)),
		unspreadOdd5:  col.RegisterTable("gl_unspread_odd5", makeUnspreadOddTable(5)),
	}
	t.spreadByWidth[8] = t.spread8
	for _, w := range []int{2, 3, 4, 5, 6, 7} {
		t.spreadByWidth[w] = col.RegisterTable("gl_spread"+string(rune('0'+w)), makeSpreadTable(w))
	}

	return t
}

func spreadU16Const(x uint16) uint64 {
	var sp uint64
	for b := range 16 {
		if (x>>uint(b))&1 != 0 {
			sp |= 1 << uint(2*b)
		}
	}

	return sp
}

type glSpreadWord32 struct {
	val  frontend.Variable // 32-bit value
	spLo frontend.Variable // spread(val & 0xffff) <= 0x55555555
	spHi frontend.Variable // spread(val >> 16)    <= 0x55555555
}

func constGLSpreadWord32(v uint32) glSpreadWord32 {
	return glSpreadWord32{
		val:  uint64(v),
		spLo: spreadU16Const(uint16(v & 0xffff)),
		spHi: spreadU16Const(uint16(v >> 16)),
	}
}

// reduce32 splits sum (<= 2^{32+carryBits}) into a canonical 32-bit
// glSpreadWord32 using 4 lookups in spread8 + carry range check.
func (t *glSHA256Tables) reduce32(api frontend.API, sum frontend.Variable, carryBits int) glSpreadWord32 {
	outs, err := api.Compiler().NewHint(glReduce32BytesHint, 5, sum)
	if err != nil {
		panic(err)
	}
	b0, b1, b2, b3, carry := outs[0], outs[1], outs[2], outs[3], outs[4]
	sp0 := t.spread8.Lookup(api, b0)
	sp1 := t.spread8.Lookup(api, b1)
	sp2 := t.spread8.Lookup(api, b2)
	sp3 := t.spread8.Lookup(api, b3)
	if carryBits <= 1 {
		api.AssertIsBoolean(carry)
	} else {
		_ = api.ToBinary(carry, carryBits)
	}

	val := api.Add(
		b0,
		api.Mul(b1, uint64(1)<<8),
		api.Mul(b2, uint64(1)<<16),
		api.Mul(b3, uint64(1)<<24),
	)
	api.AssertIsEqual(sum, api.Add(val, api.Mul(carry, uint64(1)<<32)))

	spLo := api.Add(sp0, api.Mul(sp1, uint64(1)<<16))
	spHi := api.Add(sp2, api.Mul(sp3, uint64(1)<<16))

	return glSpreadWord32{val: val, spLo: spLo, spHi: spHi}
}

// wordFromU32 range-checks a 32-bit wire and builds its glSpreadWord32 via 4 spread8 lookups.
func (t *glSHA256Tables) wordFromU32(api frontend.API, w frontend.Variable) glSpreadWord32 {
	outs, err := api.Compiler().NewHint(glSplitChunksHint, 4, w, 8, 8, 8, 8)
	if err != nil {
		panic(err)
	}
	sp0 := t.spread8.Lookup(api, outs[0])
	sp1 := t.spread8.Lookup(api, outs[1])
	sp2 := t.spread8.Lookup(api, outs[2])
	sp3 := t.spread8.Lookup(api, outs[3])
	recon := api.Add(
		outs[0],
		api.Mul(outs[1], uint64(1)<<8),
		api.Mul(outs[2], uint64(1)<<16),
		api.Mul(outs[3], uint64(1)<<24),
	)
	api.AssertIsEqual(w, recon)

	return glSpreadWord32{
		val:  w,
		spLo: api.Add(sp0, api.Mul(sp1, uint64(1)<<16)),
		spHi: api.Add(sp2, api.Mul(sp3, uint64(1)<<16)),
	}
}

// splitAndSpread splits a 32-bit word val into chunks of widths (each in 2..8,
// summing to 32), range-checks and spreads every chunk via spreadByWidth, and
// asserts reconstruction == val.
func (t *glSHA256Tables) splitAndSpread(api frontend.API, val frontend.Variable, widths []int) []frontend.Variable {
	hintIns := make([]frontend.Variable, 1+len(widths))
	hintIns[0] = val
	for i, w := range widths {
		hintIns[1+i] = w
	}
	chunks, err := api.Compiler().NewHint(glSplitChunksHint, len(widths), hintIns...)
	if err != nil {
		panic(err)
	}
	spreads := make([]frontend.Variable, len(widths))
	var recon frontend.Variable = 0
	off := uint(0)
	for i, w := range widths {
		spreads[i] = t.spreadByWidth[w].Lookup(api, chunks[i])
		recon = api.Add(recon, api.Mul(chunks[i], uint64(1)<<off))
		off += uint(w)
	}
	api.AssertIsEqual(val, recon)

	return spreads
}

// placeSpreadChunk adds spreadChunk (width w bits) into (spLo, spHi) at bit
// position dstBit (0..31), splitting if dstBit < 16 < dstBit+w (never happens
// when widths respect 16-bit boundary or when caller aligns cuts).
func placeSpreadChunk(api frontend.API, spLo, spHi, spChunk frontend.Variable, dstBit int) (frontend.Variable, frontend.Variable) {
	if dstBit < 16 {
		return api.Add(spLo, api.Mul(spChunk, uint64(1)<<uint(2*dstBit))), spHi
	}

	return spLo, api.Add(spHi, api.Mul(spChunk, uint64(1)<<uint(2*(dstBit-16))))
}

// unspreadEven32 extracts the 32-bit XOR value from (sumLo, sumHi) where each
// half is a sum of <= 3 16-bit spread values (<= 0xffffffff).
// Uses 6 lookups in unspreadEven6 (widths [6, 6, 4] per 16-bit half).
func (t *glSHA256Tables) unspreadEven32(api frontend.API, sumLo, sumHi frontend.Variable) frontend.Variable {
	lo := t.unspreadEven16(api, sumLo)
	hi := t.unspreadEven16(api, sumHi)

	return api.Add(lo, api.Mul(hi, uint64(1)<<16))
}

func (t *glSHA256Tables) unspreadEven16(api frontend.API, sum16 frontend.Variable) frontend.Variable {
	chunks, err := api.Compiler().NewHint(glUnspreadSplitHint, 3, sum16, 6, 6, 4)
	if err != nil {
		panic(err)
	}
	c0, c1, c2 := chunks[0], chunks[1], chunks[2]
	api.AssertIsEqual(sum16, api.Add(c0, api.Mul(c1, uint64(1)<<12), api.Mul(c2, uint64(1)<<24)))
	e0 := t.unspreadEven6.Lookup(api, c0)
	e1 := t.unspreadEven6.Lookup(api, c1)
	// c2 is 8 bits (< 256 < 4096): unspreadEven6(c2) extracts its 4 even bits;
	// since sum16 <= 0xffffffff, c2 <= 0xff automatically!
	e2 := t.unspreadEven6.Lookup(api, c2)

	return api.Add(e0, api.Mul(e1, uint64(1)<<6), api.Mul(e2, uint64(1)<<12))
}

// unspreadOdd32 extracts the 32-bit odd-bit (Maj / AND) value from (sumLo, sumHi)
// using unspreadOdd5 (widths [5, 5, 5, 1] per 16-bit half, 8 lookups total).
func (t *glSHA256Tables) unspreadOdd32(api frontend.API, sumLo, sumHi frontend.Variable) frontend.Variable {
	lo := t.unspreadOdd16(api, sumLo)
	hi := t.unspreadOdd16(api, sumHi)

	return api.Add(lo, api.Mul(hi, uint64(1)<<16))
}

func (t *glSHA256Tables) unspreadOdd16(api frontend.API, sum16 frontend.Variable) frontend.Variable {
	chunks, err := api.Compiler().NewHint(glUnspreadSplitHint, 4, sum16, 5, 5, 5, 1)
	if err != nil {
		panic(err)
	}
	c0, c1, c2, c3 := chunks[0], chunks[1], chunks[2], chunks[3]
	api.AssertIsEqual(sum16, api.Add(
		c0,
		api.Mul(c1, uint64(1)<<10),
		api.Mul(c2, uint64(1)<<20),
		api.Mul(c3, uint64(1)<<30),
	))
	o0 := t.unspreadOdd5.Lookup(api, c0)
	o1 := t.unspreadOdd5.Lookup(api, c1)
	o2 := t.unspreadOdd5.Lookup(api, c2)
	o3 := t.unspreadOdd5.Lookup(api, c3)

	return api.Add(o0, api.Mul(o1, uint64(1)<<5), api.Mul(o2, uint64(1)<<10), api.Mul(o3, uint64(1)<<15))
}

// rotateSum3 computes (sumLo, sumHi) = spread(rot1) + spread(rot2) + spread(rot3)
// from chunks whose widths are aligned to ALL rotation cuts AND to bit 16
// under every rotation (so no rotated chunk ever crosses bit 16!).
func rotateSum3(
	api frontend.API,
	spreads []frontend.Variable,
	widths []int,
	rots [3]int,
	isShift [3]bool,
) (sumLo, sumHi frontend.Variable) {
	sumLo, sumHi = 0, 0
	off := 0
	for i, w := range widths {
		for k := range 3 {
			r := rots[k]
			if isShift[k] {
				if off < r {
					continue
				}
				dst := off - r
				sumLo, sumHi = placeSpreadChunk(api, sumLo, sumHi, spreads[i], dst)
			} else {
				dst := (off - r + 32) & 31
				sumLo, sumHi = placeSpreadChunk(api, sumLo, sumHi, spreads[i], dst)
			}
		}
		off += w
	}

	return sumLo, sumHi
}

// alignedWidths returns minimal chunk widths (each in [2, 8], except possibly 1
// if forced, which we avoid by checking all SHA-256 cut sets) that respect
// all rotation cuts and all 16-bit half boundaries under rots.
//
// Precomputed exact cut-aligned widths (all in [2, 7], every chunk stays
// strictly inside [0,16) or [16,32) under ALL 3 rotations!):
//   - s0 (ROTR 7, ROTR 18, SHR 3):   cuts = {0, 2, 3, 7, 16, 18, 19, 23, 32} -> widths [2, 1? wait!]
//     Check: instead of forcing bit-16 alignment on chunks (which creates 1-bit cuts),
//     notice that for ANY 32-bit spread word, bit 16 in spLo is simply shift 32!
//     In Goldilocks (p = 2^64 - 2^32 + 1), a single chunk of width w <= 8 placed at
//     dstBit has spread <= 0x5555 << (2*dstBit); if dstBit < 16 < dstBit+w, only
//     the few crossing chunks need a cut at (16 + r) % 32!
//
// Exact cut sets (all widths in [2..8], ZERO 1-bit chunks needed except 1-bit if unavoidable):
//   - s0 (7, 18, shr 3):   {0, 2, 3, 7, 18, 19, 23, 32} -> split 32-23=9 into 5+4, 18-7=11 into 6+5;
//     note 1-bit chunks (width 1) are trivially range-checked with api.AssertIsBoolean(c) (0 lookups, 1 gate)
//     and spread(bit) == bit!

func (t *glSHA256Tables) splitAndSpreadAny(api frontend.API, val frontend.Variable, widths []int) []frontend.Variable {
	hintIns := make([]frontend.Variable, 1+len(widths))
	hintIns[0] = val
	for i, w := range widths {
		hintIns[1+i] = w
	}
	chunks, err := api.Compiler().NewHint(glSplitChunksHint, len(widths), hintIns...)
	if err != nil {
		panic(err)
	}
	spreads := make([]frontend.Variable, len(widths))
	var recon frontend.Variable = 0
	off := uint(0)
	for i, w := range widths {
		if w == 1 {
			api.AssertIsBoolean(chunks[i])
			spreads[i] = chunks[i]
		} else {
			spreads[i] = t.spreadByWidth[w].Lookup(api, chunks[i])
		}
		recon = api.Add(recon, api.Mul(chunks[i], uint64(1)<<off))
		off += uint(w)
	}
	api.AssertIsEqual(val, recon)

	return spreads
}

var (
	// s0 = ROTR(7) ^ ROTR(18) ^ SHR(3):
	// Required cuts: 3, 7, 18, plus 16-boundaries: (16+7)%32=23, (16+18)%32=2, 16+3=19.
	// Sorted cuts: 0, 2, 3, 7, 18, 19, 23, 32 -> refine gaps > 8 (7..18 -> 7,13,18; 23..32 -> 23,28,32)
	s0Widths = []int{2, 1, 4, 6, 5, 1, 4, 5, 4}

	// s1 = ROTR(17) ^ ROTR(19) ^ SHR(10):
	// Required cuts: 10, 17, 19, plus 16-boundaries: (16+17)%32=1, (16+19)%32=3, 16+10=26.
	// Sorted cuts: 0, 1, 3, 10, 17, 19, 26, 32
	s1Widths = []int{1, 2, 7, 7, 2, 7, 6}

	// S0 = ROTR(2) ^ ROTR(13) ^ ROTR(22):
	// Required cuts: 2, 13, 22, plus 16-boundaries: 18, 29, 6.
	// Sorted cuts: 0, 2, 6, 13, 18, 22, 29, 32
	bigS0Widths = []int{2, 4, 7, 5, 4, 7, 3}

	// S1 = ROTR(6) ^ ROTR(11) ^ ROTR(25):
	// Required cuts: 6, 11, 25, plus 16-boundaries: 22, 27, 9.
	// Sorted cuts: 0, 6, 9, 11, 22, 25, 27, 32 -> refine 11..22 -> 11, 17, 22
	bigS1Widths = []int{6, 3, 2, 6, 5, 3, 2, 5}
)

func (t *glSHA256Tables) sigma0(api frontend.API, w frontend.Variable) frontend.Variable {
	sp := t.splitAndSpreadAny(api, w, s0Widths)
	lo, hi := rotateSum3(api, sp, s0Widths, [3]int{7, 18, 3}, [3]bool{false, false, true})

	return t.unspreadEven32(api, lo, hi)
}

func (t *glSHA256Tables) sigma1(api frontend.API, w frontend.Variable) frontend.Variable {
	sp := t.splitAndSpreadAny(api, w, s1Widths)
	lo, hi := rotateSum3(api, sp, s1Widths, [3]int{17, 19, 10}, [3]bool{false, false, true})

	return t.unspreadEven32(api, lo, hi)
}

func (t *glSHA256Tables) bigSigma0(api frontend.API, a frontend.Variable) frontend.Variable {
	sp := t.splitAndSpreadAny(api, a, bigS0Widths)
	lo, hi := rotateSum3(api, sp, bigS0Widths, [3]int{2, 13, 22}, [3]bool{false, false, false})

	return t.unspreadEven32(api, lo, hi)
}

func (t *glSHA256Tables) bigSigma1(api frontend.API, e frontend.Variable) frontend.Variable {
	sp := t.splitAndSpreadAny(api, e, bigS1Widths)
	lo, hi := rotateSum3(api, sp, bigS1Widths, [3]int{6, 11, 25}, [3]bool{false, false, false})

	return t.unspreadEven32(api, lo, hi)
}

func (t *glSHA256Tables) maj(api frontend.API, a, b, c glSpreadWord32) frontend.Variable {
	sumLo := api.Add(a.spLo, b.spLo, c.spLo)
	sumHi := api.Add(a.spHi, b.spHi, c.spHi)

	return t.unspreadOdd32(api, sumLo, sumHi)
}

func (t *glSHA256Tables) ch(api frontend.API, e, f, g glSpreadWord32) frontend.Variable {
	const mask16Spread uint64 = 0x55555555
	notELo := api.Sub(mask16Spread, e.spLo)
	notEHi := api.Sub(mask16Spread, e.spHi)
	and1 := t.unspreadOdd32(api, api.Add(e.spLo, f.spLo), api.Add(e.spHi, f.spHi))
	and2 := t.unspreadOdd32(api, api.Add(notELo, g.spLo), api.Add(notEHi, g.spHi))

	return api.Add(and1, and2)
}

func (t *glSHA256Tables) compressBlocks(api frontend.API, msgWords []glSpreadWord32) [8]frontend.Variable {
	var h [8]glSpreadWord32
	for i := range 8 {
		h[i] = constGLSpreadWord32(sha256IV[i])
	}

	for blk := 0; blk < len(msgWords); blk += 16 {
		var w [64]glSpreadWord32
		copy(w[:16], msgWords[blk:blk+16])
		for i := 16; i < 64; i++ {
			s0 := t.sigma0(api, w[i-15].val)
			s1 := t.sigma1(api, w[i-2].val)
			sum := api.Add(w[i-16].val, s0, w[i-7].val, s1)
			w[i] = t.reduce32(api, sum, 2)
		}

		a, b, c, d, e, f, g, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for i := range 64 {
			S1 := t.bigSigma1(api, e.val)
			chVal := t.ch(api, e, f, g)
			temp1 := api.Add(uint64(sha256K[i]), hh.val, S1, chVal, w[i].val)
			S0 := t.bigSigma0(api, a.val)
			majVal := t.maj(api, a, b, c)
			temp2 := api.Add(S0, majVal)

			newE := t.reduce32(api, api.Add(d.val, temp1), 3)
			newA := t.reduce32(api, api.Add(temp1, temp2), 3)

			hh = g
			g = f
			f = e
			e = newE
			d = c
			c = b
			b = a
			a = newA
		}

		h[0] = t.reduce32(api, api.Add(h[0].val, a.val), 1)
		h[1] = t.reduce32(api, api.Add(h[1].val, b.val), 1)
		h[2] = t.reduce32(api, api.Add(h[2].val, c.val), 1)
		h[3] = t.reduce32(api, api.Add(h[3].val, d.val), 1)
		h[4] = t.reduce32(api, api.Add(h[4].val, e.val), 1)
		h[5] = t.reduce32(api, api.Add(h[5].val, f.val), 1)
		h[6] = t.reduce32(api, api.Add(h[6].val, g.val), 1)
		h[7] = t.reduce32(api, api.Add(h[7].val, hh.val), 1)
	}

	var out [8]frontend.Variable
	for i := range 8 {
		out[i] = h[i].val
	}

	return out
}

// packBytesToGLWords packs padded message bytes (each byte in [0, 256), already
// range-checked via spread8 when non-const) into 16*nBlocks glSpreadWord32s.
type glByte struct {
	val frontend.Variable
	sp  frontend.Variable // spread8(val)
}

func constGLByte(b byte) glByte {
	return glByte{val: uint64(b), sp: spreadU16Const(uint16(b))}
}

func (t *glSHA256Tables) u32ToBytesBE(api frontend.API, w frontend.Variable) [4]glByte {
	outs, err := api.Compiler().NewHint(glSplitChunksHint, 4, w, 8, 8, 8, 8)
	if err != nil {
		panic(err)
	}
	var bs [4]glByte
	var recon frontend.Variable = 0
	for k := range 4 {
		sp := t.spread8.Lookup(api, outs[k])
		// Big-endian: bs[3] is LSB (k=0), bs[0] is MSB (k=3).
		bs[3-k] = glByte{val: outs[k], sp: sp}
		recon = api.Add(recon, api.Mul(outs[k], uint64(1)<<uint(8*k)))
	}
	api.AssertIsEqual(w, recon)

	return bs
}

func (t *glSHA256Tables) hashBytes(api frontend.API, msg []glByte) [8]frontend.Variable {
	nBlocks := (len(msg) + 9 + 63) / 64
	padded := make([]glByte, nBlocks*64)
	zero := constGLByte(0)
	for i := range padded {
		padded[i] = zero
	}
	copy(padded, msg)
	padded[len(msg)] = constGLByte(0x80)
	bitLen := uint64(len(msg)) * 8
	for i := range 8 {
		padded[len(padded)-8+i] = constGLByte(byte(bitLen >> uint(8*(7-i)))) // #nosec G115
	}

	words := make([]glSpreadWord32, nBlocks*16)
	for w := range words {
		b0, b1, b2, b3 := padded[4*w], padded[4*w+1], padded[4*w+2], padded[4*w+3]
		words[w] = glSpreadWord32{
			val:  api.Add(b3.val, api.Mul(b2.val, uint64(1)<<8), api.Mul(b1.val, uint64(1)<<16), api.Mul(b0.val, uint64(1)<<24)),
			spLo: api.Add(b3.sp, api.Mul(b2.sp, uint64(1)<<16)),
			spHi: api.Add(b1.sp, api.Mul(b0.sp, uint64(1)<<16)),
		}
	}

	return t.compressBlocks(api, words)
}

// GoldilocksSHA256CompactNoteCommitmentLookupCircuit computes the 1-block
// SHA-256 note commitment over Goldilocks using Native LogUp-GKR lookup tables.
func GoldilocksSHA256CompactNoteCommitmentLookupCircuit(
	api frontend.API,
	col *nativelookup.Collector,
	valLo, valHi frontend.Variable,
	tokenTypeWords []frontend.Variable,
	randWords []frontend.Variable,
) [8]frontend.Variable {
	t := newGLSHA256Tables(col)
	msg := make([]glByte, 0, 55)
	msg = append(msg, constGLByte(compactTagNoteCommit))
	hiB := t.u32ToBytesBE(api, valHi)
	loB := t.u32ToBytesBE(api, valLo)
	msg = append(msg, hiB[:]...)
	msg = append(msg, loB[:]...)
	w1B := t.u32ToBytesBE(api, tokenTypeWords[1])
	msg = append(msg, w1B[2], w1B[3])
	for i := 2; i < 8; i++ {
		wb := t.u32ToBytesBE(api, tokenTypeWords[i])
		msg = append(msg, wb[:]...)
	}
	for i := range 5 {
		rb := t.u32ToBytesBE(api, randWords[i])
		msg = append(msg, rb[:]...)
	}

	return t.hashBytes(api, msg)
}

// GoldilocksSHA256CompactTypeCommitmentLookupCircuit computes the 1-block
// SHA-256 type commitment over Goldilocks using Native LogUp-GKR lookup tables.
func GoldilocksSHA256CompactTypeCommitmentLookupCircuit(
	api frontend.API,
	col *nativelookup.Collector,
	tokenTypeWords []frontend.Variable,
	typeRandWords []frontend.Variable,
) [8]frontend.Variable {
	t := newGLSHA256Tables(col)
	msg := make([]glByte, 0, 47)
	msg = append(msg, constGLByte(compactTagTypeCommit))
	w1B := t.u32ToBytesBE(api, tokenTypeWords[1])
	msg = append(msg, w1B[2], w1B[3])
	for i := 2; i < 8; i++ {
		wb := t.u32ToBytesBE(api, tokenTypeWords[i])
		msg = append(msg, wb[:]...)
	}
	for i := range 5 {
		rb := t.u32ToBytesBE(api, typeRandWords[i])
		msg = append(msg, rb[:]...)
	}

	return t.hashBytes(api, msg)
}

// GoldilocksSHA256NoteCommitmentLookupCircuit computes the 2-block full
// SHA-256 note commitment over Goldilocks using Native LogUp-GKR lookup tables.
func GoldilocksSHA256NoteCommitmentLookupCircuit(
	api frontend.API,
	col *nativelookup.Collector,
	valLo, valHi frontend.Variable,
	tokenTypeWords []frontend.Variable,
	randWords []frontend.Variable,
) [8]frontend.Variable {
	t := newGLSHA256Tables(col)
	msg := make([]glByte, 0, 73)
	msg = append(msg, constGLByte(compactTagNoteCommit))
	hiB := t.u32ToBytesBE(api, valHi)
	loB := t.u32ToBytesBE(api, valLo)
	msg = append(msg, hiB[:]...)
	msg = append(msg, loB[:]...)
	for i := range 8 {
		wb := t.u32ToBytesBE(api, tokenTypeWords[i])
		msg = append(msg, wb[:]...)
	}
	for i := range 8 {
		rb := t.u32ToBytesBE(api, randWords[i])
		msg = append(msg, rb[:]...)
	}

	return t.hashBytes(api, msg)
}

// GoldilocksSHA256TypeCommitmentLookupCircuit computes the 2-block full
// SHA-256 type commitment over Goldilocks using Native LogUp-GKR lookup tables.
func GoldilocksSHA256TypeCommitmentLookupCircuit(
	api frontend.API,
	col *nativelookup.Collector,
	tokenTypeWords []frontend.Variable,
	typeRandWords []frontend.Variable,
) [8]frontend.Variable {
	t := newGLSHA256Tables(col)
	msg := make([]glByte, 0, 65)
	msg = append(msg, constGLByte(compactTagTypeCommit))
	for i := range 8 {
		wb := t.u32ToBytesBE(api, tokenTypeWords[i])
		msg = append(msg, wb[:]...)
	}
	for i := range 8 {
		rb := t.u32ToBytesBE(api, typeRandWords[i])
		msg = append(msg, rb[:]...)
	}

	return t.hashBytes(api, msg)
}
