/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import "math/bits"

// crtPolyMACGeneric computes acc[j] = (acc[j] + montMul(a[j], b[j])) mod p
// for all D=64 coefficients, where a[j], b[j], acc[j] are in [0, p) in
// Montgomery domain and pinvNeg = -p^-1 mod 2^64.
//
//lint:ignore U1000 used on non-arm64 targets, purego builds, and asm equivalence tests
func crtPolyMACGeneric(acc, a, b *[D]int64, p, pinvNeg uint64) {
	for j := range D {
		hi, lo := bits.Mul64(uint64(a[j]), uint64(b[j])) //nolint:gosec // values are in [0, p) where p < 2^50
		m := lo * pinvNeg
		mhi, mlo := bits.Mul64(m, p)
		_, carry := bits.Add64(lo, mlo, 0)
		res := hi + mhi + carry
		if res >= p {
			res -= p
		}
		sum := uint64(acc[j]) + res //nolint:gosec // values are in [0, p) where p < 2^50
		if sum >= p {
			sum -= p
		}
		acc[j] = int64(sum) //nolint:gosec // values are in [0, p) where p < 2^50
	}
}

// szAcc4RowsFromBitsGeneric accumulates acc_k[j] += s_k * (p_j - n_j) directly
// from packed bitmasks pBits and nBits (len(pBits)*8 == ncols), branchlessly
// to eliminate 50% branch mispredictions.
//
//lint:ignore U1000 used on non-AVX512 targets, purego builds, and asm equivalence tests
func szAcc4RowsFromBitsGeneric(acc0, acc1, acc2, acc3 []int64, pBits, nBits []byte, s0, s1, s2, s3 int64) {
	for b := range pBits {
		p := pBits[b]
		n := nBits[b]
		base := b << 3
		a0 := acc0[base : base+8 : base+8]
		a1 := acc1[base : base+8 : base+8]
		a2 := acc2[base : base+8 : base+8]
		a3 := acc3[base : base+8 : base+8]
		for bit := range 8 {
			d := int64((p>>uint(bit))&1) - int64((n>>uint(bit))&1)
			a0[bit] += d * s0
			a1[bit] += d * s1
			a2[bit] += d * s2
			a3[bit] += d * s3
		}
	}
}

// szAcc4RowsBlockGeneric is a register-tiled branchless multi-row accumulator
// for non-AVX512 targets (arm64, purego): loads each 4-column accumulator tile
// into local variables once, accumulates all nrows rows, and stores once.
//
//lint:ignore U1000 used on non-AVX512 targets and purego builds
func szAcc4RowsBlockGeneric(acc0, acc1, acc2, acc3 []int64, bitsBlock []byte, rowStride, halfBytes, byteOff, chunk int, s0, s1, s2, s3 []int64) {
	nrows := len(s0)
	if nrows == 0 || chunk == 0 {
		return
	}
	if len(s1) < nrows || len(s2) < nrows || len(s3) < nrows {
		panic("lnp: szAcc4RowsBlockGeneric slice length mismatch")
	}
	for b := range chunk {
		base := b << 3
		a0 := acc0[base : base+8 : base+8]
		a1 := acc1[base : base+8 : base+8]
		a2 := acc2[base : base+8 : base+8]
		a3 := acc3[base : base+8 : base+8]

		var v0, v1, v2, v3 [8]int64
		copy(v0[:], a0)
		copy(v1[:], a1)
		copy(v2[:], a2)
		copy(v3[:], a3)

		pOff := byteOff + b
		nOff := halfBytes + byteOff + b
		for r := range nrows {
			p := bitsBlock[pOff]
			n := bitsBlock[nOff]
			pOff += rowStride
			nOff += rowStride
			sr0, sr1, sr2, sr3 := s0[r], s1[r], s2[r], s3[r]

			d0 := int64(p&1) - int64(n&1)
			d1 := int64((p>>1)&1) - int64((n>>1)&1)
			d2 := int64((p>>2)&1) - int64((n>>2)&1)
			d3 := int64((p>>3)&1) - int64((n>>3)&1)
			d4 := int64((p>>4)&1) - int64((n>>4)&1)
			d5 := int64((p>>5)&1) - int64((n>>5)&1)
			d6 := int64((p>>6)&1) - int64((n>>6)&1)
			d7 := int64((p>>7)&1) - int64((n>>7)&1)

			v0[0] += d0 * sr0
			v0[1] += d1 * sr0
			v0[2] += d2 * sr0
			v0[3] += d3 * sr0
			v0[4] += d4 * sr0
			v0[5] += d5 * sr0
			v0[6] += d6 * sr0
			v0[7] += d7 * sr0

			v1[0] += d0 * sr1
			v1[1] += d1 * sr1
			v1[2] += d2 * sr1
			v1[3] += d3 * sr1
			v1[4] += d4 * sr1
			v1[5] += d5 * sr1
			v1[6] += d6 * sr1
			v1[7] += d7 * sr1

			v2[0] += d0 * sr2
			v2[1] += d1 * sr2
			v2[2] += d2 * sr2
			v2[3] += d3 * sr2
			v2[4] += d4 * sr2
			v2[5] += d5 * sr2
			v2[6] += d6 * sr2
			v2[7] += d7 * sr2

			v3[0] += d0 * sr3
			v3[1] += d1 * sr3
			v3[2] += d2 * sr3
			v3[3] += d3 * sr3
			v3[4] += d4 * sr3
			v3[5] += d5 * sr3
			v3[6] += d6 * sr3
			v3[7] += d7 * sr3
		}

		copy(a0, v0[:])
		copy(a1, v1[:])
		copy(a2, v2[:])
		copy(a3, v3[:])
	}
}

// dotFromBitsGeneric computes sum_j (p_j - n_j) * sFlat[j] directly from packed
// bitmasks pBits and nBits, branchlessly to eliminate 50% branch mispredictions.
//
//lint:ignore U1000 used on non-AVX512 targets, purego builds, and asm equivalence tests
func dotFromBitsGeneric(sFlat []int64, pBits, nBits []byte) int64 {
	var acc int64
	for b := range pBits {
		p := pBits[b]
		n := nBits[b]
		s := sFlat[b<<3 : (b<<3)+8 : (b<<3)+8]
		acc += (int64(p&1) - int64(n&1)) * s[0]
		acc += (int64((p>>1)&1) - int64((n>>1)&1)) * s[1]
		acc += (int64((p>>2)&1) - int64((n>>2)&1)) * s[2]
		acc += (int64((p>>3)&1) - int64((n>>3)&1)) * s[3]
		acc += (int64((p>>4)&1) - int64((n>>4)&1)) * s[4]
		acc += (int64((p>>5)&1) - int64((n>>5)&1)) * s[5]
		acc += (int64((p>>6)&1) - int64((n>>6)&1)) * s[6]
		acc += (int64((p>>7)&1) - int64((n>>7)&1)) * s[7]
	}

	return acc
}

//lint:ignore U1000 used on non-AVX512 targets and purego builds
func polyAddQGeneric(dst, a, b *Poly, q int64) {
	qHalf := (q - 1) >> 1
	for i := range D {
		r := a[i] + b[i]
		if r > qHalf {
			r -= q
		} else if r < -qHalf {
			r += q
		}
		dst[i] = r
	}
}

//lint:ignore U1000 used on non-AVX512 targets and purego builds
func polySubQGeneric(dst, a, b *Poly, q int64) {
	qHalf := (q - 1) >> 1
	for i := range D {
		r := a[i] - b[i]
		if r > qHalf {
			r -= q
		} else if r < -qHalf {
			r += q
		}
		dst[i] = r
	}
}

//lint:ignore U1000 used on non-AVX512 targets and purego builds
func polyDiv2QGeneric(dst, src *Poly, q int64) {
	for i := range D {
		dst[i] = div2ModQCentered(src[i], q)
	}
}
