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
// from packed bitmasks pBits and nBits (len(pBits)*8 == ncols).
//
//lint:ignore U1000 used on non-AVX512 targets, purego builds, and asm equivalence tests
func szAcc4RowsFromBitsGeneric(acc0, acc1, acc2, acc3 []int64, pBits, nBits []byte, s0, s1, s2, s3 int64) {
	for b := range pBits {
		p := pBits[b]
		n := nBits[b]
		pos := p & ^n
		neg := n & ^p
		base := b << 3
		for bit := range 8 {
			m := byte(1 << uint(bit))
			if pos&m != 0 {
				j := base + bit
				acc0[j] += s0
				acc1[j] += s1
				acc2[j] += s2
				acc3[j] += s3
			} else if neg&m != 0 {
				j := base + bit
				acc0[j] -= s0
				acc1[j] -= s1
				acc2[j] -= s2
				acc3[j] -= s3
			}
		}
	}
}

// dotFromBitsGeneric computes sum_j (p_j - n_j) * sFlat[j] directly from packed
// bitmasks pBits and nBits.
//
//lint:ignore U1000 used on non-AVX512 targets, purego builds, and asm equivalence tests
func dotFromBitsGeneric(sFlat []int64, pBits, nBits []byte) int64 {
	var acc int64
	for b := range pBits {
		p := pBits[b]
		n := nBits[b]
		pos := p & ^n
		neg := n & ^p
		base := b << 3
		for bit := range 8 {
			m := byte(1 << uint(bit))
			if pos&m != 0 {
				acc += sFlat[base+bit]
			} else if neg&m != 0 {
				acc -= sFlat[base+bit]
			}
		}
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
