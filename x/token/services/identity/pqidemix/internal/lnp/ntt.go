/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"math/big"
	"math/bits"
)

// Poly represents a polynomial of degree < D=64 in Z[X]/(X^64+1).
type Poly [D]int64

// CRTPoly represents a polynomial in the 3-prime NTT/CRT domain over
// d64_p0, d64_p1, d64_p2. Each entry is stored in [0, p_i) in Montgomery
// representation (x * 2^64 mod p_i).
type CRTPoly [3][D]int64

// nttFwdTable52 holds precomputed 52-bit Montgomery constants and twiddle
// vectors for AVX-512IFMA forward 64-point negacyclic NTT.
type nttFwdTable52 struct {
	P         uint64
	PInvNeg52 uint64
	R2_52     uint64
	S1        uint64
	S2        [2]uint64
	S3        [4]uint64
	S4        [8]uint64
	S5a       [8]uint64
	S5b       [8]uint64
	S6a       [8]uint64
	S6b       [8]uint64
	S6c       [8]uint64
	S6d       [8]uint64
}

// nttInvTable52 holds precomputed 52-bit Montgomery constants and twiddle
// vectors for AVX-512IFMA inverse 64-point negacyclic NTT.
type nttInvTable52 struct {
	P         uint64
	PInvNeg52 uint64
	S1a       [8]uint64
	S1b       [8]uint64
	S1c       [8]uint64
	S1d       [8]uint64
	S2a       [8]uint64
	S2b       [8]uint64
	S3        [8]uint64
	S4        [4]uint64
	S5        [2]uint64
	S6        uint64
}

// crtP2CombineArgs holds precomputed 52-bit Montgomery and ECRT constants for
// AVX-512IFMA CRT reconstruction mod Q (P2).
type crtP2CombineArgs struct {
	Q         uint64
	QInvNeg52 uint64
	QHalf     int64
	PModQ     int64
	P         [3]int64
	PHalf     [3]int64
	PpMont52  [3]uint64
	InvPF64   [3]float64
}

var (
	moduliPU            [3]uint64
	moduliMontPInvNeg   [3]uint64
	moduliMontPInvNeg52 [3]uint64
	moduliMontR2        [3]uint64
	moduliINTTConstU    [3]uint64
	moduliINTTKD64U     [3]uint64
	invModuliPF64       [3]float64
	rootsMontU          [3][D]uint64
	negRootsMontU       [3][D]uint64
	kd64P2U             [3]uint64
	nttFwdTables52      [3]nttFwdTable52
	nttInvTables52      [3]nttInvTable52
	crtP2Args           crtP2CombineArgs

	// Montgomery constants for P2 modulus Q and P1 modulus P1Params.Q.
	qP2MontInvNeg uint64
	qP2PpMont     [3]uint64
	qP1MontInvNeg uint64
	qP1PpMont     [3]uint64

	// p0InvModP1 is ModuliP[0]^-1 mod ModuliP[1], and p0InvModP1Mont is its
	// 64-bit Montgomery representation (p0InvModP1 * 2^64 mod p1) for division-free
	// exact 2-prime Garner CRT.
	p0InvModP1     uint64
	p0InvModP1Mont uint64
)

// montInvNeg computes -m^-1 mod 2^64 for odd m.
func montInvNeg(m uint64) uint64 {
	inv := m
	for range 5 {
		inv *= 2 - m*inv
	}

	return -inv
}

// toMontDomain computes (a * 2^64) mod m for a < m.
func toMontDomain(a, m uint64) uint64 {
	_, rem := bits.Div64(a, 0, m)

	return rem
}

func init() {
	for i := range 3 {
		p := ModuliP[i]
		pu := uint64(p) //nolint:gosec // bounded modular residue < 2^50
		moduliPU[i] = pu
		pinvNeg := uint64(-moduliMontPInv[i]) //nolint:gosec // bounded modular residue < 2^50
		moduliMontPInvNeg[i] = pinvNeg
		pinvNeg52 := pinvNeg & ((uint64(1) << 52) - 1)
		moduliMontPInvNeg52[i] = pinvNeg52
		moduliMontR2[i] = modPos(moduliMontRedR[i], p)
		moduliINTTConstU[i] = modPos(moduliINTTConst[i], p)
		kd64P2U[i] = modPos(KD64P2[i], p)
		moduliINTTKD64U[i] = mulMod(moduliINTTConstU[i], kd64P2U[i], pu)
		invModuliPF64[i] = 1.0 / float64(p)

		r1_52 := (uint64(1) << 52) % pu
		r2_52 := mulMod(r1_52, r1_52, pu)
		var roots52, negRoots52 [D]uint64
		for k := range D {
			r := modPos(RootsD64[i][k], p)
			rootsMontU[i][k] = r
			if r == 0 {
				negRootsMontU[i][k] = 0
			} else {
				negRootsMontU[i][k] = pu - r
			}
			// Convert 64-bit Mont twiddle to 52-bit Mont twiddle: w_std * 2^52 mod p.
			wStd := montMulU(r, 1, pu, pinvNeg)
			w52 := mulMod(wStd, r1_52, pu)
			roots52[k] = w52
			if w52 == 0 {
				negRoots52[k] = 0
			} else {
				negRoots52[k] = pu - w52
			}
		}

		ft := &nttFwdTables52[i]
		ft.P = pu
		ft.PInvNeg52 = pinvNeg52
		ft.R2_52 = r2_52
		ft.S1 = roots52[1]
		ft.S2 = [2]uint64{roots52[2], roots52[3]}
		ft.S3 = [4]uint64{roots52[4], roots52[5], roots52[6], roots52[7]}
		for lane := range 8 {
			ft.S4[lane] = roots52[8+lane]
			ft.S5a[lane] = roots52[16+2*lane]
			ft.S5b[lane] = roots52[17+2*lane]
			ft.S6a[lane] = roots52[32+4*lane]
			ft.S6b[lane] = roots52[33+4*lane]
			ft.S6c[lane] = roots52[34+4*lane]
			ft.S6d[lane] = roots52[35+4*lane]
		}

		it := &nttInvTables52[i]
		it.P = pu
		it.PInvNeg52 = pinvNeg52
		for lane := range 8 {
			it.S1a[lane] = negRoots52[63-4*lane]
			it.S1b[lane] = negRoots52[62-4*lane]
			it.S1c[lane] = negRoots52[61-4*lane]
			it.S1d[lane] = negRoots52[60-4*lane]
			it.S2a[lane] = negRoots52[31-2*lane]
			it.S2b[lane] = negRoots52[30-2*lane]
			it.S3[lane] = negRoots52[15-lane]
		}
		it.S4 = [4]uint64{negRoots52[7], negRoots52[6], negRoots52[5], negRoots52[4]}
		it.S5 = [2]uint64{negRoots52[3], negRoots52[2]}
		it.S6 = negRoots52[1]
	}

	qu2 := uint64(Q)
	qP2MontInvNeg = montInvNeg(qu2)
	r1Q52 := (uint64(1) << 52) % qu2
	crtP2Args = crtP2CombineArgs{
		Q:         qu2,
		QInvNeg52: qP2MontInvNeg & ((uint64(1) << 52) - 1),
		QHalf:     (Q - 1) >> 1,
		PModQ:     PModQ,
		P:         ModuliP,
		PHalf:     [3]int64{(ModuliP[0] - 1) >> 1, (ModuliP[1] - 1) >> 1, (ModuliP[2] - 1) >> 1},
		InvPF64:   invModuliPF64,
	}
	for i := range 3 {
		qP2PpMont[i] = toMontDomain(uint64(PpModQ[i]), qu2)           //nolint:gosec // PpModQ[i] > 0
		crtP2Args.PpMont52[i] = mulMod(uint64(PpModQ[i]), r1Q52, qu2) //nolint:gosec // PpModQ[i] > 0
	}

	qu1 := uint64(P1Params.Q) //nolint:gosec // P1Params.Q > 0
	qP1MontInvNeg = montInvNeg(qu1)
	for i := range 3 {
		qP1PpMont[i] = toMontDomain(uint64(P1Params.PpModQ[i]), qu1) //nolint:gosec // PpModQ[i] > 0
	}

	// Precompute p0^-1 mod p1 (standard and 64-bit Montgomery domain) for exact 2-prime Garner reconstruction mod Q.
	p0InvModP1 = new(big.Int).ModInverse(big.NewInt(ModuliP[0]), big.NewInt(ModuliP[1])).Uint64()
	p0InvModP1Mont = toMontDomain(p0InvModP1, moduliPU[1])
}

// modPos reduces a mod m into [0, m), where m > 0.
func modPos(a, m int64) uint64 {
	r := a % m
	if r < 0 {
		r += m
	}

	return uint64(r) //nolint:gosec // bounded modular residue < 2^50
}

// addMod computes (a + b) mod m for a, b in [0, m) with m < 2^63.
func addMod(a, b, m uint64) uint64 {
	s := a + b
	if s >= m {
		s -= m
	}

	return s
}

// subMod computes (a - b) mod m for a, b in [0, m) with m < 2^63.
func subMod(a, b, m uint64) uint64 {
	if a >= b {
		return a - b
	}

	return a + m - b
}

// mulMod computes (a * b) mod m for a, b in [0, m) with m < 2^63.
func mulMod(a, b, m uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	_, rem := bits.Div64(hi, lo, m)

	return rem
}

// redC reduces a mod m into the centered range [-(m-1)/2, (m-1)/2] for odd m > 0.
func redC(a, m int64) int64 {
	r := a % m
	half := (m - 1) >> 1
	if r > half {
		r -= m
	} else if r < -half {
		r += m
	}

	return r
}

// montMulU computes (a * b * 2^-64) mod p in [0, p) for a, b in [0, p),
// p < 2^50, and pinvNeg = -p^-1 mod 2^64.
func montMulU(a, b, p, pinvNeg uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	m := lo * pinvNeg
	mhi, mlo := bits.Mul64(m, p)
	_, carry := bits.Add64(lo, mlo, 0)
	res := hi + mhi + carry
	if res >= p {
		res -= p
	}

	return res
}

// nttForward computes the forward 64-point negacyclic NTT for prime index pi
// (matching lazer's _ntt / roots_d64_p*), leaving output in [0, p_pi) in
// Montgomery domain.
//
//lint:ignore U1000 used on amd64, purego, and tests
func nttForward(c *[D]int64, pi int) {
	p := moduliPU[pi]
	pinvNeg := moduliMontPInvNeg[pi]
	r2 := moduliMontR2[pi]
	roots := &rootsMontU[pi]

	// Convert into Montgomery domain: c[j] = c[j] * 2^64 mod p.
	for j := range D {
		c[j] = int64(montMulU(uint64(c[j]), r2, p, pinvNeg)) //nolint:gosec // bounded modular residue < 2^50
	}

	k := 0
	for length := D >> 1; length > 0; length >>= 1 {
		for start := 0; start < D; start += 2 * length {
			k++
			root := roots[k]
			for j := start; j < start+length; j++ {
				u := uint64(c[j])                                    //nolint:gosec // c[j] is in [0, p)
				t := montMulU(root, uint64(c[j+length]), p, pinvNeg) //nolint:gosec // c[j+length] is in [0, p)
				c[j] = int64(addMod(u, t, p))                        //nolint:gosec // result is in [0, p) where p < 2^50
				c[j+length] = int64(subMod(u, t, p))                 //nolint:gosec // result is in [0, p) where p < 2^50
			}
		}
	}
}

// div2ModQCentered computes x * 2^-1 mod q in [-(q-1)/2, (q-1)/2] for odd q > 0
// and |x| < q, avoiding 128-bit division.
func div2ModQCentered(x, q int64) int64 {
	if x&1 != 0 {
		if x > 0 {
			x -= q
		} else {
			x += q
		}
	}

	return x >> 1
}

// nttInverse computes the inverse 64-point negacyclic NTT for prime index pi
// (matching lazer's _intt / roots_d64_p*). Input is in [0, p_pi) in Montgomery
// domain; output is in [0, p_pi) in standard domain scaled by scaleConst
// (typically moduliINTTConstU[pi] for plain INTT or moduliINTTKD64U[pi] for
// fused INTT + ECRT k_i multiplication).
//
//lint:ignore U1000 used on amd64, purego, and tests
func nttInverseScaled(out *[D]uint64, in *[D]int64, pi int, scaleConst uint64) {
	p := moduliPU[pi]
	pinvNeg := moduliMontPInvNeg[pi]
	negRoots := &negRootsMontU[pi]

	for j := range D {
		out[j] = uint64(in[j]) //nolint:gosec // bounded modular residue < 2^50
	}

	k := D
	for length := 1; length < D; length <<= 1 {
		for start := 0; start < D; start += 2 * length {
			k--
			root := negRoots[k]
			for j := start; j < start+length; j++ {
				t := out[j]
				v := out[j+length]
				out[j] = addMod(t, v, p)
				diff := subMod(t, v, p)
				out[j+length] = montMulU(root, diff, p, pinvNeg)
			}
		}
	}

	// Multiply by scaleConst and leave Montgomery domain in one step.
	for j := range D {
		out[j] = montMulU(out[j], scaleConst, p, pinvNeg)
	}
}
