/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import "math"

// PolyToCRT converts src from coefficient representation into 3-prime NTT/CRT
// representation in dst (matching lazer's poly_tocrt).
func PolyToCRT(dst *CRTPoly, src *Poly) {
	polyToCRTDispatch(dst, src)
}

// PolyToCRT2 converts src into only the first 2 CRT primes (p0, p1) for exact
// short-vector products whose integer coefficients satisfy |x| < (p0*p1 - p0)/2 (~2^98.9).
func PolyToCRT2(dst *CRTPoly, src *Poly) {
	polyToCRT2Dispatch(dst, src)
}

func polyToCRT2Generic(dst *CRTPoly, src *Poly) {
	for pi := range 2 {
		p := ModuliP[pi]
		p2 := p << 1
		d := &dst[pi]
		for j := range D {
			x := src[j]
			if x >= 0 {
				if x < p {
					d[j] = x
				} else if x < p2 {
					d[j] = x - p
				} else {
					d[j] = x % p
				}
			} else {
				if x >= -p {
					d[j] = x + p
				} else if x >= -p2 {
					d[j] = x + p2
				} else {
					d[j] = int64(modPos(x, p)) //nolint:gosec // values are in [0, p) where p < 2^50
				}
			}
		}
		nttForwardDispatch(d, pi)
	}
}

// CRTFromPoly2 converts a 2-prime (p0, p1) CRT polynomial back to centered
// coefficients mod Q using exact Garner reconstruction. Callers must guarantee
// every exact integer coefficient satisfies |x| <= (p0*p1 - p0)/2 (~2^98.9).
func CRTFromPoly2(dst *Poly, src *CRTPoly) {
	var r0, r1 [D]uint64
	nttInverseScaledDispatch(&r0, &src[0], 0, moduliINTTConstU[0])
	nttInverseScaledDispatch(&r1, &src[1], 1, moduliINTTConstU[1])

	p0 := ModuliP[0]
	p1 := ModuliP[1]
	p1u := moduliPU[1]
	p1Half := (p1 - 1) >> 1
	p1InvNeg := moduliMontPInvNeg[1]
	qMinusP0 := Q - p0 // 2356
	const qHalf = (Q - 1) >> 1
	invMont := p0InvModP1Mont

	for j := range D {
		u0 := r0[j]
		u1 := r1[j]
		// diff = (u1 - (u0 mod p1)) mod p1
		u0ModP1 := u0
		if u0ModP1 >= p1u {
			u0ModP1 -= p1u
		}
		diff := subMod(u1, u0ModP1, p1u)
		// Division-free: montMulU(diff, p0^-1 * 2^64 mod p1) = diff * p0^-1 mod p1.
		k := int64(montMulU(diff, invMont, p1u, p1InvNeg)) //nolint:gosec // k in [0, p1) < 2^50
		if k > p1Half {
			k -= p1
		}
		// Exact integer x = u0 + k*p0, so x mod Q = (u0 - k*(Q - p0)) mod Q.
		// |k*(Q - p0)| < 2^49 * 2356 < 2^61 fits in int64 with zero overflow.
		val := int64(u0) - k*qMinusP0 //nolint:gosec // u0 < p0 < 2^50
		r := remPosQ(val)
		if r > qHalf {
			r -= Q
		}
		dst[j] = r
	}
}

// diagToCRTGeneric fills dst = PolyToCRT(a + b*X^32) in the 64-bit Montgomery
// bit-reversed NTT layout without running an NTT.
//
//lint:ignore U1000 used on non-AVX512IFMA targets and purego builds
func diagToCRTGeneric(dst *CRTPoly, a, b int64) {
	for pi := range 3 {
		p := ModuliP[pi]
		pu := moduliPU[pi]
		pinv := moduliMontPInvNeg[pi]
		r2 := moduliMontR2[pi]
		aM := montMulU(modPos(a, p), r2, pu, pinv)
		bM := montMulU(modPos(b, p), r2, pu, pinv)
		t := montMulU(rootsMontU[pi][1], bM, pu, pinv)
		u := int64(addMod(aM, t, pu)) //nolint:gosec // in [0, p)
		v := int64(subMod(aM, t, pu)) //nolint:gosec // in [0, p)
		d := &dst[pi]
		for j := range D / 2 {
			d[j] = u
			d[j+D/2] = v
		}
	}
}

func polyToCRTGeneric(dst *CRTPoly, src *Poly) {
	for pi := range 3 {
		p := ModuliP[pi]
		p2 := p << 1
		d := &dst[pi]
		for j := range D {
			x := src[j]
			if x >= 0 {
				if x < p {
					d[j] = x
				} else if x < p2 {
					d[j] = x - p
				} else {
					d[j] = x % p
				}
			} else {
				if x >= -p {
					d[j] = x + p
				} else if x >= -p2 {
					d[j] = x + p2
				} else {
					d[j] = int64(modPos(x, p)) //nolint:gosec // values are in [0, p) where p < 2^50
				}
			}
		}
		nttForwardDispatch(d, pi)
	}
}

// CRTFromPoly converts src from 3-prime NTT/CRT representation back to
// centered coefficients mod Q in dst (matching lazer's poly_fromcrt).
// src is not modified.
func CRTFromPoly(dst *Poly, src *CRTPoly) {
	var r [3][D]uint64
	for pi := range 3 {
		nttInverseScaledDispatch(&r[pi], &src[pi], pi, moduliINTTKD64U[pi])
	}
	crtCombineP2Dispatch(dst, &r[0], &r[1], &r[2])
}

//lint:ignore U1000 used on non-AVX512IFMA targets and purego builds
func crtCombineP2Generic(dst *Poly, r0, r1, r2 *[D]uint64) {
	const qu = uint64(Q)
	const qHalf = (Q - 1) >> 1
	p0, p1, p2 := ModuliP[0], ModuliP[1], ModuliP[2]
	p0Half, p1Half, p2Half := (p0-1)>>1, (p1-1)>>1, (p2-1)>>1
	invP0, invP1, invP2 := invModuliPF64[0], invModuliPF64[1], invModuliPF64[2]
	pp0, pp1, pp2 := qP2PpMont[0], qP2PpMont[1], qP2PpMont[2]
	qInvNeg := qP2MontInvNeg

	for j := range D {
		x0 := int64(r0[j]) //nolint:gosec // values are in [0, p0) where p0 < 2^50
		if x0 > p0Half {
			x0 -= p0
		}
		x1 := int64(r1[j]) //nolint:gosec // values are in [0, p1) where p1 < 2^50
		if x1 > p1Half {
			x1 -= p1
		}
		x2 := int64(r2[j]) //nolint:gosec // values are in [0, p2) where p2 < 2^50
		if x2 > p2Half {
			x2 -= p2
		}

		// |x_i| <= p_i/2 < Q/2, so x_i + Q is in [0, Q) when x_i < 0.
		u0 := uint64(x0) //nolint:gosec // adjusted to [0, Q) immediately below
		if x0 < 0 {
			u0 = uint64(x0 + Q) //nolint:gosec // x0 + Q > 0
		}
		u1 := uint64(x1) //nolint:gosec // adjusted to [0, Q) immediately below
		if x1 < 0 {
			u1 = uint64(x1 + Q) //nolint:gosec // x1 + Q > 0
		}
		u2 := uint64(x2) //nolint:gosec // adjusted to [0, Q) immediately below
		if x2 < 0 {
			u2 = uint64(x2 + Q) //nolint:gosec // x2 + Q > 0
		}

		sumModQ := montMulU(u0, pp0, qu, qInvNeg)
		sumModQ = addMod(sumModQ, montMulU(u1, pp1, qu, qInvNeg), qu)
		sumModQ = addMod(sumModQ, montMulU(u2, pp2, qu, qInvNeg), qu)

		z := float64(x0)*invP0 + float64(x1)*invP1 + float64(x2)*invP2
		roundZ := int64(math.Round(z))

		// |roundZ| <= 2 and |PModQ| < Q, so roundZ*PModQ fits in int64 with |val| < 2*Q.
		val := int64(sumModQ) - roundZ*PModQ //nolint:gosec // sumModQ < Q < 2^51
		for val > qHalf {
			val -= Q
		}
		for val < -qHalf {
			val += Q
		}
		dst[j] = val
	}
}

// CRTMulAdd computes acc += a * b in the 3-prime CRT/NTT domain using the
// platform-dispatched crtPolyMAC kernel.
func CRTMulAdd(acc, a, b *CRTPoly) {
	for pi := range 3 {
		crtPolyMAC(&acc[pi], &a[pi], &b[pi], pi)
	}
}

// CRTAdd computes dst = a + b in the 3-prime CRT/NTT domain.
func CRTAdd(dst, a, b *CRTPoly) {
	for pi := range 3 {
		pu := moduliPU[pi]
		for j := range D {
			dst[pi][j] = int64(addMod(uint64(a[pi][j]), uint64(b[pi][j]), pu)) //nolint:gosec // values are in [0, p) where p < 2^50
		}
	}
}

// CRTSub computes dst = a - b in the 3-prime CRT/NTT domain.
func CRTSub(dst, a, b *CRTPoly) {
	for pi := range 3 {
		pu := moduliPU[pi]
		for j := range D {
			dst[pi][j] = int64(subMod(uint64(a[pi][j]), uint64(b[pi][j]), pu)) //nolint:gosec // values are in [0, p) where p < 2^50
		}
	}
}

// CRTAuto computes the Galois automorphism sigma_{-1}(f)(X) = f(X^{-1}) directly
// in the 3-prime NTT/CRT domain without running an NTT.
//
// In Z_{p_i}[X]/(X^64+1), Cooley-Tukey slot j evaluates at zeta^{2*br6(j)+1}.
// Since br6(63-j) = 63-br6(j), slot (63-j) evaluates at zeta^{-(2*br6(j)+1)}.
// This reversal j -> 63-j is also invariant under the 8x8 transpose used by
// nttForwardIFMA because (7-r)*8 + (7-c) = 63 - (r*8 + c).
// dst and src must not alias.
func CRTAuto(dst, src *CRTPoly) {
	for pi := range 3 {
		d := &dst[pi]
		s := &src[pi]
		for j := range D {
			d[j] = s[D-1-j]
		}
	}
}

// PolyToP0NTT converts src into the single-prime p0 NTT domain (used for
// exact small-norm inner products whose exact integer coefficients satisfy
// |c| < p0/2 ~ 5.6e14, such as Ajtai commitment checks mod 12289).
func PolyToP0NTT(dst *[D]int64, src *Poly) {
	p := ModuliP[0]
	for j := range D {
		x := src[j]
		if x < 0 {
			if x >= -p {
				dst[j] = x + p
			} else {
				dst[j] = int64(modPos(x, p)) //nolint:gosec // values are in [0, p) where p < 2^50
			}
		} else {
			if x < p {
				dst[j] = x
			} else {
				dst[j] = x % p
			}
		}
	}
	nttForwardDispatch(dst, 0)
}

// P0NTTDotToPolyModP computes dst = sum_i a[i]*b[i] in R_p (p = ModP = 12289,
// centered in [-6144, 6144]) from single-prime p0 NTT representations.
// Callers must guarantee every exact integer coefficient of the sum has
// magnitude < p0/2 so there is no wrap-around mod p0.
func P0NTTDotToPolyModP(dst *Poly, a, b [][D]int64) {
	var acc [D]int64
	for i := range a {
		crtPolyMAC(&acc, &a[i], &b[i], 0)
	}
	var r0 [D]uint64
	nttInverseScaledDispatch(&r0, &acc, 0, moduliINTTConstU[0])
	p0 := ModuliP[0]
	p0Half := (p0 - 1) >> 1
	for j := range D {
		x := int64(r0[j]) //nolint:gosec // values are in [0, p0) where p0 < 2^50
		if x > p0Half {
			x -= p0
		}
		dst[j] = redC(x, ModP)
	}
}
