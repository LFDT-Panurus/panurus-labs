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
