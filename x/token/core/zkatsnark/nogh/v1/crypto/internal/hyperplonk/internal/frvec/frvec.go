/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package frvec provides accelerated bn254/fr vector kernels for HyperPlonk.
//
// On arm64 (unless built with -tags purego), all hot kernels execute hand-tuned
// ARM64 assembly (frvec_arm64.s). On amd64, frvec_amd64.go provides the build
// and CPU-feature dispatch hooks for future ADX/BMI2 assembly while currently
// delegating to the pure-Go reference kernels in frvec_fallback.go.
package frvec

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
)

// Fold fixes the first variable of t to r in place, returning the folded slice
// of half length.
func Fold(t polynomial.MultiLin, r fr.Element) polynomial.MultiLin {
	mid := len(t) / 2
	if mid > 0 {
		foldRangeKernel(t[:mid], t[mid:], r)
	}

	return t[:mid]
}

// FoldRange computes lo[i] = lo[i] + r*(hi[i] - lo[i]) for 0 <= i < len(lo).
func FoldRange(lo, hi []fr.Element, r fr.Element) {
	if len(lo) > 0 {
		_ = hi[len(lo)-1]
		foldRangeKernel(lo, hi, r)
	}
}

// FoldPublic fixes the first variable of a PUBLIC (non-secret) table to r in
// place, skipping entries where hi[i] == lo[i].
func FoldPublic(t polynomial.MultiLin, r fr.Element) polynomial.MultiLin {
	mid := len(t) / 2
	if mid > 0 {
		foldPublicRangeKernel(t[:mid], t[mid:], r)
	}

	return t[:mid]
}

// FoldPublicRange computes lo[i] = lo[i] + r*(hi[i] - lo[i]) for PUBLIC
// (non-secret) slices, skipping entries where hi[i] == lo[i].
func FoldPublicRange(lo, hi []fr.Element, r fr.Element) {
	if len(lo) > 0 {
		_ = hi[len(lo)-1]
		foldPublicRangeKernel(lo, hi, r)
	}
}

// Eq expands eq[0] (initially holding the scalar coefficient) into the full
// table b -> eq[0] * eq(pt, b) of length 1<<len(pt).
func Eq(eq []fr.Element, pt []fr.Element) {
	if len(pt) == 0 {
		return
	}
	if len(pt) >= 63 {
		panic("frvec: Eq point length overflow")
	}
	_ = eq[(1<<len(pt))-1]
	eqKernel(eq, pt)
}

// AddEqLastLevel fuses the final level of Eq directly into dst:
//
//	t = sub[i] * (*last)
//	dst[2*i]   += sub[i] - t
//	dst[2*i+1] += t
func AddEqLastLevel(dst, sub []fr.Element, last *fr.Element) {
	if len(sub) > 0 {
		_ = dst[2*len(sub)-1]
		addEqLastLevelKernel(dst, sub, last)
	}
}

// ProductEvalRange0 accumulates s(0), s(1), s(2) for the degree-2 product gate
// f(b)*w(b) over b in [start, end) into local[0..2].
func ProductEvalRange0(f, w []fr.Element, start, end, half int, local []fr.Element) {
	if end <= start {
		return
	}
	if start < 0 || half < 0 {
		panic("frvec: negative index in ProductEvalRange0")
	}
	_ = f[end-1+half]
	_ = w[end-1+half]
	_ = local[2]
	productEvalRange0Kernel(f, w, start, end, half, local)
}

// ProductEval12 computes s1 = Σ fHi[i]*wHi[i] and
// s2 = Σ (2*fHi[i] - fLo[i])*(2*wHi[i] - wLo[i]) over 0 <= i < len(fLo)
// in a single L1D-friendly pass.
func ProductEval12(fLo, fHi, wLo, wHi []fr.Element) (s1, s2 fr.Element) {
	n := len(fLo)
	if n == 0 {
		return s1, s2
	}
	_ = fHi[n-1]
	_ = wLo[n-1]
	_ = wHi[n-1]

	return productEval12Kernel(fLo, fHi, wLo, wHi)
}

// LayerGruenEval computes sum1 and sumInf for the grandprod layer Gruen
// sumcheck inner loop over b in [0, half).
func LayerGruenEval(tL1, tR1, tL2, tR2, eqRem []fr.Element, half int) (sum1, sumInf fr.Element) {
	return LayerGruenEvalRange(tL1, tR1, tL2, tR2, eqRem, 0, half, half)
}

// LayerGruenEvalRange computes sum1 and sumInf for the grandprod layer Gruen
// sumcheck inner loop over b in [start, end) with stride half.
func LayerGruenEvalRange(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	if end <= start {
		return sum1, sumInf
	}
	if start < 0 || half < 0 {
		panic("frvec: negative index in LayerGruenEvalRange")
	}
	_ = tL1[end-1+half]
	_ = tR1[end-1+half]
	_ = tL2[end-1+half]
	_ = tR2[end-1+half]
	_ = eqRem[end-1]

	return layerGruenEvalRangeKernel(tL1, tR1, tL2, tR2, eqRem, start, end, half)
}

// LayerGruenEval12Range computes sum1 = Σ eq*(l1(1)*r1(1) + l2(1)*r2(1)) and
// sum2 = Σ eq*(l1(2)*r1(2) + l2(2)*r2(2)) over b in [start, end) with stride
// half, where f(2) = 2*f(1) - f(0). Used for extra degree-2 gate terms.
func LayerGruenEval12Range(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sum2 fr.Element) {
	if end <= start {
		return sum1, sum2
	}
	if start < 0 || half < 0 {
		panic("frvec: negative index in LayerGruenEval12Range")
	}
	_ = tL1[end-1+half]
	_ = tR1[end-1+half]
	_ = tL2[end-1+half]
	_ = tR2[end-1+half]
	_ = eqRem[end-1]

	return layerGruenEval12RangeKernel(tL1, tR1, tL2, tR2, eqRem, start, end, half)
}

// LogUpLayerGruenEvalRange computes sum1 and sumInf for the LogUp-GKR layer
// Gruen sumcheck inner loop over b in [start, end) with stride half.
func LogUpLayerGruenEvalRange(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	if end <= start {
		return sum1, sumInf
	}
	if start < 0 || half < 0 {
		panic("frvec: negative index in LogUpLayerGruenEvalRange")
	}
	_ = pL[end-1+half]
	_ = pR[end-1+half]
	_ = qL[end-1+half]
	_ = qR[end-1+half]
	_ = eqRem[end-1]

	return logUpLayerGruenEvalRangeKernel(pL, pR, qL, qR, eqRem, lambda, start, end, half)
}

// GateGruenEvalRange computes sum1, sum2, and sumInf for the plain-gate Gruen
// zerocheck inner loop over b in [start, end) with stride half.
func GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, start, end, half int) (sum1, sum2, sumInf fr.Element) {
	if end <= start {
		return sum1, sum2, sumInf
	}
	if start < 0 || half < 0 {
		panic("frvec: negative index in GateGruenEvalRange")
	}
	_ = tQL[end-1+half]
	_ = tQR[end-1+half]
	_ = tQM[end-1+half]
	_ = tQO[end-1+half]
	_ = tQCPi[end-1+half]
	_ = tA[end-1+half]
	_ = tB[end-1+half]
	_ = tC[end-1+half]
	_ = eqRem[end-1]

	return gateGruenEvalRangeKernel(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, start, end, half)
}

// InnerProd returns Σ_i a[i] * b[i] mod q.
func InnerProd(a, b []fr.Element) fr.Element {
	if len(a) == 0 {
		return fr.Element{}
	}
	_ = b[len(a)-1]

	return innerProdKernel(a, b)
}

// InnerProdStrided4 returns Σ_i t[4*i+col] * eq[i] mod q.
func InnerProdStrided4(t, eq []fr.Element, col int) fr.Element {
	if len(eq) == 0 {
		return fr.Element{}
	}
	_ = t[4*(len(eq)-1)+col]

	return innerProdStrided4Kernel(t, eq, col)
}

// HasPreconvEq52 reports whether ToSOA52 + InnerProdEq52 / InnerProdStrided4Eq52
// use AVX-512 IFMA52 pre-converted AoSoA-8 tables on this CPU.
func HasPreconvEq52() bool {
	return hasPreconvEq52Kernel()
}

// ToSOA52 converts floor(len(src)/8)*8 elements of src into AoSoA-8 radix-2^52
// layout in dst (which must have length >= 5*(len(src)&^7)). On platforms
// without IFMA52 it is a no-op.
func ToSOA52(dst []uint64, src []fr.Element) {
	n8 := len(src) &^ 7
	if n8 == 0 {
		return
	}
	_ = dst[5*n8-1]
	toSOA52Kernel(dst, src, n8)
}

// InnerProdEq52 returns Σ_i a[i] * eqOrig[i] mod q, using pre-converted
// AoSoA-8 radix-2^52 eq52 (produced by ToSOA52 for eqOrig) when supported.
func InnerProdEq52(a []fr.Element, eq52 []uint64, eqOrig []fr.Element) fr.Element {
	if len(a) == 0 {
		return fr.Element{}
	}
	_ = eqOrig[len(a)-1]

	return innerProdEq52Kernel(a, eq52, eqOrig)
}

// InnerProdStrided4Eq52 returns Σ_i t[4*i+col] * eqOrig[i] mod q, using
// pre-converted AoSoA-8 radix-2^52 eq52 (produced by ToSOA52 for eqOrig) when
// supported.
func InnerProdStrided4Eq52(t []fr.Element, eq52 []uint64, eqOrig []fr.Element, col int) fr.Element {
	if len(eqOrig) == 0 {
		return fr.Element{}
	}
	_ = t[4*(len(eqOrig)-1)+col]

	return innerProdStrided4Eq52Kernel(t, eq52, eqOrig, col)
}

// InnerProd4Cols returns [Σ_i t[4*i+col] * eq[i] mod q] for all 4 columns
// col = 0..3 in a single L1D-tiled pass over t and eq.
func InnerProd4Cols(t, eq []fr.Element) [4]fr.Element {
	return InnerProdMaskedCols(t, eq, 0xF)
}

// InnerProdMaskedCols returns [Σ_i t[4*i+col] * eq[i] mod q] for every column
// col in 0..3 with (mask&(1<<col)) != 0 (and zero for unrequested columns) in
// a single L1D-tiled pass over t and eq.
func InnerProdMaskedCols(t, eq []fr.Element, mask uint8) [4]fr.Element {
	mask &= 0xF
	if len(eq) == 0 || mask == 0 {
		return [4]fr.Element{}
	}
	_ = t[4*len(eq)-1]

	return innerProdMaskedColsKernel(t, eq, mask)
}

// AddScaledStrided4 computes w[4*i+col] += (*scalar) * eq[i] for 0 <= i < len(eq).
func AddScaledStrided4(w, eq []fr.Element, scalar *fr.Element, col int) {
	if len(eq) > 0 {
		_ = w[4*(len(eq)-1)+col]
		addScaledStrided4Kernel(w, eq, scalar, col)
	}
}

// MulPairs computes dst[i] = src[2*i] * src[2*i+1] for 0 <= i < len(dst).
func MulPairs(dst, src []fr.Element) {
	if len(dst) > 0 {
		_ = src[2*len(dst)-1]
		mulPairsKernel(dst, src)
	}
}

// MulByConst computes a[i] *= (*c) mod q in place.
func MulByConst(a []fr.Element, c *fr.Element) {
	if len(a) > 0 {
		mulByConstKernel(a, c)
	}
}

// HalvesScaled splits v into l[i] = v[2*i] * (*scale) and r[i] = v[2*i+1].
func HalvesScaled(l, r, v []fr.Element, scale *fr.Element) {
	if len(l) > 0 {
		_ = r[len(l)-1]
		_ = v[2*len(l)-1]
		halvesScaledKernel(l, r, v, scale)
	}
}

// Deinterleave splits v into l[i] = v[2*i] and r[i] = v[2*i+1] for 0 <= i < len(l).
func Deinterleave(l, r, v []fr.Element) {
	if len(l) > 0 {
		_ = r[len(l)-1]
		_ = v[2*len(l)-1]
		deinterleaveKernel(l, r, v)
	}
}

// AddScaled computes dst[i] += (*scale) * src[i] mod q for 0 <= i < len(dst).
func AddScaled(dst, src []fr.Element, scale *fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		addScaledKernel(dst, src, scale)
	}
}

// EqLevelSplit expands prev[0..m-1] into dst[0..2*m-1] in split-halves layout:
// dst[x] = prev[x] * (1 - *pt) and dst[x+m] = prev[x] * (*pt).
func EqLevelSplit(dst, prev []fr.Element, pt *fr.Element) {
	m := len(prev)
	if m > 0 {
		_ = dst[2*m-1]
		eqLevelSplitKernel(dst, prev, pt)
	}
}

// EqLevelSplitRange expands prev[0..m-1] into separate dstLo[0..m-1] and
// dstHi[0..m-1] slices: dstLo[x] = prev[x]*(1 - *pt) and dstHi[x] = prev[x]*(*pt).
func EqLevelSplitRange(dstLo, dstHi, prev []fr.Element, pt *fr.Element) {
	m := len(prev)
	if m == 0 {
		return
	}
	if len(dstLo) < m || len(dstHi) < m {
		panic("frvec: EqLevelSplitRange destination slice too short")
	}
	eqLevelSplitRangeKernel(dstLo, dstHi, prev, pt)
}

// WiringLeaves computes num[i] = beta*w[i] + gamma + (startID + i) and
// den[i] = beta*w[i] + gamma + sigma[i] for 0 <= i < len(num).
func WiringLeaves(num, den, w, sigma []fr.Element, beta, gamma, startID *fr.Element) {
	n := len(num)
	if n > 0 {
		_ = den[n-1]
		_ = w[n-1]
		_ = sigma[n-1]
		wiringLeavesKernel(num, den, w, sigma, beta, gamma, startID)
	}
}

// LogUpCombineLayer computes curP[x] = nextP[2x]*nextQ[2x+1] + nextP[2x+1]*nextQ[2x]
// and curQ[x] = nextQ[2x]*nextQ[2x+1] for 0 <= x < len(curP).
func LogUpCombineLayer(curP, curQ, nextP, nextQ []fr.Element) {
	n := len(curP)
	if n > 0 {
		_ = curQ[n-1]
		_ = nextP[2*n-1]
		_ = nextQ[2*n-1]
		logUpCombineLayerKernel(curP, curQ, nextP, nextQ)
	}
}

// LogUpBuildLeaves computes dstQ[i] = gamma + id[i] + beta*col1[i] + beta^2*col2[i]
// for 0 <= i < len(dstQ).
func LogUpBuildLeaves(dstQ, id, col1, col2 []fr.Element, beta, gamma *fr.Element) {
	n := len(dstQ)
	if n > 0 {
		_ = id[n-1]
		_ = col1[n-1]
		_ = col2[n-1]
		logUpBuildLeavesKernel(dstQ, id, col1, col2, beta, gamma)
	}
}

// Clear zeroes all elements of s. On amd64 CPUs with AVX-512F, large slices
// (>= 256 KiB) are wiped using non-temporal streaming stores (VMOVNTDQ + SFENCE)
// to avoid DRAM RFO reads and L2/L3 cache pollution.
func Clear(s []fr.Element) {
	if len(s) > 0 {
		clearKernel(s)
	}
}
