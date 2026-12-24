//go:build arm64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package frvec

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

// BN254 scalar field modulus q and R² mod q (Montgomery form of 2²⁵⁶), referenced by frvec_arm64.s.
var (
	//lint:ignore U1000 referenced from frvec_arm64.s
	frModulus = fr.Element{
		0x43e1f593f0000001,
		0x2833e84879b97091,
		0xb85045b68181585d,
		0x30644e72e131a029,
	}
	//lint:ignore U1000 referenced from frvec_arm64.s
	frR2 = func() fr.Element {
		var b [fr.Bytes + 1]byte
		b[0] = 1
		var r fr.Element
		r.SetBytes(b[:]) // Montgomery form of 2^256 = R^2 mod q

		return r
	}()
)

//go:noescape
func foldAsm(lo, hi, r *fr.Element, n int)

//go:noescape
func foldPublicAsm(lo, hi, r *fr.Element, n int)

//go:noescape
func eqLevelAsm(eq, pt *fr.Element, prevLen int)

//go:noescape
func addEqLastLevelAsm(dst, sub, last *fr.Element, half int)

//go:noescape
func productEval2Asm(fLo, fHi, wLo, wHi *fr.Element, n int, out *fr.Element)

//go:noescape
func productEval12Asm(fLo, fHi, wLo, wHi *fr.Element, n int, s1, s2 *fr.Element)

//go:noescape
func layerGruenEvalAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)

//go:noescape
func logUpLayerGruenEvalAsm(pLLo, pLHi, pRLo, pRHi, qLLo, qLHi, qRLo, qRHi, eq, lambda *fr.Element, n int, sum1, sumInf *fr.Element)

type gateGruenArgs struct {
	ql, qr, qm, qo, qcpi *fr.Element
	a, b, c, eq          *fr.Element
	stride               int
	n                    int
	sum1, sum2, sumInf   *fr.Element
}

//go:noescape
func gateGruenEvalAsm(args *gateGruenArgs)

//go:noescape
func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)

//go:noescape
func innerProdStrided4Asm(t, eq *fr.Element, n int, out *fr.Element)

//go:noescape
func addScaledStrided4Asm(w, eq, scalar *fr.Element, n int)

//go:noescape
func mulPairsAsm(dst, src *fr.Element, n int)

//go:noescape
func mulByConstAsm(a, c *fr.Element, n int)

//go:noescape
func halvesScaledAsm(l, r, v, scale *fr.Element, n int)

//go:noescape
func eqLevelSplitAsm(dst, prev, pt *fr.Element, m int)

//go:noescape
func wiringLeavesAsm(num, den, w, sigma, beta, gamma, id, one *fr.Element, n int)

//go:noescape
func logUpCombineLayerAsm(curP, curQ, nextP, nextQ *fr.Element, n int)

//go:noescape
func logUpBuildLeavesAsm(dstQ, id, col1, col2, beta, beta2, gamma *fr.Element, n int)

func foldRangeKernel(lo, hi []fr.Element, r fr.Element) {
	foldAsm(&lo[0], &hi[0], &r, len(lo))
}

func foldPublicRangeKernel(lo, hi []fr.Element, r fr.Element) {
	foldPublicAsm(&lo[0], &hi[0], &r, len(lo))
}

func eqKernel(eq []fr.Element, pt []fr.Element) {
	prevLen := 1
	for i := range pt {
		eqLevelAsm(&eq[0], &pt[i], prevLen)
		prevLen <<= 1
	}
}

func addEqLastLevelKernel(dst, sub []fr.Element, last *fr.Element) {
	addEqLastLevelAsm(&dst[0], &sub[0], last, len(sub))
}

func productEvalRange0Kernel(f, w []fr.Element, start, end, half int, local []fr.Element) {
	const tile = 2048
	for off := start; off < end; off += tile {
		tEnd := min(off+tile, end)
		tn := tEnd - off
		var t0, t1, t2 fr.Element
		innerProdAsm(&f[off], &w[off], tn, &t0)
		innerProdAsm(&f[off+half], &w[off+half], tn, &t1)
		productEval2Asm(&f[off], &f[off+half], &w[off], &w[off+half], tn, &t2)
		local[0].Add(&local[0], &t0)
		local[1].Add(&local[1], &t1)
		local[2].Add(&local[2], &t2)
	}
}

func productEval12Kernel(fLo, fHi, wLo, wHi []fr.Element) (s1, s2 fr.Element) {
	productEval12Asm(&fLo[0], &fHi[0], &wLo[0], &wHi[0], len(fLo), &s1, &s2)

	return s1, s2
}

func layerGruenEvalRangeKernel(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	layerGruenEvalAsm(
		&tL1[start], &tL1[start+half],
		&tR1[start], &tR1[start+half],
		&tL2[start], &tL2[start+half],
		&tR2[start], &tR2[start+half],
		&eqRem[start], end-start, &sum1, &sumInf,
	)

	return sum1, sumInf
}

func layerGruenEval12RangeKernel(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (fr.Element, fr.Element) {
	return layerGruenEval12RangeGeneric(tL1, tR1, tL2, tR2, eqRem, start, end, half)
}

func logUpLayerGruenEvalRangeKernel(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	logUpLayerGruenEvalAsm(
		&pL[start], &pL[start+half],
		&pR[start], &pR[start+half],
		&qL[start], &qL[start+half],
		&qR[start], &qR[start+half],
		&eqRem[start], &lambda, end-start, &sum1, &sumInf,
	)

	return sum1, sumInf
}

func gateGruenEvalRangeKernel(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, start, end, half int) (sum1, sum2, sumInf fr.Element) {
	args := gateGruenArgs{
		ql:     &tQL[start],
		qr:     &tQR[start],
		qm:     &tQM[start],
		qo:     &tQO[start],
		qcpi:   &tQCPi[start],
		a:      &tA[start],
		b:      &tB[start],
		c:      &tC[start],
		eq:     &eqRem[start],
		stride: half * 32,
		n:      end - start,
		sum1:   &sum1,
		sum2:   &sum2,
		sumInf: &sumInf,
	}
	gateGruenEvalAsm(&args)

	return sum1, sum2, sumInf
}

func innerProdKernel(a, b []fr.Element) fr.Element {
	var out fr.Element
	innerProdAsm(&a[0], &b[0], len(a), &out)

	return out
}

func innerProdStrided4Kernel(t, eq []fr.Element, col int) fr.Element {
	var out fr.Element
	innerProdStrided4Asm(&t[col], &eq[0], len(eq), &out)

	return out
}

func hasPreconvEq52Kernel() bool                      { return false }
func toSOA52Kernel(_ []uint64, _ []fr.Element, _ int) {}
func innerProdEq52Kernel(a []fr.Element, _ []uint64, eqOrig []fr.Element) fr.Element {
	return innerProdKernel(a, eqOrig)
}
func innerProdStrided4Eq52Kernel(t []fr.Element, _ []uint64, eqOrig []fr.Element, col int) fr.Element {
	return innerProdStrided4Kernel(t, eqOrig, col)
}

func innerProdMaskedColsKernel(t, eq []fr.Element, mask uint8) [4]fr.Element {
	var out [4]fr.Element
	for col := range 4 {
		if mask&(1<<col) != 0 {
			out[col] = innerProdStrided4Kernel(t, eq, col)
		}
	}

	return out
}

func addScaledStrided4Kernel(w, eq []fr.Element, scalar *fr.Element, col int) {
	addScaledStrided4Asm(&w[col], &eq[0], scalar, len(eq))
}

func mulPairsKernel(dst, src []fr.Element) {
	mulPairsAsm(&dst[0], &src[0], len(dst))
}

func mulByConstKernel(a []fr.Element, c *fr.Element) {
	mulByConstAsm(&a[0], c, len(a))
}

func halvesScaledKernel(l, r, v []fr.Element, scale *fr.Element) {
	halvesScaledAsm(&l[0], &r[0], &v[0], scale, len(l))
}

func deinterleaveKernel(l, r, v []fr.Element) {
	deinterleaveGeneric(l, r, v)
}

func addScaledKernel(dst, src []fr.Element, scale *fr.Element) {
	addScaledGeneric(dst, src, scale)
}

func eqLevelSplitKernel(dst, prev []fr.Element, pt *fr.Element) {
	eqLevelSplitAsm(&dst[0], &prev[0], pt, len(prev))
}

func eqLevelSplitRangeKernel(dstLo, dstHi, prev []fr.Element, pt *fr.Element) {
	for i := range prev {
		var hi fr.Element
		hi.Mul(&prev[i], pt)
		dstHi[i] = hi
		dstLo[i].Sub(&prev[i], &hi)
	}
}

func wiringLeavesKernel(num, den, w, sigma []fr.Element, beta, gamma, startID *fr.Element) {
	var one fr.Element
	one.SetOne()
	wiringLeavesAsm(&num[0], &den[0], &w[0], &sigma[0], beta, gamma, startID, &one, len(num))
}

func logUpCombineLayerKernel(curP, curQ, nextP, nextQ []fr.Element) {
	logUpCombineLayerAsm(&curP[0], &curQ[0], &nextP[0], &nextQ[0], len(curP))
}

func logUpBuildLeavesKernel(dstQ, id, col1, col2 []fr.Element, beta, gamma *fr.Element) {
	var beta2 fr.Element
	beta2.Square(beta)
	logUpBuildLeavesAsm(&dstQ[0], &id[0], &col1[0], &col2[0], beta, &beta2, gamma, len(dstQ))
}

func clearKernel(s []fr.Element) {
	clear(s)
}
