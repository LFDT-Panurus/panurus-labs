//go:build (!arm64 && !amd64) || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package frvec

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

func foldRangeKernel(lo, hi []fr.Element, r fr.Element) {
	foldRangeGeneric(lo, hi, r)
}

func foldPublicRangeKernel(lo, hi []fr.Element, r fr.Element) {
	foldPublicRangeGeneric(lo, hi, r)
}

func eqKernel(eq []fr.Element, pt []fr.Element) {
	eqGeneric(eq, pt)
}

func addEqLastLevelKernel(dst, sub []fr.Element, last *fr.Element) {
	addEqLastLevelGeneric(dst, sub, last)
}

func productEvalRange0Kernel(f, w []fr.Element, start, end, half int, local []fr.Element) {
	productEvalRange0Generic(f, w, start, end, half, local)
}

func productEval12Kernel(fLo, fHi, wLo, wHi []fr.Element) (fr.Element, fr.Element) {
	return productEval12Generic(fLo, fHi, wLo, wHi)
}

func layerGruenEvalRangeKernel(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (fr.Element, fr.Element) {
	return layerGruenEvalRangeGeneric(tL1, tR1, tL2, tR2, eqRem, start, end, half)
}

func layerGruenEval12RangeKernel(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (fr.Element, fr.Element) {
	return layerGruenEval12RangeGeneric(tL1, tR1, tL2, tR2, eqRem, start, end, half)
}

func logUpLayerGruenEvalRangeKernel(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, start, end, half int) (fr.Element, fr.Element) {
	return logUpLayerGruenEvalRangeGeneric(pL, pR, qL, qR, eqRem, lambda, start, end, half)
}

func gateGruenEvalRangeKernel(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, start, end, half int) (fr.Element, fr.Element, fr.Element) {
	return gateGruenEvalRangeGeneric(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, start, end, half)
}

func innerProdKernel(a, b []fr.Element) fr.Element {
	return innerProdGeneric(a, b)
}

func innerProdStrided4Kernel(t, eq []fr.Element, col int) fr.Element {
	return innerProdStrided4Generic(t, eq, col)
}

func innerProdMaskedColsKernel(t, eq []fr.Element, mask uint8) [4]fr.Element {
	var out [4]fr.Element
	for col := range 4 {
		if mask&(1<<col) != 0 {
			out[col] = innerProdStrided4Generic(t, eq, col)
		}
	}

	return out
}

func addScaledStrided4Kernel(w, eq []fr.Element, scalar *fr.Element, col int) {
	addScaledStrided4Generic(w, eq, scalar, col)
}

func mulPairsKernel(dst, src []fr.Element) {
	mulPairsGeneric(dst, src)
}

func mulByConstKernel(a []fr.Element, c *fr.Element) {
	mulByConstGeneric(a, c)
}

func halvesScaledKernel(l, r, v []fr.Element, scale *fr.Element) {
	halvesScaledGeneric(l, r, v, scale)
}

func deinterleaveKernel(l, r, v []fr.Element) {
	deinterleaveGeneric(l, r, v)
}

func addScaledKernel(dst, src []fr.Element, scale *fr.Element) {
	addScaledGeneric(dst, src, scale)
}

func eqLevelSplitKernel(dst, prev []fr.Element, pt *fr.Element) {
	eqLevelSplitGeneric(dst, prev, pt)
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
	wiringLeavesGeneric(num, den, w, sigma, beta, gamma, startID)
}

func logUpCombineLayerKernel(curP, curQ, nextP, nextQ []fr.Element) {
	logUpCombineLayerGeneric(curP, curQ, nextP, nextQ)
}

func logUpBuildLeavesKernel(dstQ, id, col1, col2 []fr.Element, beta, gamma *fr.Element) {
	logUpBuildLeavesGeneric(dstQ, id, col1, col2, beta, gamma)
}

func clearKernel(s []fr.Element) {
	clear(s)
}

func hasPreconvEq52Kernel() bool                      { return false }
func toSOA52Kernel(_ []uint64, _ []fr.Element, _ int) {}
func innerProdEq52Kernel(a []fr.Element, _ []uint64, eqOrig []fr.Element) fr.Element {
	return innerProdGeneric(a, eqOrig)
}
func innerProdStrided4Eq52Kernel(t []fr.Element, _ []uint64, eqOrig []fr.Element, col int) fr.Element {
	return innerProdStrided4Generic(t, eqOrig, col)
}
