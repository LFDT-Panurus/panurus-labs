//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package frvec

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"golang.org/x/sys/cpu"
)

// hasAMD64ADX reports whether the CPU supports ADX (ADCX/ADOX) and BMI2 (MULX)
// for dual-carry-chain 256-bit Montgomery multiplication in future frvec_amd64.s
// kernels. Currently every kernel delegates to the pure-Go reference fallback
// in frvec_fallback.go so amd64 assembly kernels can be dropped in incrementally.
//
//lint:ignore U1000 reserved for future frvec_amd64.s ADX/BMI2 kernels
var hasAMD64ADX = cpu.X86.HasADX && cpu.X86.HasBMI2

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

func eqLevelSplitKernel(dst, prev []fr.Element, pt *fr.Element) {
	eqLevelSplitGeneric(dst, prev, pt)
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
