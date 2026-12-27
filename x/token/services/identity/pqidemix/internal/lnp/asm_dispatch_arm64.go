//go:build arm64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

//go:noescape
func crtPolyMACArm64(acc, a, b *[D]int64, p, pinvNeg uint64)

func crtPolyMAC(acc, a, b *[D]int64, pi int) {
	crtPolyMACArm64(acc, a, b, moduliPU[pi], moduliMontPInvNeg[pi])
}

func nttForwardDispatch(c *[D]int64, pi int) {
	nttForward(c, pi)
}

func nttInverseScaledDispatch(out *[D]uint64, in *[D]int64, pi int, scaleConst uint64) {
	nttInverseScaled(out, in, pi, scaleConst)
}

func crtPolyDotAdd(acc *CRTPoly, a, b []CRTPoly) {
	for i := range a {
		CRTMulAdd(acc, &a[i], &b[i])
	}
}

func szAcc4RowsFromBits(acc0, acc1, acc2, acc3 []int64, pBits, nBits []byte, s0, s1, s2, s3 int64) {
	szAcc4RowsFromBitsGeneric(acc0, acc1, acc2, acc3, pBits, nBits, s0, s1, s2, s3)
}

func dotFromBits(sFlat []int64, pBits, nBits []byte) int64 {
	return dotFromBitsGeneric(sFlat, pBits, nBits)
}

func polyToCRTDispatch(dst *CRTPoly, src *Poly) {
	polyToCRTGeneric(dst, src)
}

func polyAddQDispatch(dst, a, b *Poly, q int64) {
	polyAddQGeneric(dst, a, b, q)
}

func polySubQDispatch(dst, a, b *Poly, q int64) {
	polySubQGeneric(dst, a, b, q)
}

func polyDiv2QDispatch(dst, src *Poly, q int64) {
	polyDiv2QGeneric(dst, src, q)
}

func crtCombineP2Dispatch(dst *Poly, r0, r1, r2 *[D]uint64) {
	crtCombineP2Generic(dst, r0, r1, r2)
}
