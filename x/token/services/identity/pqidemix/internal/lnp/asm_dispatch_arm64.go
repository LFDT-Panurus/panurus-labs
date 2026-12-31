//go:build arm64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

//go:noescape
func crtPolyMACArm64(acc, a, b *[D]int64, p, pinvNeg uint64)

//go:noescape
func nttForwardArm64(c *[D]int64, roots *[D]uint64, p, pinvNeg, r2 uint64)

//go:noescape
func nttInverseScaledArm64(out *[D]uint64, in *[D]int64, negRoots *[D]uint64, p, pinvNeg, scaleConst uint64)

func crtPolyMAC(acc, a, b *[D]int64, pi int) {
	crtPolyMACArm64(acc, a, b, moduliPU[pi], moduliMontPInvNeg[pi])
}

func nttForwardDispatch(c *[D]int64, pi int) {
	nttForwardArm64(c, &rootsMontU[pi], moduliPU[pi], moduliMontPInvNeg[pi], moduliMontR2[pi])
}

func nttInverseScaledDispatch(out *[D]uint64, in *[D]int64, pi int, scaleConst uint64) {
	nttInverseScaledArm64(out, in, &negRootsMontU[pi], moduliPU[pi], moduliMontPInvNeg[pi], scaleConst)
}

func crtPolyDotAdd(acc *CRTPoly, a, b []CRTPoly) {
	for i := range a {
		CRTMulAdd(acc, &a[i], &b[i])
	}
}

func crtPolyDotAdd2(acc *CRTPoly, a, b []CRTPoly) {
	for i := range a {
		crtPolyMAC(&acc[0], &a[i][0], &b[i][0], 0)
		crtPolyMAC(&acc[1], &a[i][1], &b[i][1], 1)
	}
}

func crtPolyDotAdd2PrimeMajor(acc *CRTPoly, a0, a1 [][D]int64, b []CRTPoly) {
	n := len(a0)
	if n == 0 {
		return
	}
	if len(a1) < n || len(b) < n {
		panic("lnp: crtPolyDotAdd2PrimeMajor slice length mismatch")
	}
	for i := range n {
		crtPolyMAC(&acc[0], &a0[i], &b[i][0], 0)
	}
	for i := range n {
		crtPolyMAC(&acc[1], &a1[i], &b[i][1], 1)
	}
}

func szAcc4RowsBlock(acc0, acc1, acc2, acc3 []int64, bitsBlock []byte, rowStride, halfBytes, byteOff, chunk int, s0, s1, s2, s3 []int64) {
	szAcc4RowsBlockGeneric(acc0, acc1, acc2, acc3, bitsBlock, rowStride, halfBytes, byteOff, chunk, s0, s1, s2, s3)
}

func dotFromBits(sFlat []int64, pBits, nBits []byte) int64 {
	return dotFromBitsGeneric(sFlat, pBits, nBits)
}

func polyToCRTDispatch(dst *CRTPoly, src *Poly) {
	polyToCRTGeneric(dst, src)
}

func polyToCRT2Dispatch(dst *CRTPoly, src *Poly) {
	polyToCRT2Generic(dst, src)
}

func diagToCRTDispatch(dst *CRTPoly, a, b int64) {
	diagToCRTGeneric(dst, a, b)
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

func cdfScan155Dispatch(hi, lo uint64) int {
	return cdfScan155Generic(hi, lo)
}
