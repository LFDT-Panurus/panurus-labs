// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build purego || (!amd64 && !arm64)

package field

func mulB128(a, b B128) B128                         { return mulB128Generic(a, b) }
func squareB128(a B128) B128                         { return squareB128Generic(a) }
func nttButterflySlice(u, v []B128, twiddle B128)    { nttButterflySliceGeneric(u, v, twiddle) }
func nttInvButterflySlice(u, v []B128, twiddle B128) { nttInvButterflySliceGeneric(u, v, twiddle) }
func nttXorSlice(u, v []B128)                        { nttXorSliceGeneric(u, v) }
func foldSlice(dst, lo, hi []B128, r B128)           { foldSliceGeneric(dst, lo, hi, r) }
func innerProd(a, b []B128) B128                     { return innerProdGeneric(a, b) }
func mulAddSliceScalar(dst, src []B128, c B128)      { mulAddSliceScalarGeneric(dst, src, c) }
func sumcheckDeg2(fLo, fHi, gLo, gHi []B128) (B128, B128, B128) {
	return sumcheckDeg2Generic(fLo, fHi, gLo, gHi)
}
func mulAddTriple(eq, a, b, c []B128) B128 { return mulAddTripleGeneric(eq, a, b, c) }
func eqIndStep(dst, src []B128, r B128)    { eqIndStepGeneric(dst, src, r) }
func friFoldLayer(dst, src, tw []B128, r B128) {
	friFoldLayerGeneric(dst, src, tw, r)
}
func sumcheckDeg2Interleaved(g, t []B128) (B128, B128, B128) {
	return sumcheckDeg2InterleavedGeneric(g, t)
}
func foldInterleaved(dst, src []B128, r B128) {
	foldInterleavedGeneric(dst, src, r)
}
func sumcheckDeg3Rerand(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi []B128) (B128, B128, B128) {
	return sumcheckDeg3RerandGeneric(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi)
}

func nttForwardLast2(_, _, _ []B128) bool {
	return false
}
