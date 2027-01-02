// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build arm64 && !purego

package field

import "golang.org/x/sys/cpu"

var usePMULL = cpu.ARM64.HasPMULL

func mulB128(a, b B128) B128 {
	if usePMULL {
		return mulB128Asm(a, b)
	}

	return mulB128Generic(a, b)
}

func squareB128(a B128) B128 {
	if usePMULL {
		return squareB128Asm(a)
	}

	return squareB128Generic(a)
}

func nttButterflySlice(u, v []B128, twiddle B128) {
	if usePMULL {
		nttButterflySliceAsm(u, v, twiddle)

		return
	}
	nttButterflySliceGeneric(u, v, twiddle)
}

func nttInvButterflySlice(u, v []B128, twiddle B128) {
	if usePMULL {
		nttInvButterflySliceAsm(u, v, twiddle)

		return
	}
	nttInvButterflySliceGeneric(u, v, twiddle)
}

func nttXorSlice(u, v []B128) {
	if usePMULL {
		nttXorSliceAsm(u, v)

		return
	}
	nttXorSliceGeneric(u, v)
}

func foldSlice(dst, lo, hi []B128, r B128) {
	if usePMULL {
		foldSliceAsm(dst, lo, hi, r)

		return
	}
	foldSliceGeneric(dst, lo, hi, r)
}

func innerProd(a, b []B128) B128 {
	if usePMULL {
		return innerProdAsm(a, b)
	}

	return innerProdGeneric(a, b)
}

func mulAddSliceScalar(dst, src []B128, c B128) {
	if usePMULL {
		mulAddSliceScalarAsm(dst, src, c)

		return
	}
	mulAddSliceScalarGeneric(dst, src, c)
}

func sumcheckDeg2(fLo, fHi, gLo, gHi []B128) (B128, B128, B128) {
	return sumcheckDeg2Generic(fLo, fHi, gLo, gHi)
}

func mulAddTriple(eq, a, b, c []B128) B128 {
	return mulAddTripleGeneric(eq, a, b, c)
}

func eqIndStep(dst, src []B128, r B128) {
	eqIndStepGeneric(dst, src, r)
}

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

//go:noescape
func mulB128Asm(a, b B128) B128

//go:noescape
func squareB128Asm(a B128) B128

//go:noescape
func nttButterflySliceAsm(u, v []B128, twiddle B128)

//go:noescape
func nttInvButterflySliceAsm(u, v []B128, twiddle B128)

//go:noescape
func nttXorSliceAsm(u, v []B128)

//go:noescape
func foldSliceAsm(dst, lo, hi []B128, r B128)

//go:noescape
func innerProdAsm(a, b []B128) B128

//go:noescape
func mulAddSliceScalarAsm(dst, src []B128, c B128)
