// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

package field

import "golang.org/x/sys/cpu"

var (
	usePCLMUL     = cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41
	useVPCLMULQDQ = usePCLMUL && cpu.X86.HasAVX2 && cpu.X86.HasAVX512F && cpu.X86.HasAVX512BW && cpu.X86.HasAVX512VL && hasVPCLMULQDQ()
)

//go:noescape
func hasVPCLMULQDQ() bool

func mulB128(a, b B128) B128 {
	if usePCLMUL {
		return mulB128Asm(a, b)
	}

	return mulB128Generic(a, b)
}

func squareB128(a B128) B128 {
	if usePCLMUL {
		return squareB128Asm(a)
	}

	return squareB128Generic(a)
}

func nttButterflySlice(u, v []B128, twiddle B128) {
	if useVPCLMULQDQ && len(u) >= 4 {
		nttButterflySliceAVX512(u, v, twiddle)

		return
	}
	if usePCLMUL {
		nttButterflySliceAsm(u, v, twiddle)

		return
	}
	nttButterflySliceGeneric(u, v, twiddle)
}

func nttInvButterflySlice(u, v []B128, twiddle B128) {
	if useVPCLMULQDQ && len(u) >= 4 {
		nttInvButterflySliceAVX512(u, v, twiddle)

		return
	}
	if usePCLMUL {
		nttInvButterflySliceAsm(u, v, twiddle)

		return
	}
	nttInvButterflySliceGeneric(u, v, twiddle)
}

func nttXorSlice(u, v []B128) {
	if useVPCLMULQDQ && len(u) >= 4 {
		nttXorSliceAVX512(u, v)

		return
	}
	if usePCLMUL {
		nttXorSliceAsm(u, v)

		return
	}
	nttXorSliceGeneric(u, v)
}

func foldSlice(dst, lo, hi []B128, r B128) {
	if useVPCLMULQDQ && len(dst) >= 4 {
		foldSliceAVX512(dst, lo, hi, r)

		return
	}
	if usePCLMUL {
		foldSliceAsm(dst, lo, hi, r)

		return
	}
	foldSliceGeneric(dst, lo, hi, r)
}

func innerProd(a, b []B128) B128 {
	if useVPCLMULQDQ && len(a) >= 4 {
		return innerProdAVX512(a, b)
	}
	if usePCLMUL {
		return innerProdAsm(a, b)
	}

	return innerProdGeneric(a, b)
}

func mulAddSliceScalar(dst, src []B128, c B128) {
	if useVPCLMULQDQ && len(dst) >= 4 {
		mulAddSliceScalarAVX512(dst, src, c)

		return
	}
	if usePCLMUL {
		mulAddSliceScalarAsm(dst, src, c)

		return
	}
	mulAddSliceScalarGeneric(dst, src, c)
}

func sumcheckDeg2(fLo, fHi, gLo, gHi []B128) (B128, B128, B128) {
	if useVPCLMULQDQ && len(fLo) >= 4 {
		var res [3]B128
		sumcheckDeg2AVX512(&res, fLo, fHi, gLo, gHi)

		return res[0], res[1], res[2]
	}

	return sumcheckDeg2Generic(fLo, fHi, gLo, gHi)
}

func mulAddTriple(eq, a, b, c []B128) B128 {
	if useVPCLMULQDQ && len(eq) >= 4 {
		return mulAddTripleAVX512(eq, a, b, c)
	}

	return mulAddTripleGeneric(eq, a, b, c)
}

func eqIndStep(dst, src []B128, r B128) {
	if useVPCLMULQDQ && len(src) >= 4 {
		eqIndStepAVX512(dst, src, r)

		return
	}
	eqIndStepGeneric(dst, src, r)
}

func friFoldLayer(dst, src, tw []B128, r B128) {
	if useVPCLMULQDQ && len(dst) >= 4 {
		friFoldLayerAVX512(dst, src, tw, r)

		return
	}
	friFoldLayerGeneric(dst, src, tw, r)
}

func sumcheckDeg2Interleaved(g, t []B128) (B128, B128, B128) {
	if useVPCLMULQDQ && len(g) >= 8 {
		var res [3]B128
		sumcheckDeg2InterleavedAVX512(&res, g, t)

		return res[0], res[1], res[2]
	}

	return sumcheckDeg2InterleavedGeneric(g, t)
}

func foldInterleaved(dst, src []B128, r B128) {
	if useVPCLMULQDQ && len(dst) >= 4 {
		foldInterleavedAVX512(dst, src, r)

		return
	}
	foldInterleavedGeneric(dst, src, r)
}

func sumcheckDeg3Rerand(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi []B128) (B128, B128, B128) {
	if useVPCLMULQDQ && len(eqLo) >= 4 {
		var res [3]B128
		ptrs := [8]*B128{
			&eqLo[0], &eqHi[0],
			&aLo[0], &aHi[0],
			&bLo[0], &bHi[0],
			&cLo[0], &cHi[0],
		}
		sumcheckDeg3RerandAVX512(&res, &ptrs, len(eqLo))

		return res[0], res[1], res[2]
	}

	return sumcheckDeg3RerandGeneric(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi)
}

func nttForwardLast2(data, tw2, tw1 []B128) bool {
	if !useVPCLMULQDQ || len(data) < 16 || (len(data)&15) != 0 {
		return false
	}
	nGroups := len(data) >> 4
	if len(tw2) < nGroups*4 || len(tw1) < nGroups*8 {
		return false
	}
	nttForwardLast2AVX512(&data[0], &tw2[0], &tw1[0], nGroups)

	return true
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

//go:noescape
func nttButterflySliceAVX512(u, v []B128, twiddle B128)

//go:noescape
func nttInvButterflySliceAVX512(u, v []B128, twiddle B128)

//go:noescape
func nttXorSliceAVX512(u, v []B128)

//go:noescape
func foldSliceAVX512(dst, lo, hi []B128, r B128)

//go:noescape
func innerProdAVX512(a, b []B128) B128

//go:noescape
func mulAddSliceScalarAVX512(dst, src []B128, c B128)

//go:noescape
func sumcheckDeg2AVX512(res *[3]B128, fLo, fHi, gLo, gHi []B128)

//go:noescape
func mulAddTripleAVX512(eq, a, b, c []B128) B128

//go:noescape
func eqIndStepAVX512(dst, src []B128, r B128)

//go:noescape
func friFoldLayerAVX512(dst, src, tw []B128, r B128)

//go:noescape
func sumcheckDeg2InterleavedAVX512(res *[3]B128, g, t []B128)

//go:noescape
func foldInterleavedAVX512(dst, src []B128, r B128)

//go:noescape
func sumcheckDeg3RerandAVX512(res *[3]B128, ptrs *[8]*B128, n int)

//go:noescape
func nttForwardLast2AVX512(data *B128, tw2 *B128, tw1 *B128, nGroups int)
