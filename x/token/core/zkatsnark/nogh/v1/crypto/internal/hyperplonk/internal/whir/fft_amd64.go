//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"golang.org/x/sys/cpu"
)

// hasAMD64ADX reports whether the CPU supports ADX (ADCX/ADOX) and BMI2 (MULX)
// for dual-carry-chain 256-bit Montgomery butterflies in fft_amd64.s.
var hasAMD64ADX = cpu.X86.HasADX && cpu.X86.HasBMI2

// hasAVX512IFMA reports whether the CPU supports AVX-512F + AVX-512IFMA + AVX-512VL
// for 8-way radix-2^52 BN254 FFT kernels in fft_ifma_amd64.s.
var hasAVX512IFMA = cpu.X86.HasAVX512F && cpu.X86.HasAVX512IFMA && cpu.X86.HasAVX512VL

// hasRadix4Range reports whether difStageRadix4LazyRange is supported natively.
var hasRadix4Range = hasAMD64ADX

// BN254 scalar field modulus q and 2*q, referenced by fft_amd64.s.
var (
	//lint:ignore U1000 referenced from fft_amd64.s
	frModulus = fr.Element{
		0x43e1f593f0000001,
		0x2833e84879b97091,
		0xb85045b68181585d,
		0x30644e72e131a029,
	}
	//lint:ignore U1000 referenced from fft_amd64.s
	frModulus2 = fr.Element{
		0x87c3eb27e0000002,
		0x5067d090f372e122,
		0x70a08b6d0302b0ba,
		0x60c89ce5c2634053,
	}
)

//go:noescape
func mulVecLazyAsm(dst, src, tw *fr.Element, n int)

//go:noescape
func mulVecLazyIFMAAsm(dst, src, tw *fr.Element, n int)

//go:noescape
func fromMontLazyAsm(a *fr.Element, n int)

//go:noescape
func difStageRadix4LazyRangeAsm(a, tw0, tw1 *fr.Element, strideBytes, start, count int)

//go:noescape
func difStageRadix4LazyRangeIFMAAsm(a, tw0, tw1 *fr.Element, strideBytes, start, count int)

//go:noescape
func difStageRadix4LazyBlocksAsm(a, tw0, tw1 *fr.Element, strideBytes, q, numBlocks int)

//go:noescape
func difStageRadix4LazyBlocksIFMAAsm(a, tw0, tw1 *fr.Element, strideBytes, q, numBlocks int)

//go:noescape
func difStage4LazyAsm(a, tw *fr.Element, n int)

//go:noescape
func difLastTwoStagesReduceAsm(a, w4 *fr.Element, n int)

//go:noescape
func subVecInPlaceAsm(dst, src *fr.Element, n int)

//go:noescape
func addScaledVecAsm(dst, src, scalar *fr.Element, n int)

//go:noescape
func addScaledVec2Asm(dst, s0, c0, s1, c1 *fr.Element, n int)

//go:noescape
func subBottom3StagesAsm(a *fr.Element, n int)

func mulVecLazy(dst, src, tw []fr.Element) {
	if !hasAMD64ADX {
		mulVecLazyGeneric(dst, src, tw)

		return
	}
	n := len(dst)
	if n > 0 {
		_ = src[n-1]
		_ = tw[n-1]
		if hasAVX512IFMA && n >= 8 {
			n8 := n &^ 7
			mulVecLazyIFMAAsm(&dst[0], &src[0], &tw[0], n8)
			if n > n8 {
				mulVecLazyAsm(&dst[n8], &src[n8], &tw[n8], n-n8)
			}

			return
		}
		mulVecLazyAsm(&dst[0], &src[0], &tw[0], n)
	}
}

func fromMontLazy(a []fr.Element) {
	if !hasAMD64ADX {
		fromMontLazyGeneric(a)

		return
	}
	if len(a) > 0 {
		fromMontLazyAsm(&a[0], len(a))
	}
}

func difStageRadix4LazyRange(a, tw0, tw1 []fr.Element, start, count int) {
	if count <= 0 || !hasAMD64ADX {
		return
	}
	q := len(a) >> 2
	if start < 0 || start+count > q {
		panic("whir: difStageRadix4LazyRange out of bounds")
	}
	_ = tw0[q+start+count-1]
	_ = tw1[start+count-1]
	if hasAVX512IFMA && count >= 8 {
		c8 := count &^ 7
		difStageRadix4LazyRangeIFMAAsm(&a[0], &tw0[0], &tw1[0], q<<5, start, c8)
		if count > c8 {
			difStageRadix4LazyRangeAsm(&a[0], &tw0[0], &tw1[0], q<<5, start+c8, count-c8)
		}

		return
	}
	difStageRadix4LazyRangeAsm(&a[0], &tw0[0], &tw1[0], q<<5, start, count)
}

func difFFTLazy(a []fr.Element, twiddles [][]fr.Element, stage int) {
	if !hasAMD64ADX {
		difFFTLazyGeneric(a, twiddles, stage)

		return
	}
	n := len(a)
	if n < 4 || n&(n-1) != 0 {
		panic("whir: difFFTLazy requires power-of-two length >= 4")
	}
	if n > 1024 {
		q := n >> 2
		_ = twiddles[stage][2*q-1]
		_ = twiddles[stage+1][q-1]
		if hasAVX512IFMA {
			difStageRadix4LazyRangeIFMAAsm(&a[0], &twiddles[stage][0], &twiddles[stage+1][0], q<<5, 0, q)
		} else {
			difStageRadix4LazyRangeAsm(&a[0], &twiddles[stage][0], &twiddles[stage+1][0], q<<5, 0, q)
		}
		difFFTLazy(a[0:q], twiddles, stage+2)
		difFFTLazy(a[q:2*q], twiddles, stage+2)
		difFFTLazy(a[2*q:3*q], twiddles, stage+2)
		difFFTLazy(a[3*q:4*q], twiddles, stage+2)

		return
	}
	s := stage
	blk := n
	for blk >= 16 {
		q := blk >> 2
		_ = twiddles[s][2*q-1]
		_ = twiddles[s+1][q-1]
		if hasAVX512IFMA && q >= 8 {
			difStageRadix4LazyBlocksIFMAAsm(&a[0], &twiddles[s][0], &twiddles[s+1][0], q<<5, q, n/blk)
		} else {
			difStageRadix4LazyBlocksAsm(&a[0], &twiddles[s][0], &twiddles[s+1][0], q<<5, q, n/blk)
		}
		blk >>= 2
		s += 2
	}
	if blk == 8 {
		_ = twiddles[s][3]
		difStage4LazyAsm(&a[0], &twiddles[s][0], n)
		s++
	}
	_ = twiddles[s][1]
	difLastTwoStagesReduceAsm(&a[0], &twiddles[s][1], n)
}

func subVecInPlace(dst, src []fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		subVecInPlaceAsm(&dst[0], &src[0], len(dst))
	}
}

func subBottom3Stages(a []fr.Element) {
	if len(a) >= 8 {
		subBottom3StagesAsm(&a[0], len(a)&^7)
	}
}

func addScaledVec(dst, src []fr.Element, scalar *fr.Element) {
	if !hasAMD64ADX {
		addScaledVecGeneric(dst, src, scalar)

		return
	}
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		addScaledVecAsm(&dst[0], &src[0], scalar, len(dst))
	}
}

func addScaledVec2(dst, s0 []fr.Element, c0 *fr.Element, s1 []fr.Element, c1 *fr.Element) {
	if !hasAMD64ADX {
		addScaledVec2Generic(dst, s0, c0, s1, c1)

		return
	}
	if len(dst) > 0 {
		_ = s0[len(dst)-1]
		_ = s1[len(dst)-1]
		addScaledVec2Asm(&dst[0], &s0[0], c0, &s1[0], c1, len(dst))
	}
}
