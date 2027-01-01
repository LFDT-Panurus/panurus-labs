//go:build arm64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

// BN254 scalar field modulus q and 2*q, referenced by fft_arm64.s.
var (
	//lint:ignore U1000 referenced from fft_arm64.s
	frModulus = fr.Element{
		0x43e1f593f0000001,
		0x2833e84879b97091,
		0xb85045b68181585d,
		0x30644e72e131a029,
	}
	//lint:ignore U1000 referenced from fft_arm64.s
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
func fromMontLazyAsm(a *fr.Element, n int)

//go:noescape
func difStageRadix4LazyRangeAsm(a, tw0, tw1 *fr.Element, strideBytes, start, count int)

//go:noescape
func difStageRadix4LazyBlocksAsm(a, tw0, tw1 *fr.Element, strideBytes, q, numBlocks int)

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

func subBottom3Stages(a []fr.Element) {
	if len(a) >= 8 {
		subBottom3StagesAsm(&a[0], len(a)&^7)
	}
}

func subVecInPlace(dst, src []fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		subVecInPlaceAsm(&dst[0], &src[0], len(dst))
	}
}

func subVec4InPlace(q0, q1, q2, q3 []fr.Element) {
	const chunk = 1024
	h := len(q0)
	for off := 0; off < h; off += chunk {
		ce := min(off+chunk, h)
		subVecInPlace(q2[off:ce], q0[off:ce])
		subVecInPlace(q3[off:ce], q1[off:ce])
		subVecInPlace(q1[off:ce], q0[off:ce])
		subVecInPlace(q3[off:ce], q2[off:ce])
	}
}

func copySub4(c0, c1, c2, c3, t0, t1, t2, t3 []fr.Element) {
	const chunk = 1024
	h := len(c0)
	for off := 0; off < h; off += chunk {
		ce := min(off+chunk, h)
		copy(c0[off:ce], t0[off:ce])
		copy(c1[off:ce], t1[off:ce])
		copy(c2[off:ce], t2[off:ce])
		copy(c3[off:ce], t3[off:ce])
		subVecInPlace(c2[off:ce], c0[off:ce])
		subVecInPlace(c3[off:ce], c1[off:ce])
		subVecInPlace(c1[off:ce], c0[off:ce])
		subVecInPlace(c3[off:ce], c2[off:ce])
	}
}

func addScaledVec(dst, src []fr.Element, scalar *fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		addScaledVecAsm(&dst[0], &src[0], scalar, len(dst))
	}
}

func addScaledVec2(dst, s0 []fr.Element, c0 *fr.Element, s1 []fr.Element, c1 *fr.Element) {
	if len(dst) > 0 {
		_ = s0[len(dst)-1]
		_ = s1[len(dst)-1]
		addScaledVec2Asm(&dst[0], &s0[0], c0, &s1[0], c1, len(dst))
	}
}

func buildTwiddlePrefix52(_ []fr.Element) []uint64 { return nil }

func mulVecLazyTw52(dst, src, tw []fr.Element, _ []uint64) {
	mulVecLazy(dst, src, tw)
}

func mulVecLazy(dst, src, tw []fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		_ = tw[len(dst)-1]
		mulVecLazyAsm(&dst[0], &src[0], &tw[0], len(dst))
	}
}

func fromMontLazy(a []fr.Element) {
	if len(a) > 0 {
		fromMontLazyAsm(&a[0], len(a))
	}
}

// hasRadix4Range reports whether difStageRadix4LazyRange is supported natively.
const hasRadix4Range = true

type fftScratch struct{}

func getFFTScratch() *fftScratch    { return nil }
func putFFTScratch(_ *fftScratch)   {}
func fftMinPeeledSubSize(_ int) int { return 4096 }

func difFFTLazyWithHash(a []fr.Element, twiddles [][]fr.Element, stage int, _ *fftScratch, onLeafBlock func(blockOff, blockLen int)) {
	difFFTLazy(a, twiddles, stage)
	if onLeafBlock != nil {
		onLeafBlock(0, len(a))
	}
}

func difStageRadix4LazyRangeStage(a []fr.Element, twiddles [][]fr.Element, stage, start, count int) {
	difStageRadix4LazyRange(a, twiddles[stage], twiddles[stage+1], start, count)
}

// difStageRadix4LazyRange runs two fused lazy DIF stages on a[0..4q-1] for
// butterfly indices [start, start+count).
func difStageRadix4LazyRange(a, tw0, tw1 []fr.Element, start, count int) {
	if count <= 0 {
		return
	}
	q := len(a) >> 2
	if start < 0 || start+count > q {
		panic("whir: difStageRadix4LazyRange out of bounds")
	}
	_ = tw0[q+start+count-1]
	_ = tw1[start+count-1]
	difStageRadix4LazyRangeAsm(&a[0], &tw0[0], &tw1[0], q<<5, start, count)
}

// difFFTLazy computes an in-place single-threaded DIF FFT on a (len(a) a power
// of two >= 4) using Harvey's lazy [0, 2q) representation, reducing all outputs
// to canonical [0, q) in the fused bottom stages.
// Inputs may be in [0, 2q); twiddles must be canonical [0, q).
func difFFTLazy(a []fr.Element, twiddles [][]fr.Element, stage int) {
	n := len(a)
	if n < 4 || n&(n-1) != 0 {
		panic("whir: difFFTLazy requires power-of-two length >= 4")
	}
	if n > 1024 {
		q := n >> 2
		_ = twiddles[stage][2*q-1]
		_ = twiddles[stage+1][q-1]
		difStageRadix4LazyRangeAsm(&a[0], &twiddles[stage][0], &twiddles[stage+1][0], q<<5, 0, q)
		difFFTLazy(a[0:q], twiddles, stage+2)
		difFFTLazy(a[q:2*q], twiddles, stage+2)
		difFFTLazy(a[2*q:3*q], twiddles, stage+2)
		difFFTLazy(a[3*q:4*q], twiddles, stage+2)

		return
	}
	// L1-resident kernel for n <= 1024 (32 KB).
	s := stage
	blk := n
	for blk >= 16 {
		q := blk >> 2
		_ = twiddles[s][2*q-1]
		_ = twiddles[s+1][q-1]
		difStageRadix4LazyBlocksAsm(&a[0], &twiddles[s][0], &twiddles[s+1][0], q<<5, q, n/blk)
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
