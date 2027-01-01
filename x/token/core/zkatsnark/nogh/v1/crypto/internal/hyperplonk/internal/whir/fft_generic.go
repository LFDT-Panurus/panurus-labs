//go:build (!arm64 && !amd64) || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

func buildTwiddlePrefix52(_ []fr.Element) []uint64 { return nil }

func mulVecLazyTw52(dst, src, tw []fr.Element, _ []uint64) {
	mulVecLazy(dst, src, tw)
}

func mulVecLazy(dst, src, tw []fr.Element) {
	mulVecLazyGeneric(dst, src, tw)
}

func fromMontLazy(a []fr.Element) {
	fromMontLazyGeneric(a)
}

const hasRadix4Range = false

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

func difStageRadix4LazyRange(_, _, _ []fr.Element, _, _ int) {}

func difStageRadix4LazyRangeStage(_ []fr.Element, _ [][]fr.Element, _, _, _ int) {}

func difFFTLazy(a []fr.Element, twiddles [][]fr.Element, stage int) {
	difFFTLazyGeneric(a, twiddles, stage)
}

func subVecInPlace(dst, src []fr.Element) {
	subVecInPlaceGeneric(dst, src)
}

func subVec4InPlace(q0, q1, q2, q3 []fr.Element) {
	const chunk = 1024
	h := len(q0)
	for off := 0; off < h; off += chunk {
		ce := min(off+chunk, h)
		subVecInPlaceGeneric(q2[off:ce], q0[off:ce])
		subVecInPlaceGeneric(q3[off:ce], q1[off:ce])
		subVecInPlaceGeneric(q1[off:ce], q0[off:ce])
		subVecInPlaceGeneric(q3[off:ce], q2[off:ce])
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
		subVecInPlaceGeneric(c2[off:ce], c0[off:ce])
		subVecInPlaceGeneric(c3[off:ce], c1[off:ce])
		subVecInPlaceGeneric(c1[off:ce], c0[off:ce])
		subVecInPlaceGeneric(c3[off:ce], c2[off:ce])
	}
}

func subBottom3Stages(a []fr.Element) {
	subBottom3StagesGeneric(a)
}

func addScaledVec(dst, src []fr.Element, scalar *fr.Element) {
	addScaledVecGeneric(dst, src, scalar)
}

func addScaledVec2(dst, s0 []fr.Element, c0 *fr.Element, s1 []fr.Element, c1 *fr.Element) {
	addScaledVec2Generic(dst, s0, c0, s1, c1)
}
