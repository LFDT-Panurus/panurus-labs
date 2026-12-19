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
// for dual-carry-chain 256-bit Montgomery butterflies in future fft_amd64.s
// kernels. Currently every kernel delegates to the pure-Go reference fallback
// in fft_fallback.go.
//
//lint:ignore U1000 reserved for future fft_amd64.s ADX/BMI2 kernels
var hasAMD64ADX = cpu.X86.HasADX && cpu.X86.HasBMI2

func mulVecLazy(dst, src, tw []fr.Element) {
	mulVecLazyGeneric(dst, src, tw)
}

func fromMontLazy(a []fr.Element) {
	fromMontLazyGeneric(a)
}

const hasRadix4Range = false

func difStageRadix4LazyRange(_, _, _ []fr.Element, _, _ int) {}

func difFFTLazy(a []fr.Element, twiddles [][]fr.Element, stage int) {
	difFFTLazyGeneric(a, twiddles, stage)
}

func subVecInPlace(dst, src []fr.Element) {
	subVecInPlaceGeneric(dst, src)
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
