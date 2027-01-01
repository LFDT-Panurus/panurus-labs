/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

//lint:file-ignore U1000 pure-Go reference kernels used on non-arm64, purego builds, and differential tests

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
)

// innerProd delegates to frvec.InnerProd on every architecture so any
// architecture-specific frvec assembly (arm64 today, amd64 in the future) is
// picked up automatically.
func innerProd(a, b []fr.Element) fr.Element {
	return frvec.InnerProd(a, b)
}

// Pure-Go reference kernels shared by generic builds, amd64 fallback (until
// ADX/BMI2 kernels are added to fft_amd64.s), and differential tests.

func mulVecLazyGeneric(dst, src, tw []fr.Element) {
	v := fr.Vector(dst)
	v.Mul(src, tw)
}

func fromMontLazyGeneric(a []fr.Element) {
	for i := range a {
		a[i].Mul(&a[i], &stdOne)
	}
}

func difFFTLazyGeneric(a []fr.Element, _ [][]fr.Element, _ int) {
	domain(len(a)).FFT(a, fft.DIF, fft.WithNbTasks(1))
}

func subVecInPlaceGeneric(dst, src []fr.Element) {
	for i := range dst {
		dst[i].Sub(&dst[i], &src[i])
	}
}

func subBottom3StagesGeneric(a []fr.Element) {
	for h := 4; h >= 1; h /= 2 {
		for off := 0; off < len(a); off += 2 * h {
			for i := off; i < off+h; i++ {
				a[i+h].Sub(&a[i+h], &a[i])
			}
		}
	}
}

func addScaledVecGeneric(dst, src []fr.Element, scalar *fr.Element) {
	var t fr.Element
	for i := range dst {
		t.Mul(scalar, &src[i])
		dst[i].Add(&dst[i], &t)
	}
}

func addScaledVec2Generic(dst, s0 []fr.Element, c0 *fr.Element, s1 []fr.Element, c1 *fr.Element) {
	addScaledVecGeneric(dst, s0, c0)
	addScaledVecGeneric(dst, s1, c1)
}
