//go:build !arm64 || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
)

func mulVecLazy(dst, src, tw []fr.Element) {
	v := fr.Vector(dst)
	v.Mul(src, tw)
}

func mulByConstLazy(a []fr.Element, c *fr.Element) {
	for i := range a {
		a[i].Mul(&a[i], c)
	}
}

func difFFTLazy(a []fr.Element, _ [][]fr.Element, _ int) {
	domain(len(a)).FFT(a, fft.DIF, fft.WithNbTasks(1))
}

func subVecInPlace(dst, src []fr.Element) {
	for i := range dst {
		dst[i].Sub(&dst[i], &src[i])
	}
}

func addScaledVec(dst, src []fr.Element, scalar *fr.Element) {
	var t fr.Element
	for i := range dst {
		t.Mul(scalar, &src[i])
		dst[i].Add(&dst[i], &t)
	}
}

func innerProd(a, b []fr.Element) fr.Element {
	var acc, t fr.Element
	for i := range a {
		t.Mul(&a[i], &b[i])
		acc.Add(&acc, &t)
	}

	return acc
}
