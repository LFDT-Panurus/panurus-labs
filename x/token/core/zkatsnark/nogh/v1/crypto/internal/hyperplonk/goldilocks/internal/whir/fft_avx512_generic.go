//go:build !amd64 || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

func difFFTBaseButterflies(u, v, tw []fr.Element) {
	var diff fr.Element
	for i := range u {
		a, b := u[i], v[i]
		u[i].Add(&a, &b)
		diff.Sub(&a, &b)
		v[i].Mul(&diff, &tw[i])
	}
}

func difFFTE4Butterflies(u, v []e4.E4, tw []fr.Element) {
	var diff e4.E4
	for i := range u {
		a, b := u[i], v[i]
		u[i].Add(&a, &b)
		diff.Sub(&a, &b)
		v[i].MulByBase(&diff, &tw[i])
	}
}

func subVecBase(dst, src []fr.Element) {
	for i := range dst {
		dst[i].Sub(&dst[i], &src[i])
	}
}

func subVecE4(dst, src []e4.E4) {
	for i := range dst {
		dst[i].Sub(&dst[i], &src[i])
	}
}
