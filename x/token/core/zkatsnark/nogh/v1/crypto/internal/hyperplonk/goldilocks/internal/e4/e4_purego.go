//go:build (!arm64 && !amd64) || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package e4

import fr "github.com/consensys/gnark-crypto/field/goldilocks"

func e4Mul(z, x, y *E4) {
	e4MulGeneric(z, x, y)
}

func e4MulByBase(z, x *E4, y *fr.Element) {
	e4MulByBaseGeneric(z, x, y)
}
