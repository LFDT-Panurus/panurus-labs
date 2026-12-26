//go:build arm64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package e4

import fr "github.com/consensys/gnark-crypto/field/goldilocks"

//go:noescape
func e4MulAsm(z, x, y *E4)

//go:noescape
func e4MulByBaseAsm(z, x *E4, y *fr.Element)

func e4Mul(z, x, y *E4) {
	e4MulAsm(z, x, y)
}

func e4MulByBase(z, x *E4, y *fr.Element) {
	e4MulByBaseAsm(z, x, y)
}
