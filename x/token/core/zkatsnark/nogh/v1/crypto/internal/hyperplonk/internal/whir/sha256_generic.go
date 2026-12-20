//go:build (!arm64 && !amd64) || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

const hasHWSHA256 = false

func sha256TwoPadded(_, _ *Digest, _, _ []byte, _ int) {
	panic("whir: sha256TwoPadded called without hardware SHA-256 support")
}

func packStdLeaf16Fast(dst []byte, c []fr.Element) {
	packStdLeaf16(dst, c)
}
