//go:build !arm64 || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

const hasARM64SHA2 = false

func sha256TwoPadded(_, _ *Digest, _, _ []byte, _ int) {}

func packStdLeaf16Fast(dst []byte, c []fr.Element) {
	packStdLeaf16(dst, c)
}
