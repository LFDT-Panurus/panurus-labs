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

func hashBitRevLeaves16Fast(_ []Digest, _ []fr.Element, _ []byte, _, _, _ int) bool {
	return false
}

func hashNodeRange16Fast(_, _ []Digest, start, _ int) int {
	return start
}

func hashLeaves16Fast(_ []Digest, _ []Query, _ []int, _ int, _ bool) int {
	return 0
}

func verifyPaths16Fast(_ *RootCache, _ Digest, _ int, _ []int, _ []Query, _ int, _ bool) (handled, ok bool) {
	return false, false
}

func hasFastSHA256() bool {
	return false
}

func canHashNodes16Fast() bool {
	return false
}

func hashNodes16Fast(_ []Digest, _ *[16]int, _ *[16 * 128]byte) {
	panic("whir: hashNodes16Fast called without AVX-512 SHA-256 support")
}
