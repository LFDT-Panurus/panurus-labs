//go:build arm64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"golang.org/x/sys/cpu"
)

var hasHWSHA256 = cpu.ARM64.HasSHA2

// Standard SHA-256 initial hash values and round constants, referenced by sha256_arm64.s.
//
//lint:ignore U1000 referenced from sha256_arm64.s
var sha256IV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

//lint:ignore U1000 referenced from sha256_arm64.s
var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

//go:noescape
func sha256TwoBlocksAsm(dstA, dstB, msgA, msgB *byte, nBlocks int)

//go:noescape
func packStdLeaf16Asm(dst *byte, c *fr.Element)

func sha256TwoPadded(dstA, dstB *Digest, msgA, msgB []byte, nBlocks int) {
	if !hasHWSHA256 {
		panic("whir: sha256TwoPadded called without hardware SHA-256 support")
	}
	if nBlocks <= 0 {
		panic("whir: sha256TwoPadded requires nBlocks > 0")
	}
	_ = msgA[nBlocks*64-1]
	_ = msgB[nBlocks*64-1]
	sha256TwoBlocksAsm(&dstA[0], &dstB[0], &msgA[0], &msgB[0], nBlocks)
}

func packStdLeaf16Fast(dst []byte, c []fr.Element) {
	_ = dst[16*fr.Bytes-1]
	_ = c[15]
	packStdLeaf16Asm(&dst[0], &c[0])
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
	return hasHWSHA256
}

func canHashNodes16Fast() bool {
	return false
}

func hashNodes16Fast(_ []Digest, _ *[16]int, _ *[16 * 128]byte) {
	panic("whir: hashNodes16Fast called without AVX-512 SHA-256 support")
}
