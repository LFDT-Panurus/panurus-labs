// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build arm64 && !purego

package hash

import "golang.org/x/sys/cpu"

var useARM64SHA2 = cpu.ARM64.HasSHA2

func hasAVX512SHA256() bool {
	return false
}

func compressBlocks16SoA(states *[8][16]uint32, blocks *[16][16]uint32) {
	compressBlocks16SoAGeneric(states, blocks)
}

func compress2To1Slice16(dst *[16][32]byte, pairs *[32][32]byte) {
	compress2To1Slice16Generic(dst, pairs)
}

func storeDigest16BE(dst *[16][32]byte, states *[8][16]uint32) {
	storeDigest16BEGeneric(dst, states)
}

func compressPad504Block16SoA(states *[8][16]uint32) {
	compressPad504Block16SoAGeneric(states)
}

func hasAVX512SHA256BW() bool {
	return false
}

func transposeBlock16BE(_ *[16][16]uint32, _ *byte, _ uintptr) {
	panic("binius64/hash: TransposeBlock16BE requires AVX-512BW+VL")
}

func transposeHalfBlock16BE(_ *[8][16]uint32, _ *byte, _ uintptr) {
	panic("binius64/hash: TransposeHalfBlock16BE requires AVX-512BW+VL")
}

func compressBlock(state *[8]uint32, block *[64]byte) {
	if useARM64SHA2 {
		sha256BlockARM64(state, block, &sha256K[0])

		return
	}
	compressBlockGeneric(state, block)
}

func compressBlocks4(states *[4][8]uint32, blocks *[4][64]byte) {
	if useARM64SHA2 {
		sha256Block2xARM64(&states[0], &states[1], &blocks[0], &blocks[1], &sha256K[0])
		sha256Block2xARM64(&states[2], &states[3], &blocks[2], &blocks[3], &sha256K[0])

		return
	}
	compressBlocks4Generic(states, blocks)
}

//go:noescape
func sha256BlockARM64(state *[8]uint32, block *[64]byte, k *uint32)

//go:noescape
func sha256Block2xARM64(s0, s1 *[8]uint32, b0, b1 *[64]byte, k *uint32)
