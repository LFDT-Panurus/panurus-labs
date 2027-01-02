// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build purego || (!amd64 && !arm64)

package hash

func compressBlock(state *[8]uint32, block *[64]byte) {
	compressBlockGeneric(state, block)
}

func compressBlocks4(states *[4][8]uint32, blocks *[4][64]byte) {
	compressBlocks4Generic(states, blocks)
}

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
