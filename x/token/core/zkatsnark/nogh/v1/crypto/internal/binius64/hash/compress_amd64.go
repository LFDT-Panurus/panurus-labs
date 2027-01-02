// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

package hash

import "golang.org/x/sys/cpu"

var (
	useSHANI          = hasSHANI() && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3
	useAVX512SHA256   = cpu.X86.HasAVX512F
	useAVX512SHA256BW = cpu.X86.HasAVX512F && cpu.X86.HasAVX512BW && cpu.X86.HasAVX512VL
)

func hasAVX512SHA256() bool {
	return useAVX512SHA256
}

func hasAVX512SHA256BW() bool {
	return useAVX512SHA256BW
}

func transposeBlock16BE(dst *[16][16]uint32, base *byte, strideBytes uintptr) {
	if !useAVX512SHA256BW {
		panic("binius64/hash: TransposeBlock16BE requires AVX-512BW+VL")
	}
	transposeBlock16BEAVX512(dst, base, strideBytes)
}

func transposeHalfBlock16BE(dst *[8][16]uint32, base *byte, strideBytes uintptr) {
	if !useAVX512SHA256BW {
		panic("binius64/hash: TransposeHalfBlock16BE requires AVX-512BW+VL")
	}
	transposeHalfBlock16BEAVX512(dst, base, strideBytes)
}

func compressBlocks16SoA(states *[8][16]uint32, blocks *[16][16]uint32) {
	if useAVX512SHA256 {
		sha256Blocks16AVX512(states, blocks, &sha256K[0])

		return
	}
	compressBlocks16SoAGeneric(states, blocks)
}

func compress2To1Slice16(dst *[16][32]byte, pairs *[32][32]byte) {
	if useAVX512SHA256BW {
		compress2To1Slice16AVX512(dst, pairs, &BiniusCompressIV, &sha256K[0])

		return
	}
	compress2To1Slice16Generic(dst, pairs)
}

func storeDigest16BE(dst *[16][32]byte, states *[8][16]uint32) {
	if useAVX512SHA256BW {
		storeDigest16BEAVX512(dst, states)

		return
	}
	storeDigest16BEGeneric(dst, states)
}

func compressPad504Block16SoA(states *[8][16]uint32) {
	if useAVX512SHA256 {
		sha256ConstBlock16AVX512(states, &sha256Pad504KW[0])

		return
	}
	compressPad504Block16SoAGeneric(states)
}

//go:noescape
func hasSHANI() bool

//go:noescape
func sha256Blocks16AVX512(states *[8][16]uint32, blocks *[16][16]uint32, k *uint32)

//go:noescape
func compress2To1Slice16AVX512(dst *[16][32]byte, pairs *[32][32]byte, iv *[8]uint32, k *uint32)

//go:noescape
func transposeBlock16BEAVX512(dst *[16][16]uint32, base *byte, strideBytes uintptr)

//go:noescape
func transposeHalfBlock16BEAVX512(dst *[8][16]uint32, base *byte, strideBytes uintptr)

//go:noescape
func storeDigest16BEAVX512(dst *[16][32]byte, states *[8][16]uint32)

//go:noescape
func sha256ConstBlock16AVX512(states *[8][16]uint32, kw *uint32)

func compressBlock(state *[8]uint32, block *[64]byte) {
	if useSHANI {
		sha256BlockAMD64(state, block, &sha256K[0])

		return
	}
	compressBlockGeneric(state, block)
}

func compressBlocks4(states *[4][8]uint32, blocks *[4][64]byte) {
	if useSHANI {
		sha256BlockAMD64(&states[0], &blocks[0], &sha256K[0])
		sha256BlockAMD64(&states[1], &blocks[1], &sha256K[0])
		sha256BlockAMD64(&states[2], &blocks[2], &sha256K[0])
		sha256BlockAMD64(&states[3], &blocks[3], &sha256K[0])

		return
	}
	compressBlocks4Generic(states, blocks)
}

//go:noescape
func sha256BlockAMD64(state *[8]uint32, block *[64]byte, k *uint32)
