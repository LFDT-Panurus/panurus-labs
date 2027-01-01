// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

package hash

import "golang.org/x/sys/cpu"

var (
	useSHANI        = hasSHANI() && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3
	useAVX512SHA256 = cpu.X86.HasAVX512F
)

func hasAVX512SHA256() bool {
	return useAVX512SHA256
}

func compressBlocks16SoA(states *[8][16]uint32, blocks *[16][16]uint32) {
	if useAVX512SHA256 {
		sha256Blocks16AVX512(states, blocks, &sha256K[0])
		return
	}
	compressBlocks16SoAGeneric(states, blocks)
}

//go:noescape
func hasSHANI() bool

//go:noescape
func sha256Blocks16AVX512(states *[8][16]uint32, blocks *[16][16]uint32, k *uint32)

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
