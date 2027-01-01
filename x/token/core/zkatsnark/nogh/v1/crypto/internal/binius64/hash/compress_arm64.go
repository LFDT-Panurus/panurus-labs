// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build arm64 && !purego

package hash

import "golang.org/x/sys/cpu"

func init() {
	if cpu.ARM64.HasSHA2 {
		compressBlockImpl = compressBlockAsm
		compressBlocks4Impl = compressBlocks4Asm
	}
}

func compressBlockAsm(state *[8]uint32, block *[64]byte) {
	sha256BlockARM64(state, block, &sha256K[0])
}

func compressBlocks4Asm(states *[4][8]uint32, blocks *[4][64]byte) {
	sha256Block2xARM64(&states[0], &states[1], &blocks[0], &blocks[1], &sha256K[0])
	sha256Block2xARM64(&states[2], &states[3], &blocks[2], &blocks[3], &sha256K[0])
}

//go:noescape
func sha256BlockARM64(state *[8]uint32, block *[64]byte, k *uint32)

//go:noescape
func sha256Block2xARM64(s0, s1 *[8]uint32, b0, b1 *[64]byte, k *uint32)
