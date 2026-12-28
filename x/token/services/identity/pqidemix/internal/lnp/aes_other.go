//go:build !amd64 || purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import "encoding/binary"

const useAESNI = false

func aes256ExpandKeyNI(_ *[32]byte, _ *[15][16]byte) {}

func aes256CTRBlocks(_ *[15][16]byte, _, _ uint64, _ *byte, _ int) {}

// aesRefillFallback encrypts 16 AES-256-CTR blocks directly into r.buf using
// r.ctr (zero heap allocations per refill; uses stdlib crypto/aes ARM64 asm).
func aesRefillFallback(r *RNG) {
	binary.LittleEndian.PutUint64(r.ctr[0:8], r.dom)
	c := r.ctrLo
	for off := 0; off < len(r.buf); off += 16 {
		binary.BigEndian.PutUint64(r.ctr[8:16], c)
		r.block.Encrypt(r.buf[off:off+16], r.ctr[:])
		c++
	}
	r.ctrLo = c
}
