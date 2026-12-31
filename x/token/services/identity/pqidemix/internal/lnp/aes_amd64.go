//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"encoding/binary"

	"golang.org/x/sys/cpu"
)

var (
	useAESNI = cpu.X86.HasAES && cpu.X86.HasSSE41
	useVAES  = cpu.X86.HasAVX512VAES && cpu.X86.HasAVX512F && cpu.X86.HasAVX512BW && cpu.X86.HasAVX512VL
)

//go:noescape
func aes256ExpandKeyNI(key *[32]byte, rk *[15][16]byte)

//go:noescape
func aes256CTRBlocksNI(rk *[15][16]byte, dom, ctrLo uint64, out *byte, nblocks int)

//go:noescape
func aes256CTRBlocksVAES(rk *[15][16]byte, dom, ctrLo uint64, out *byte, nblocks int)

func aes256CTRBlocks(rk *[15][16]byte, dom, ctrLo uint64, out *byte, nblocks int) {
	if useVAES && nblocks >= 16 {
		aes256CTRBlocksVAES(rk, dom, ctrLo, out, nblocks)

		return
	}
	aes256CTRBlocksNI(rk, dom, ctrLo, out, nblocks)
}

// aesRefillFallback is only reached on non-AES-NI x86 CPUs; copying through
// local arrays keeps RNG non-escaping on AES-NI targets.
func aesRefillFallback(r *RNG) {
	var ctr [16]byte
	var tmp [len(r.buf)]byte
	binary.LittleEndian.PutUint64(ctr[0:8], r.dom)
	c := r.ctrLo
	for off := 0; off < len(tmp); off += 16 {
		binary.BigEndian.PutUint64(ctr[8:16], c)
		r.block.Encrypt(tmp[off:off+16], ctr[:])
		c++
	}
	r.ctrLo = c
	r.buf = tmp
	clear(tmp[:])
}
