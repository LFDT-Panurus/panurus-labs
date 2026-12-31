/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

//nolint:gosec // G115: bit-exact ChaCha20 64-bit counter low-word truncation
package falcon512

import (
	"encoding/binary"
	"math/bits"
	"runtime"

	"golang.org/x/crypto/sha3"
)

// prng implements Falcon's 8-way interleaved ChaCha20 PRNG (matching rng.c).
type prng struct {
	buf   [512]byte
	ptr   int
	state [12]uint32
	ctr   uint64
}

func (p *prng) init(src sha3.ShakeHash) {
	var tmp [56]byte
	defer func() {
		clear(tmp[:])
		runtime.KeepAlive(&tmp)
	}()
	_, _ = src.Read(tmp[:])
	for i := range 12 {
		p.state[i] = binary.LittleEndian.Uint32(tmp[i*4:])
	}
	p.ctr = binary.LittleEndian.Uint64(tmp[48:56])
	p.refill()
}

func (p *prng) wipe() {
	clear(p.buf[:])
	clear(p.state[:])
	p.ctr = 0
	p.ptr = 0
	runtime.KeepAlive(p)
}

func (p *prng) refill() {
	var cw = [4]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}
	cc := p.ctr
	var st [16]uint32
	defer func() {
		clear(st[:])
		runtime.KeepAlive(&st)
	}()

	for u := range 8 {
		copy(st[0:4], cw[:])
		copy(st[4:16], p.state[:])
		st[14] ^= uint32(cc)
		st[15] ^= uint32(cc >> 32)

		for range 10 {
			qround(&st, 0, 4, 8, 12)
			qround(&st, 1, 5, 9, 13)
			qround(&st, 2, 6, 10, 14)
			qround(&st, 3, 7, 11, 15)
			qround(&st, 0, 5, 10, 15)
			qround(&st, 1, 6, 11, 12)
			qround(&st, 2, 7, 8, 13)
			qround(&st, 3, 4, 9, 14)
		}

		for v := range 4 {
			st[v] += cw[v]
		}
		for v := 4; v < 14; v++ {
			st[v] += p.state[v-4]
		}
		st[14] += p.state[10] ^ uint32(cc)
		st[15] += p.state[11] ^ uint32(cc>>32)
		cc++

		for v := range 16 {
			off := (u << 2) + (v << 5)
			binary.LittleEndian.PutUint32(p.buf[off:], st[v])
		}
	}
	p.ctr = cc
	p.ptr = 0
}

func qround(st *[16]uint32, a, b, c, d int) {
	st[a] += st[b]
	st[d] ^= st[a]
	st[d] = bits.RotateLeft32(st[d], 16)
	st[c] += st[d]
	st[b] ^= st[c]
	st[b] = bits.RotateLeft32(st[b], 12)
	st[a] += st[b]
	st[d] ^= st[a]
	st[d] = bits.RotateLeft32(st[d], 8)
	st[c] += st[d]
	st[b] ^= st[c]
	st[b] = bits.RotateLeft32(st[b], 7)
}

func (p *prng) getU64() uint64 {
	// Matches inner.h prng_get_u64 refill threshold (>= 512 - 9 = 503).
	if p.ptr >= len(p.buf)-9 {
		p.refill()
	}
	v := binary.LittleEndian.Uint64(p.buf[p.ptr:])
	p.ptr += 8

	return v
}

func (p *prng) getU8() uint32 {
	if p.ptr == len(p.buf) {
		p.refill()
	}
	v := uint32(p.buf[p.ptr])
	p.ptr++

	return v
}
