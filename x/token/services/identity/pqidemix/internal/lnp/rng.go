/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha3"
	"encoding/binary"
	"runtime"
)

// zeroBuf2K is an immutable zero buffer used to generate keystream via
// cipher.Stream.XORKeyStream on non-AES-NI targets.
var zeroBuf2K [2048]byte

// RNG implements lazer's AES-256-CTR pseudorandom generator (RNG_AES256CTR).
// The 16-byte counter block is initialized to {le64(dom), 0} and incremented
// as a 128-bit big-endian integer after each AES-256 block.
type RNG struct {
	// Zero-allocation AES-NI path (amd64 with AES-NI + SSE4.1).
	rk     [15][16]byte
	dom    uint64
	ctrLo  uint64
	inited bool

	// Portable fallback path.
	block  cipher.Block
	stream cipher.Stream

	buf    [256]byte
	pos    int
	nbytes int
}

// Wipe zeros the expanded AES-256 key schedule and buffered keystream in r and
// resets initialization state so a subsequent ReinitDom cannot reuse wiped state.
func (r *RNG) Wipe() {
	clear(r.rk[:])
	clear(r.buf[:])
	r.dom = 0
	r.ctrLo = 0
	r.inited = false
	r.block = nil
	r.stream = nil
	r.pos = 0
	r.nbytes = 0
	runtime.KeepAlive(r)
}

// Init initializes r with a 32-byte AES-256 key and a 64-bit domain separator.
func (r *RNG) Init(seed [32]byte, dom uint64) {
	if useAESNI {
		aes256ExpandKeyNI(&seed, &r.rk)
		r.inited = true
		r.dom = dom
		r.ctrLo = 0
		r.pos = 0
		r.nbytes = 0

		return
	}
	blk, err := aes.NewCipher(seed[:])
	if err != nil {
		// aes.NewCipher only fails for invalid key lengths; seed is [32]byte.
		panic(err)
	}
	r.block = blk
	r.inited = true
	r.setNonceFallback(dom)
}

// ReinitDom resets the domain counter on an already-initialized RNG with the
// same seed, reusing the AES-256 key schedule (matching lazer's _rng_reinit_dom).
// If r has not been initialized yet, it falls back to Init.
func (r *RNG) ReinitDom(seed [32]byte, dom uint64) {
	if !r.inited {
		r.Init(seed, dom)

		return
	}
	if useAESNI {
		r.dom = dom
		r.ctrLo = 0
		r.pos = 0
		r.nbytes = 0

		return
	}
	r.setNonceFallback(dom)
}

func (r *RNG) setNonceFallback(dom uint64) {
	var nonce [16]byte
	binary.LittleEndian.PutUint64(nonce[0:8], dom)
	binary.LittleEndian.PutUint64(nonce[8:16], 0)
	r.stream = cipher.NewCTR(r.block, nonce[:])
	r.pos = 0
	r.nbytes = 0
}

func (r *RNG) refill() {
	if useAESNI {
		aes256CTRBlocksNI(&r.rk, r.dom, r.ctrLo, &r.buf[0], len(r.buf)/16)
		r.ctrLo += uint64(len(r.buf) / 16)
	} else {
		// Copy through a local array so r.buf does not escape via the
		// cipher.Stream interface on AES-NI targets.
		var tmp [len(r.buf)]byte
		r.stream.XORKeyStream(tmp[:], zeroBuf2K[:len(tmp)])
		r.buf = tmp
		clear(tmp[:])
	}
	r.pos = 0
	r.nbytes = len(r.buf)
}

// UrandomU64 returns 8 pseudorandom bytes as a little-endian uint64 without
// heap allocation.
func (r *RNG) UrandomU64() uint64 {
	if r.nbytes >= 8 {
		v := binary.LittleEndian.Uint64(r.buf[r.pos : r.pos+8])
		r.pos += 8
		r.nbytes -= 8

		return v
	}
	var b [8]byte
	n := r.nbytes
	copy(b[:n], r.buf[r.pos:r.pos+n])
	r.refill()
	rem := 8 - n
	copy(b[n:], r.buf[:rem])
	r.pos = rem
	r.nbytes -= rem

	return binary.LittleEndian.Uint64(b[:])
}

// UrandomU128 returns 16 pseudorandom bytes as two little-endian uint64s
// (w0 = bytes[0:8], w1 = bytes[8:16]) without heap allocation.
func (r *RNG) UrandomU128() (uint64, uint64) {
	if r.nbytes >= 16 {
		p := r.pos
		w0 := binary.LittleEndian.Uint64(r.buf[p : p+8])
		w1 := binary.LittleEndian.Uint64(r.buf[p+8 : p+16])
		r.pos = p + 16
		r.nbytes -= 16

		return w0, w1
	}
	var b [16]byte
	n := r.nbytes
	copy(b[:n], r.buf[r.pos:r.pos+n])
	r.refill()
	rem := 16 - n
	copy(b[n:], r.buf[:rem])
	r.pos = rem
	r.nbytes -= rem

	return binary.LittleEndian.Uint64(b[0:8]), binary.LittleEndian.Uint64(b[8:16])
}

// UrandomNBytes returns n (0 <= n <= 8) pseudorandom bytes packed into a
// little-endian uint64 without heap allocation.
func (r *RNG) UrandomNBytes(n int) uint64 {
	if n < 0 || n > 8 {
		panic("lnp: RNG.UrandomNBytes count out of range [0, 8]")
	}
	if n == 0 {
		return 0
	}
	if r.nbytes >= n {
		var v uint64
		p := r.pos
		for i := range n {
			v |= uint64(r.buf[p+i]) << uint(8*i)
		}
		r.pos = p + n
		r.nbytes -= n

		return v
	}
	var b [8]byte
	k := r.nbytes
	copy(b[:k], r.buf[r.pos:r.pos+k])
	r.refill()
	rem := n - k
	copy(b[k:n], r.buf[:rem])
	r.pos = rem
	r.nbytes -= rem

	return binary.LittleEndian.Uint64(b[:])
}

// Urandom fills out with pseudorandom bytes from the AES-256-CTR stream.
func (r *RNG) Urandom(out []byte) {
	if len(out) == 0 {
		return
	}
	if r.nbytes > 0 {
		n := min(len(out), r.nbytes)
		copy(out[:n], r.buf[r.pos:r.pos+n])
		r.pos += n
		r.nbytes -= n
		out = out[n:]
	}
	if useAESNI {
		if nblocks := len(out) >> 4; nblocks > 0 {
			aes256CTRBlocksNI(&r.rk, r.dom, r.ctrLo, &out[0], nblocks)
			r.ctrLo += uint64(nblocks)
			out = out[nblocks<<4:]
		}
	} else {
		for len(out) >= len(r.buf) {
			r.refill()
			copy(out, r.buf[:])
			r.pos = len(r.buf)
			r.nbytes = 0
			out = out[len(r.buf):]
		}
	}
	if len(out) > 0 {
		r.refill()
		copy(out, r.buf[:len(out)])
		r.pos = len(out)
		r.nbytes -= len(out)
	}
}

// BrandomK1 samples len(out) centered binomial (k=1) values in {-1, 0, 1}
// from the current RNG stream (matching lazer's _brandom_k1_state).
func (r *RNG) BrandomK1(out []int8) {
	nelems := len(out)
	if nelems == 0 {
		return
	}
	outlen := (2*nelems + 7) >> 3
	var stackBuf [1280]byte
	var buf []byte
	if outlen <= len(stackBuf) {
		buf = stackBuf[:outlen]
	} else {
		buf = make([]byte, outlen)
	}
	r.Urandom(buf)

	if nelems&7 == 0 {
		half := nelems >> 3
		for b := range half {
			p := buf[b]
			n := buf[b+half]
			v := out[b<<3 : (b<<3)+8]
			v[0] = int8((p & 1) - (n & 1))
			v[1] = int8(((p >> 1) & 1) - ((n >> 1) & 1))
			v[2] = int8(((p >> 2) & 1) - ((n >> 2) & 1))
			v[3] = int8(((p >> 3) & 1) - ((n >> 3) & 1))
			v[4] = int8(((p >> 4) & 1) - ((n >> 4) & 1))
			v[5] = int8(((p >> 5) & 1) - ((n >> 5) & 1))
			v[6] = int8(((p >> 6) & 1) - ((n >> 6) & 1))
			v[7] = int8(((p >> 7) & 1) - ((n >> 7) & 1))
		}

		return
	}

	for i := range nelems {
		q2 := (nelems + i) >> 3
		r2 := uint((nelems + i) & 7)
		pBit := (buf[i>>3] >> uint(i&7)) & 1
		nBit := (buf[q2] >> r2) & 1
		out[i] = int8(pBit) - int8(nBit)
	}
}

// Shake128 wraps stdlib crypto/sha3.NewSHAKE128 with Clone support.
type Shake128 struct {
	h *sha3.SHAKE
}

// NewShake128 returns a new SHAKE128 extendable-output function state.
func NewShake128() *Shake128 {
	return &Shake128{h: sha3.NewSHAKE128()}
}

// Absorb absorbs p into the SHAKE128 sponge.
func (s *Shake128) Absorb(p []byte) {
	_, _ = s.h.Write(p)
}

// Squeeze squeezes len(out) bytes from the SHAKE128 sponge.
func (s *Shake128) Squeeze(out []byte) {
	_, _ = s.h.Read(out)
}

// Clone returns an independent copy of the current SHAKE128 state.
func (s *Shake128) Clone() *Shake128 {
	state, err := s.h.MarshalBinary()
	if err != nil {
		panic(err)
	}
	c := sha3.NewSHAKE128()
	if err := c.UnmarshalBinary(state); err != nil {
		panic(err)
	}

	return &Shake128{h: c}
}
