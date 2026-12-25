/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package transcript derives verifier challenges by hashing (Fiat–Shamir).
//
// Status: working instantiation for the protocol packages and their tests.
// The byte-level format is not frozen; it is fixed in milestone M5
// (docs/hyperplonk/PLAN.md), where the statement binding is specified.
//
// Two properties are relied upon and tested here:
//
//  1. Every challenge depends on every message absorbed before it, in order
//     (the state is a hash chain). This is the "strong Fiat–Shamir" rule:
//     cᵢ = H(pp, x, a₁, …, aᵢ) (ePrint 2023/691, Def. 3).
//  2. A challenge is close to uniform in F. It is the reduction mod r of a
//     512-bit hash output, so each field element has probability at most
//     1/r + 2⁻⁵¹² (docs/hyperplonk/THEORY.md, claim S1). The soundness bounds
//     of the papers assume uniform challenges; with this derivation they hold
//     up to a factor 1 + 2⁻²⁵⁸.
package transcript

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/internal/fastsha256"
)

// Domain-separation tags: the first hashed byte tells the three uses of the
// hash function apart, so an absorb can never collide with a squeeze.
const (
	tagInit   = 0x00
	tagAbsorb = 0x01
	tagSqueez = 0x02

	stackBufSize = 2048
)

// two256 is 2^256 mod r, used to reduce a 512-bit big-endian hash output
// without allocating a math/big.Int.
var two256 = func() fr.Element {
	var b [fr.Bytes + 1]byte
	b[0] = 1
	var e fr.Element
	e.SetBytes(b[:])

	return e
}()

// top4To252[k] is k * 2^252 mod r for k in 0..15. Clearing the top 4 bits of
// any 32-byte big-endian value guarantees it is strictly below the bn254
// scalar field modulus (~2^253.6), so SetBytesCanonical always succeeds
// without touching math/big or escaping to the heap.
var top4To252 = func() [16]fr.Element {
	var table [16]fr.Element
	var b [fr.Bytes]byte
	for k := 1; k < len(table); k++ {
		b[0] = byte(k << 4)
		table[k].SetBytes(b[:])
	}

	return table
}()

// reduce32 reduces a 32-byte big-endian unsigned integer mod r without
// allocating.
func reduce32(s [sha256.Size]byte) fr.Element {
	top := s[0] >> 4
	s[0] &= 0x0f
	var e fr.Element
	_ = e.SetBytesCanonical(s[:])
	if top != 0 {
		e.Add(&e, &top4To252[top])
	}

	return e
}

// Transcript is a sha256 hash chain. It is not safe for concurrent use.
type Transcript struct {
	state   [sha256.Size]byte
	h       hash.Hash
	buf     []byte
	scratch [stackBufSize]byte
}

func (t *Transcript) hash() hash.Hash {
	if t.h == nil {
		t.h = sha256.New()
	} else {
		t.h.Reset()
	}

	return t.h
}

func (t *Transcript) writeLenPrefixedStr(h hash.Hash, s string) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(s)))
	t.buf = append(t.buf[:0], n[:]...)
	t.buf = append(t.buf, s...)
	_, _ = h.Write(t.buf)
}

func (t *Transcript) writeLenPrefixedBytes(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	t.buf = append(t.buf[:0], n[:]...)
	_, _ = h.Write(t.buf)
	_, _ = h.Write(b)
}

// New returns a transcript whose initial state binds the protocol name.
func New(protocol string) *Transcript {
	t := &Transcript{}
	t.Reset(protocol)

	return t
}

// Reset re-initializes the transcript for protocol, reusing internal buffers.
func (t *Transcript) Reset(protocol string) {
	need := 1 + 8 + len(protocol)
	if need <= len(t.scratch) {
		buf := t.scratch[:need]
		buf[0] = tagInit
		binary.BigEndian.PutUint64(buf[1:9], uint64(len(protocol)))
		copy(buf[9:], protocol)
		t.state = fastsha256.Sum256(buf)

		return
	}
	h := t.hash()
	t.buf = append(t.buf[:0], tagInit)
	_, _ = h.Write(t.buf)
	t.writeLenPrefixedStr(h, protocol)
	h.Sum(t.state[:0])
}

// Append absorbs a labelled message:
//
//	state ← H(0x01 ‖ state ‖ len(label) ‖ label ‖ len(data) ‖ data)
//
// Lengths are 8-byte big-endian, so (label, data) is parsed uniquely.
func (t *Transcript) Append(label string, data []byte) {
	need := 1 + sha256.Size + 8 + len(label) + 8 + len(data)
	if need <= len(t.scratch) {
		buf := t.scratch[:need]
		buf[0] = tagAbsorb
		copy(buf[1:1+sha256.Size], t.state[:])
		off := 1 + sha256.Size
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(len(label)))
		off += 8
		off += copy(buf[off:], label)
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(len(data)))
		off += 8
		copy(buf[off:], data)
		t.state = fastsha256.Sum256(buf)

		return
	}
	h := t.hash()
	t.buf = append(t.buf[:0], tagAbsorb)
	t.buf = append(t.buf, t.state[:]...)
	_, _ = h.Write(t.buf)
	t.writeLenPrefixedStr(h, label)
	t.writeLenPrefixedBytes(h, data)
	h.Sum(t.state[:0])
}

// AppendElements absorbs field elements in their canonical 32-byte
// big-endian encoding.
func (t *Transcript) AppendElements(label string, xs ...fr.Element) {
	dataLen := len(xs) * fr.Bytes
	need := 1 + sha256.Size + 8 + len(label) + 8 + dataLen
	if need <= len(t.scratch) {
		buf := t.scratch[:need]
		buf[0] = tagAbsorb
		copy(buf[1:1+sha256.Size], t.state[:])
		off := 1 + sha256.Size
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(len(label)))
		off += 8
		off += copy(buf[off:], label)
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(dataLen))
		off += 8
		for i := range xs {
			b := xs[i].Bytes()
			copy(buf[off:off+fr.Bytes], b[:])
			off += fr.Bytes
		}
		t.state = fastsha256.Sum256(buf)

		return
	}
	h := t.hash()
	var hdr [1 + sha256.Size]byte
	hdr[0] = tagAbsorb
	copy(hdr[1:], t.state[:])
	_, _ = h.Write(hdr[:])
	t.writeLenPrefixedStr(h, label)
	var chunk [8 + 16*fr.Bytes]byte
	binary.BigEndian.PutUint64(chunk[:8], uint64(dataLen))
	off := 8
	for i := range xs {
		if off+fr.Bytes > len(chunk) {
			_, _ = h.Write(chunk[:off])
			off = 0
		}
		b := xs[i].Bytes()
		copy(chunk[off:off+fr.Bytes], b[:])
		off += fr.Bytes
	}
	if off > 0 {
		_, _ = h.Write(chunk[:off])
	}
	h.Sum(t.state[:0])
}

// appendOne absorbs a single field element without variadic slice allocation.
func (t *Transcript) appendOne(label string, x fr.Element) {
	need := 1 + sha256.Size + 8 + len(label) + 8 + fr.Bytes
	if need <= len(t.scratch) {
		buf := t.scratch[:need]
		buf[0] = tagAbsorb
		copy(buf[1:1+sha256.Size], t.state[:])
		off := 1 + sha256.Size
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(len(label)))
		off += 8
		off += copy(buf[off:], label)
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(fr.Bytes))
		off += 8
		b := x.Bytes()
		copy(buf[off:off+fr.Bytes], b[:])
		t.state = fastsha256.Sum256(buf)

		return
	}
	t.AppendElements(label, x)
}

// Challenge returns a field element derived from the state and absorbs it,
// so that two consecutive challenges differ:
//
//	wide ← H(0x02 ‖ state ‖ len(label) ‖ label ‖ 0) ‖ H(0x02 ‖ state ‖ len(label) ‖ label ‖ 1)
//	c    ← wide mod r
func (t *Transcript) Challenge(label string) fr.Element {
	need := 1 + sha256.Size + 8 + len(label) + 1
	if need > len(t.scratch) {
		return t.challengeSlow(label)
	}
	buf := t.scratch[:need]
	buf[0] = tagSqueez
	copy(buf[1:1+sha256.Size], t.state[:])
	off := 1 + sha256.Size
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(len(label)))
	off += 8
	off += copy(buf[off:], label)
	buf[off] = 0
	var s0, s1 [sha256.Size]byte
	if need <= 247 {
		var buf1 [256]byte
		copy(buf1[:need], buf)
		buf1[off] = 1
		s0, s1 = fastsha256.Sum256Pair(buf, buf1[:need])
	} else {
		s0 = fastsha256.Sum256(buf)
		buf[off] = 1
		s1 = fastsha256.Sum256(buf)
	}

	hi := reduce32(s0)
	lo := reduce32(s1)
	hi.Mul(&hi, &two256)
	var c fr.Element
	c.Add(&hi, &lo)
	t.appendOne(label, c)

	return c
}

//go:noinline
func (t *Transcript) challengeSlow(label string) fr.Element {
	var s0, s1 [sha256.Size]byte
	for i := range byte(2) {
		h := t.hash()
		t.buf = append(t.buf[:0], tagSqueez)
		t.buf = append(t.buf, t.state[:]...)
		_, _ = h.Write(t.buf)
		t.writeLenPrefixedStr(h, label)
		t.buf = append(t.buf[:0], i)
		_, _ = h.Write(t.buf)
		if i == 0 {
			h.Sum(s0[:0])
		} else {
			h.Sum(s1[:0])
		}
	}
	hi := reduce32(s0)
	lo := reduce32(s1)
	hi.Mul(&hi, &two256)
	var c fr.Element
	c.Add(&hi, &lo)
	t.appendOne(label, c)

	return c
}
