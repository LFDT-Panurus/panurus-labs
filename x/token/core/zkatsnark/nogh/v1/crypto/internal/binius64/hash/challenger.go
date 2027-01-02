// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package hash

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
)

var emptySHA256 = sha256.Sum256(nil)

// StreamHasherChallenger implements Binius64+1's QROM-hardened Fiat-Shamir challenger
// (ePrint 2026/3591 §4.1, matching crates/transcript/src/fiat_shamir/hasher_challenger.rs):
//   - Initial Sampler state: base_digest = buffer = SHA256("").
//   - Sampler -> Observer: absorbs base_digest (32B) || uint64_le(total_sampled) (8B).
//   - Observer -> Sampler: pads with 0x00 to length == 8 mod 16 (>= 40B), sets base_digest = SHA256(...).
//   - Stream extension: on exhausting 32B buffer, increments uint8 ext_counter (starting at 1)
//     and sets buffer = SHA256(base_digest || ext_counter) (33-byte input).
type StreamHasherChallenger struct {
	observing     bool
	hasher        hash.Hash
	totalAbsorbed uint64

	baseDigest   [32]byte
	buffer       [32]byte
	index        int
	totalSampled uint64
	extCounter   uint8
}

// NewStreamHasherChallenger returns a fresh challenger initialized to SHA256("").
func NewStreamHasherChallenger() *StreamHasherChallenger {
	return &StreamHasherChallenger{
		observing:  false,
		baseDigest: emptySHA256,
		buffer:     emptySHA256,
	}
}

func (c *StreamHasherChallenger) ensureObserver() {
	if c.observing {
		return
	}
	if c.hasher == nil {
		c.hasher = sha256.New()
	} else {
		c.hasher.Reset()
	}
	var hdr [40]byte
	copy(hdr[0:32], c.baseDigest[:])
	binary.LittleEndian.PutUint64(hdr[32:40], c.totalSampled)
	_, _ = c.hasher.Write(hdr[:])
	c.totalAbsorbed = 40
	c.observing = true
}

func (c *StreamHasherChallenger) ensureSampler() {
	if !c.observing {
		return
	}
	padLen := (8 + 16 - (c.totalAbsorbed % 16)) % 16
	if padLen > 0 {
		var zeros [16]byte
		_, _ = c.hasher.Write(zeros[:padLen])
		c.totalAbsorbed += padLen
	}
	sum := c.hasher.Sum(c.baseDigest[:0])
	copy(c.baseDigest[:], sum)
	c.buffer = c.baseDigest
	c.index = 0
	c.totalSampled = 0
	c.extCounter = 0
	c.observing = false
}

// Observe absorbs bytes into the Fiat-Shamir transcript.
func (c *StreamHasherChallenger) Observe(p []byte) {
	c.ensureObserver()
	if len(p) == 0 {
		return
	}
	_, _ = c.hasher.Write(p)
	c.totalAbsorbed += uint64(len(p))
}

// SampleBytes fills dst with deterministic Fiat-Shamir challenge bytes.
func (c *StreamHasherChallenger) SampleBytes(dst []byte) {
	c.ensureSampler()
	for len(dst) > 0 {
		if c.index == 32 {
			if c.extCounter == 255 {
				panic("binius64/hash: StreamHasherChallenger consecutive sample limit (8192 bytes) exceeded")
			}
			c.extCounter++
			var extInput [33]byte
			copy(extInput[0:32], c.baseDigest[:])
			extInput[32] = c.extCounter
			c.buffer = sha256.Sum256(extInput[:])
			c.index = 0
		}
		n := copy(dst, c.buffer[c.index:])
		c.index += n
		c.totalSampled += uint64(n) //nolint:gosec // n = copy(...) >= 0
		dst = dst[n:]
	}
}

// SampleB128 samples a uniform B128 challenge (16 bytes little-endian).
func (c *StreamHasherChallenger) SampleB128() field.B128 {
	var buf [16]byte
	c.SampleBytes(buf[:])

	return field.B128{
		Lo: binary.LittleEndian.Uint64(buf[0:8]),
		Hi: binary.LittleEndian.Uint64(buf[8:16]),
	}
}

// SampleBits samples a uniform bit-string of length bits (0 <= bits <= 32) by reading 4 bytes LE
// and masking the low bits, matching crates/transcript/src/fiat_shamir/sampling.rs.
func (c *StreamHasherChallenger) SampleBits(bits int) uint64 {
	var buf [4]byte
	c.SampleBytes(buf[:])
	raw := uint64(binary.LittleEndian.Uint32(buf[:]))
	if bits <= 0 {
		return 0
	}
	if bits >= 32 {
		return raw
	}

	return raw & ((uint64(1) << uint(bits)) - 1)
}
