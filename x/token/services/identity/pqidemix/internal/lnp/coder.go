/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"encoding/binary"
	"math"
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Decoder implements lazer's bounded bitstream decoder (coder_dec_begin_bnd).
type Decoder struct {
	buf     []byte
	byteOff int
	bitOff  uint
	failed  bool
}

// NewDecoder returns a bounded bitstream decoder reading from buf.
func NewDecoder(buf []byte) *Decoder {
	return &Decoder{buf: buf}
}

// Offset returns the current bit offset into the buffer.
func (d *Decoder) Offset() int {
	return (d.byteOff << 3) + int(d.bitOff)
}

// Bytes reads len(out) byte-aligned bytes from the stream.
func (d *Decoder) Bytes(out []byte) error {
	if d.failed {
		return errors.New("decoder already in error state")
	}
	if d.bitOff != 0 {
		d.failed = true

		return errors.New("decoder bytes read not byte-aligned")
	}
	if len(out) > len(d.buf)-d.byteOff {
		d.failed = true

		return errors.New("decoder out of bounds reading bytes")
	}
	copy(out, d.buf[d.byteOff:d.byteOff+len(out)])
	d.byteOff += len(out)

	return nil
}

func (d *Decoder) readBit() (uint64, bool) {
	if d.byteOff >= len(d.buf) {
		d.failed = true

		return 0, false
	}
	b := uint64((d.buf[d.byteOff] >> d.bitOff) & 1)
	d.bitOff++
	if d.bitOff > 7 {
		d.bitOff = 0
		d.byteOff++
	}

	return b, true
}

// Urandom3 decodes len(out) unsigned mbits-bit integers in [0, m) (matching
// lazer's coder_dec_urandom3).
func (d *Decoder) Urandom3(out []int64, m int64, mbits int) error {
	if d.failed {
		return errors.New("decoder already in error state")
	}
	if mbits <= 0 || mbits > 63 || m <= 0 {
		d.failed = true

		return errors.Errorf("invalid urandom parameters: m=%d mbits=%d", m, mbits)
	}
	n := len(out)
	if n == 0 {
		return nil
	}
	if d.byteOff > len(d.buf) {
		d.failed = true

		return errors.New("decoder out of bounds in urandom")
	}
	totalBits := uint64(n) * uint64(mbits)
	availBits := uint64(len(d.buf)-d.byteOff)*8 - uint64(d.bitOff) //nolint:gosec // d.byteOff <= len(d.buf) checked above
	if totalBits > availBits {
		d.failed = true

		return errors.New("decoder out of bounds in urandom")
	}

	buf := d.buf
	byteOff := d.byteOff
	bitOff := d.bitOff
	mask := (uint64(1) << uint(mbits)) - 1
	bufLen := len(buf)
	mu := uint64(m)

	for i := range n {
		var val uint64
		if byteOff+8 <= bufLen && bitOff+uint(mbits) <= 64 {
			w := uint64(buf[byteOff]) |
				uint64(buf[byteOff+1])<<8 |
				uint64(buf[byteOff+2])<<16 |
				uint64(buf[byteOff+3])<<24 |
				uint64(buf[byteOff+4])<<32 |
				uint64(buf[byteOff+5])<<40 |
				uint64(buf[byteOff+6])<<48 |
				uint64(buf[byteOff+7])<<56
			val = (w >> bitOff) & mask
			bitOff += uint(mbits)
			byteOff += int(bitOff >> 3)
			bitOff &= 7
		} else {
			rem := uint(mbits)
			var shift uint
			for rem > 0 {
				avail := 8 - bitOff
				take := min(rem, avail)
				chunk := (uint64(buf[byteOff]) >> bitOff) & ((uint64(1) << take) - 1)
				val |= chunk << shift
				shift += take
				rem -= take
				bitOff += take
				if bitOff == 8 {
					bitOff = 0
					byteOff++
				}
			}
		}
		if val >= mu {
			d.byteOff = byteOff
			d.bitOff = bitOff
			d.failed = true

			return errors.Errorf("decoded value %d >= modulus %d", val, m)
		}
		out[i] = int64(val) //nolint:gosec // val < m <= MaxInt64
	}
	d.byteOff = byteOff
	d.bitOff = bitOff

	return nil
}

// Urandom4 decodes len(out) unsigned mbits-bit integers in [0, m) for a
// flattened matrix slice.
func (d *Decoder) Urandom4(out []int64, m int64, mbits int) error {
	return d.Urandom3(out, m, mbits)
}

// Grandom3 decodes len(out) discrete-Gaussian-encoded integers with
// parameter log2o (matching lazer's coder_dec_grandom3).
func (d *Decoder) Grandom3(out []int64, log2o int) error {
	if d.failed {
		return errors.New("decoder already in error state")
	}
	if log2o < 0 || log2o >= 62 {
		d.failed = true

		return errors.Errorf("invalid grandom log2o=%d", log2o)
	}
	log2ao := uint(log2o + 1)
	ao := int64(1) << log2ao
	maxZ1 := (math.MaxInt64 - (ao/2 - 1)) / ao
	minZ1 := (math.MinInt64 + ao/2) / ao
	mask := (uint64(1) << log2ao) - 1
	signBit := uint64(1) << (log2ao - 1)
	signExt := ^uint64(0) << log2ao

	buf := d.buf
	bufLen := len(buf)
	byteOff := d.byteOff
	bitOff := d.bitOff

	for i := range out {
		var nones int64
		for {
			if byteOff+8 <= bufLen {
				avail := uint(64) - bitOff
				w := binary.LittleEndian.Uint64(buf[byteOff:]) >> bitOff
				tz := uint(bits.TrailingZeros64(^w))
				if tz < avail {
					nones += int64(tz) //nolint:gosec // tz < 64
					adv := bitOff + tz + 1
					byteOff += int(adv >> 3)
					bitOff = adv & 7

					break
				}
				nones += int64(avail)
				byteOff += 8
				bitOff = 0
				if nones/2 > maxZ1+1 {
					d.byteOff = byteOff
					d.bitOff = bitOff
					d.failed = true

					return errors.New("grandom decoded value overflows int64")
				}

				continue
			}
			if byteOff >= bufLen {
				d.byteOff = byteOff
				d.bitOff = bitOff
				d.failed = true

				return errors.New("decoder out of bounds in grandom unary")
			}
			b := (buf[byteOff] >> bitOff) & 1
			bitOff++
			if bitOff == 8 {
				bitOff = 0
				byteOff++
			}
			if b == 0 {
				break
			}
			nones++
			if nones/2 > maxZ1+1 {
				d.byteOff = byteOff
				d.bitOff = bitOff
				d.failed = true

				return errors.New("grandom decoded value overflows int64")
			}
		}
		var z1 int64
		if nones%2 == 0 {
			z1 = -nones / 2
		} else {
			z1 = (nones + 1) / 2
		}
		if z1 > maxZ1 || z1 < minZ1 {
			d.byteOff = byteOff
			d.bitOff = bitOff
			d.failed = true

			return errors.New("grandom decoded value overflows int64")
		}

		var z0 uint64
		if byteOff+8 <= bufLen && bitOff+log2ao <= 64 {
			w := uint64(buf[byteOff]) |
				uint64(buf[byteOff+1])<<8 |
				uint64(buf[byteOff+2])<<16 |
				uint64(buf[byteOff+3])<<24 |
				uint64(buf[byteOff+4])<<32 |
				uint64(buf[byteOff+5])<<40 |
				uint64(buf[byteOff+6])<<48 |
				uint64(buf[byteOff+7])<<56
			z0 = (w >> bitOff) & mask
			bitOff += log2ao
			byteOff += int(bitOff >> 3)
			bitOff &= 7
		} else {
			rem := log2ao
			var shift uint
			for rem > 0 {
				if byteOff >= bufLen {
					d.byteOff = byteOff
					d.bitOff = bitOff
					d.failed = true

					return errors.New("decoder out of bounds in grandom binary")
				}
				avail := 8 - bitOff
				take := min(rem, avail)
				chunk := (uint64(buf[byteOff]) >> bitOff) & ((uint64(1) << take) - 1)
				z0 |= chunk << shift
				shift += take
				rem -= take
				bitOff += take
				if bitOff == 8 {
					bitOff = 0
					byteOff++
				}
			}
		}
		if (z0 & signBit) != 0 {
			z0 |= signExt
		}
		out[i] = ao*z1 + int64(z0) //nolint:gosec // i is bounded by range out; z1 bounds-checked above
	}
	d.byteOff = byteOff
	d.bitOff = bitOff

	return nil
}

// Ghint3 decodes len(out) hint coefficients (matching lazer's coder_dec_ghint3).
func (d *Decoder) Ghint3(out []int64) error {
	if d.failed {
		return errors.New("decoder already in error state")
	}
	for i := range out {
		bit0, ok := d.readBit()
		if !ok {
			return errors.New("decoder out of bounds in ghint bit0")
		}
		bit1, ok := d.readBit()
		if !ok {
			return errors.New("decoder out of bounds in ghint bit1")
		}
		switch (bit0 << 1) | bit1 {
		case 0: // (0, 0)
			out[i] = 0
		case 1: // (0, 1)
			out[i] = 1
		case 2: // (1, 0)
			out[i] = -1
		default: // (1, 1)
			var j int64
			for {
				bit, ok := d.readBit()
				if !ok {
					return errors.New("decoder out of bounds in ghint unary")
				}
				if bit == 1 {
					break
				}
				j++
			}
			if j%2 == 0 {
				out[i] = (j + 4) / 2
			} else {
				out[i] = -(j + 3) / 2
			}
		}
	}

	return nil
}

// End verifies the trailing 1-bit + zero-padding to the next byte boundary
// (matching lazer's coder_dec_end).
func (d *Decoder) End() error {
	if d.failed || d.byteOff >= len(d.buf) {
		d.failed = true

		return errors.New("decoder end out of bounds or prior error")
	}
	mask := uint8(0xFF) << d.bitOff
	expected := uint8(1) << d.bitOff
	if (d.buf[d.byteOff] & mask) != expected {
		d.failed = true

		return errors.New("invalid bitstream end padding")
	}
	d.bitOff = 0
	d.byteOff++

	return nil
}

// Encoder implements lazer's bounded bitstream encoder (coder_enc_begin_bnd).
type Encoder struct {
	buf     []byte
	byteOff int
	bitOff  uint
	failed  bool
}

// NewEncoder returns a bounded bitstream encoder writing into buf.
func NewEncoder(buf []byte) *Encoder {
	return &Encoder{buf: buf}
}

// Offset returns the current bit offset written so far.
func (e *Encoder) Offset() int {
	return (e.byteOff << 3) + int(e.bitOff)
}

// Err returns an error if the encoder encountered an out-of-bounds or alignment error.
func (e *Encoder) Err() error {
	if e.failed {
		return errors.New("encoder buffer overflow or alignment error")
	}

	return nil
}

// Bytes writes len(in) byte-aligned bytes into the stream.
func (e *Encoder) Bytes(in []byte) {
	if e.failed {
		return
	}
	if e.bitOff != 0 || len(in) > len(e.buf)-e.byteOff {
		e.failed = true

		return
	}
	copy(e.buf[e.byteOff:e.byteOff+len(in)], in)
	e.byteOff += len(in)
}

func (e *Encoder) prepFirstByte() bool {
	if e.failed || e.byteOff >= len(e.buf) {
		e.failed = true

		return false
	}
	e.buf[e.byteOff] &= ^(uint8(0xFF) << e.bitOff)

	return true
}

func (e *Encoder) writeBit(bit uint64) {
	if e.failed {
		return
	}
	if e.byteOff >= len(e.buf) {
		e.failed = true

		return
	}
	if bit != 0 {
		e.buf[e.byteOff] |= uint8(1) << e.bitOff
	}
	e.bitOff++
	if e.bitOff > 7 {
		e.bitOff = 0
		e.byteOff++
		if e.byteOff < len(e.buf) {
			e.buf[e.byteOff] = 0
		}
	}
}

// Urandom3 encodes len(in) unsigned integers in [0, m) using mbits bits each
// (matching lazer's coder_enc_urandom3).
func (e *Encoder) Urandom3(in []int64, _ int64, mbits int) {
	if !e.prepFirstByte() {
		return
	}
	n := len(in)
	if n == 0 {
		return
	}
	buf := e.buf
	bufLen := len(buf)
	byteOff := e.byteOff
	bitOff := e.bitOff
	if byteOff > bufLen || mbits <= 0 || mbits > 63 {
		e.failed = true

		return
	}
	totalBits := uint64(n) * uint64(mbits)
	availBits := uint64(bufLen-byteOff)*8 - uint64(bitOff) //nolint:gosec // byteOff <= bufLen checked above
	if totalBits > availBits {
		e.failed = true

		return
	}
	mask := (uint64(1) << uint(mbits)) - 1
	acc := uint64(buf[byteOff])
	nb := bitOff

	for _, v := range in {
		u := uint64(v) & mask //nolint:gosec // intentional two's-complement bit representation
		if nb+uint(mbits) <= 64 {
			acc |= u << nb
			nb += uint(mbits)
			for nb >= 8 {
				buf[byteOff] = byte(acc)
				byteOff++
				acc >>= 8
				nb -= 8
			}
		} else {
			// Split across 64-bit accumulator boundary.
			lo := 64 - nb
			acc |= u << nb
			buf[byteOff] = byte(acc)         //nolint:gosec // low byte extraction
			buf[byteOff+1] = byte(acc >> 8)  //nolint:gosec // byte extraction
			buf[byteOff+2] = byte(acc >> 16) //nolint:gosec // byte extraction
			buf[byteOff+3] = byte(acc >> 24) //nolint:gosec // byte extraction
			buf[byteOff+4] = byte(acc >> 32) //nolint:gosec // byte extraction
			buf[byteOff+5] = byte(acc >> 40) //nolint:gosec // byte extraction
			buf[byteOff+6] = byte(acc >> 48) //nolint:gosec // byte extraction
			buf[byteOff+7] = byte(acc >> 56)
			byteOff += 8
			acc = u >> lo
			nb = uint(mbits) - lo
			for nb >= 8 {
				buf[byteOff] = byte(acc)
				byteOff++
				acc >>= 8
				nb -= 8
			}
		}
	}
	if byteOff < bufLen {
		buf[byteOff] = byte(acc)
	}
	e.byteOff = byteOff
	e.bitOff = nb
}

// Urandom4 encodes len(in) unsigned integers in [0, m) using mbits bits each
// for a flattened row-major matrix slice (matching lazer's coder_enc_urandom4).
func (e *Encoder) Urandom4(in []int64, m int64, mbits int) {
	e.Urandom3(in, m, mbits)
}

// Grandom3 encodes len(in) centered integers using lazer's discrete Gaussian
// bitstream encoding with parameter log2o (matching coder_enc_grandom3).
func (e *Encoder) Grandom3(in []int64, log2o int) {
	if !e.prepFirstByte() {
		return
	}
	if log2o < 0 || log2o >= 62 {
		e.failed = true

		return
	}
	log2ao := uint(log2o + 1)
	ao := int64(1) << log2ao
	aoHalf := ao >> 1
	mask := (uint64(1) << log2ao) - 1

	buf := e.buf
	bufLen := len(buf)
	byteOff := e.byteOff
	bitOff := e.bitOff
	acc := uint64(buf[byteOff])
	nb := bitOff

	for _, z := range in {
		z0 := z - (z & ^(ao - 1))
		if z0 >= aoHalf {
			z0 -= ao
		} else if z0 < -aoHalf {
			z0 += ao
		}
		z1 := (z - z0) >> log2ao

		var nones int64
		if z1 <= 0 {
			nones = -2 * z1
		} else {
			nones = 2*z1 - 1
		}

		// Write `nones` 1-bits followed by a 0-bit.
		for nones > 0 {
			chunk := min(nones, 32)
			acc |= ((uint64(1) << uint(chunk)) - 1) << nb
			nb += uint(chunk)
			nones -= chunk
			for nb >= 8 {
				if byteOff >= bufLen {
					e.failed = true

					return
				}
				buf[byteOff] = byte(acc)
				byteOff++
				acc >>= 8
				nb -= 8
			}
		}
		// Terminating 0-bit.
		nb++
		if nb >= 8 {
			if byteOff >= bufLen {
				e.failed = true

				return
			}
			buf[byteOff] = byte(acc)
			byteOff++
			acc >>= 8
			nb -= 8
		}

		// Write log2ao bits of z0.
		u0 := uint64(z0) & mask //nolint:gosec // intentional two's-complement bit representation
		if nb+log2ao <= 64 {
			acc |= u0 << nb
			nb += log2ao
			for nb >= 8 {
				if byteOff >= bufLen {
					e.failed = true

					return
				}
				buf[byteOff] = byte(acc)
				byteOff++
				acc >>= 8
				nb -= 8
			}
		} else {
			lo := 64 - nb
			acc |= u0 << nb
			if byteOff+8 > bufLen {
				e.failed = true

				return
			}
			buf[byteOff] = byte(acc)         //nolint:gosec // low byte extraction
			buf[byteOff+1] = byte(acc >> 8)  //nolint:gosec // byte extraction
			buf[byteOff+2] = byte(acc >> 16) //nolint:gosec // byte extraction
			buf[byteOff+3] = byte(acc >> 24) //nolint:gosec // byte extraction
			buf[byteOff+4] = byte(acc >> 32) //nolint:gosec // byte extraction
			buf[byteOff+5] = byte(acc >> 40) //nolint:gosec // byte extraction
			buf[byteOff+6] = byte(acc >> 48) //nolint:gosec // byte extraction
			buf[byteOff+7] = byte(acc >> 56)
			byteOff += 8
			acc = u0 >> lo
			nb = log2ao - lo
			for nb >= 8 {
				if byteOff >= bufLen {
					e.failed = true

					return
				}
				buf[byteOff] = byte(acc)
				byteOff++
				acc >>= 8
				nb -= 8
			}
		}
	}
	if nb > 0 {
		if byteOff >= bufLen {
			e.failed = true

			return
		}
		buf[byteOff] = byte(acc)
	} else if byteOff < bufLen {
		buf[byteOff] = 0
	}
	e.byteOff = byteOff
	e.bitOff = nb
}

// Ghint3 encodes len(in) hint coefficients (matching lazer's coder_enc_ghint3).
func (e *Encoder) Ghint3(in []int64) {
	if !e.prepFirstByte() {
		return
	}
	for _, elem := range in {
		switch {
		case elem == 0:
			e.writeBit(0)
			e.writeBit(0)
		case elem == 1:
			e.writeBit(0)
			e.writeBit(1)
		case elem == -1:
			e.writeBit(1)
			e.writeBit(0)
		case elem >= 2:
			e.writeBit(1)
			e.writeBit(1)
			for range 2*elem - 4 {
				e.writeBit(0)
				if e.failed {
					return
				}
			}
			e.writeBit(1)
		default: // elem <= -2
			e.writeBit(1)
			e.writeBit(1)
			for range 2*(-elem) - 3 {
				e.writeBit(0)
				if e.failed {
					return
				}
			}
			e.writeBit(1)
		}
		if e.failed {
			return
		}
	}
}

// End appends the terminating 1-bit and zero-pads to the next byte boundary
// (matching lazer's coder_enc_end). Returns the total number of bytes written,
// or -1 if the encoder encountered an error.
func (e *Encoder) End() int {
	if !e.prepFirstByte() {
		return -1
	}
	e.buf[e.byteOff] |= uint8(1) << e.bitOff
	e.bitOff = 0
	e.byteOff++

	return e.byteOff
}

// Grandom3NBits returns the exact number of bits Encoder.Grandom3(in, log2o)
// will write (matching lazer's coder_grandom3_nbits).
func Grandom3NBits(in []int64, log2o int) int {
	la := uint(log2o + 1)
	ao := int64(1) << la
	n := 0
	for _, z := range in {
		z0 := z - (z & ^(ao - 1))
		if z0 >= ao/2 {
			z0 -= ao
		} else if z0 < -ao/2 {
			z0 += ao
		}
		z1 := (z - z0) >> la
		var nones int64
		if z1 <= 0 {
			nones = -2 * z1
		} else {
			nones = 2*z1 - 1
		}
		n += int(nones) + 1 + int(la)
	}

	return n
}
