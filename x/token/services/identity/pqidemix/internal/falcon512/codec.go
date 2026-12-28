/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

//nolint:gosec // G115: bit-exact Falcon-512 key codec bit-packing
package falcon512

const (
	// LogN is log2(512) for Falcon-512.
	LogN = 9
	// N is the Falcon-512 polynomial degree (512).
	N = 1 << LogN
	// Q is the Falcon modulus (12289).
	Q = 12289
	// PubKeyLen is the byte length of a compressed Falcon-512 public key.
	PubKeyLen = 897
	// PrivKeyLen is the byte length of a compressed Falcon-512 private key.
	PrivKeyLen = 1281

	pkHeaderByte = 0x00 + LogN // 0x09
	skHeaderByte = 0x50 + LogN // 0x59
	maxFGBits    = 6           // f, g in [-31, +31]
	maxBigFGBits = 8           // F, G in [-127, +127]
)

func modqEncode(out []byte, x []uint16) int {
	for u := range N {
		if x[u] >= Q {
			return 0
		}
	}
	const outLen = (N * 14) >> 3 // 896
	if len(out) < outLen {
		return 0
	}
	var acc uint32
	accLen := 0
	pos := 0
	for u := range N {
		acc = (acc << 14) | uint32(x[u])
		accLen += 14
		for accLen >= 8 {
			accLen -= 8
			out[pos] = byte(acc >> uint(accLen))
			pos++
		}
	}
	if accLen > 0 {
		out[pos] = byte(acc << uint(8-accLen))
	}

	return outLen
}

func modqDecode(x []uint16, in []byte) int {
	const inLen = (N * 14) >> 3 // 896
	if len(in) < inLen {
		return 0
	}
	var acc uint32
	accLen := 0
	pos := 0
	u := 0
	for u < N {
		acc = (acc << 8) | uint32(in[pos])
		pos++
		accLen += 8
		if accLen >= 14 {
			accLen -= 14
			w := (acc >> uint(accLen)) & 0x3FFF
			if w >= Q {
				return 0
			}
			x[u] = uint16(w)
			u++
		}
	}
	if accLen > 0 && (acc&((uint32(1)<<uint(accLen))-1)) != 0 {
		return 0
	}

	return inLen
}

func trimI8Encode(out []byte, x []int8, nbits uint) int {
	maxv := int8((1 << (nbits - 1)) - 1)
	minv := -maxv
	for u := range N {
		if x[u] < minv || x[u] > maxv {
			return 0
		}
	}
	outLen := ((N * int(nbits)) + 7) >> 3
	if len(out) < outLen {
		return 0
	}
	var acc uint32
	var accLen uint
	mask := (uint32(1) << nbits) - 1
	pos := 0
	for u := range N {
		acc = (acc << nbits) | (uint32(uint8(x[u])) & mask)
		accLen += nbits
		for accLen >= 8 {
			accLen -= 8
			out[pos] = byte(acc >> accLen)
			pos++
		}
	}
	if accLen > 0 {
		out[pos] = byte(acc << (8 - accLen))
	}

	return outLen
}

func trimI8Decode(x []int8, nbits uint, in []byte) int {
	inLen := ((N * int(nbits)) + 7) >> 3
	if len(in) < inLen {
		return 0
	}
	var acc uint32
	var accLen uint
	mask1 := (uint32(1) << nbits) - 1
	mask2 := uint32(1) << (nbits - 1)
	pos := 0
	u := 0
	for u < N {
		acc = (acc << 8) | uint32(in[pos])
		pos++
		accLen += 8
		for accLen >= nbits && u < N {
			accLen -= nbits
			w := (acc >> accLen) & mask1
			w |= -(w & mask2)
			if w == -mask2 {
				// -2^(nbits-1) is forbidden in canonical Falcon private keys.
				return 0
			}
			x[u] = int8(int32(w))
			u++
		}
	}
	if accLen > 0 && (acc&((uint32(1)<<accLen)-1)) != 0 {
		return 0
	}

	return inLen
}
