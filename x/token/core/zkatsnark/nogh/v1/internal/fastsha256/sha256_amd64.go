//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package fastsha256

import (
	"crypto/sha256"
	"encoding/binary"

	"golang.org/x/sys/cpu"
)

var hasSHANI = hasSHANIAsm() && cpu.X86.HasAVX && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3

var hasAVX512 = cpu.X86.HasAVX512F && cpu.X86.HasAVX512VL && cpu.X86.HasAVX512BW

// HasAVX512 reports whether 16-way AVX-512F + AVX-512VL + AVX-512BW SHA-256 is supported.
func HasAVX512() bool { return hasAVX512 }

var sha256IV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

//lint:ignore U1000 referenced from sha256_amd64.s
var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

//go:noescape
func hasSHANIAsm() bool

//go:noescape
func sha256BlocksSHANIAsm(state *[8]uint32, msg *byte, nBlocks int)

//go:noescape
func sha256TwoBlocksSHANIAsm(stateA, stateB *[8]uint32, msgA, msgB *byte, nBlocks int)

//go:noescape
func sha256SixteenBlocksAVX512Asm(dst *byte, msgs *byte, msgStride, nBlocks int)

// Sum256Sixteen computes SHA-256 of 16 pre-padded messages laid out at
// msgs[i*msgStride : i*msgStride + nBlocks*64] (i = 0..15) in parallel using
// 16-way AVX-512F+BW when available, falling back to Sum256Pair otherwise.
func Sum256Sixteen(dst *[16][sha256.Size]byte, msgs []byte, msgStride, nBlocks int) {
	if hasAVX512 {
		sha256SixteenBlocksAVX512Asm(&dst[0][0], &msgs[0], msgStride, nBlocks)

		return
	}
	// Fallback: recover unpadded length from the SHA-256 big-endian bit-length trailer.
	paddedLen := nBlocks * 64
	for i := 0; i < 16; i += 2 {
		mA := msgs[i*msgStride : i*msgStride+paddedLen]
		mB := msgs[(i+1)*msgStride : (i+1)*msgStride+paddedLen]
		lenA := int(binary.BigEndian.Uint64(mA[paddedLen-8:]) / 8)
		lenB := int(binary.BigEndian.Uint64(mB[paddedLen-8:]) / 8)
		dst[i], dst[i+1] = Sum256Pair(mA[:lenA], mB[:lenB])
	}
}

// Sum256 returns the SHA-256 checksum of data.
func Sum256(data []byte) [sha256.Size]byte {
	if !hasSHANI {
		return sha256.Sum256(data)
	}
	// Single-call stack fast path for short messages (up to 4 blocks = 256B
	// including 9-byte padding), avoiding two separate asm calls + VZEROUPPER
	// transitions on every Fiat-Shamir transcript absorption/challenge.
	if len(data) <= 247 {
		state := sha256IV
		var buf [256]byte
		n := copy(buf[:], data)
		buf[n] = 0x80
		nBlocks := (n + 9 + 63) >> 6
		padEnd := nBlocks << 6
		clear(buf[n+1 : padEnd-8])
		binary.BigEndian.PutUint64(buf[padEnd-8:padEnd], uint64(len(data))<<3)
		sha256BlocksSHANIAsm(&state, &buf[0], nBlocks)
		var out [sha256.Size]byte
		for i := range 8 {
			binary.BigEndian.PutUint32(out[i*4:], state[i])
		}

		return out
	}

	return sum256TwoSHANI(data, nil)
}

// Sum256Two returns the SHA-256 checksum of p1 || p2 without allocating a
// combined buffer.
func Sum256Two(p1, p2 []byte) [sha256.Size]byte {
	if !hasSHANI {
		if len(p1) == 0 {
			return sha256.Sum256(p2)
		}
		if len(p2) == 0 {
			return sha256.Sum256(p1)
		}

		return sum256TwoStd(p1, p2)
	}

	return sum256TwoSHANI(p1, p2)
}

func sum256TwoSHANI(p1, p2 []byte) [sha256.Size]byte {
	state := sha256IV
	totalLen := uint64(len(p1)) + uint64(len(p2))

	var tail [128]byte
	tailLen := 0

	// Process full 64-byte blocks of p1 directly.
	if n1 := len(p1) >> 6; n1 > 0 {
		sha256BlocksSHANIAsm(&state, &p1[0], n1)
		p1 = p1[n1<<6:]
	}
	if len(p1) > 0 {
		tailLen = copy(tail[:], p1)
	}

	// Bridge p1's remainder with the start of p2, if any.
	if len(p2) > 0 {
		if tailLen > 0 {
			need := 64 - tailLen
			if len(p2) >= need {
				copy(tail[tailLen:64], p2[:need])
				sha256BlocksSHANIAsm(&state, &tail[0], 1)
				p2 = p2[need:]
				tailLen = 0
			} else {
				tailLen += copy(tail[tailLen:], p2)
				p2 = nil
			}
		}
		if n2 := len(p2) >> 6; n2 > 0 {
			sha256BlocksSHANIAsm(&state, &p2[0], n2)
			p2 = p2[n2<<6:]
		}
		if len(p2) > 0 {
			tailLen += copy(tail[tailLen:], p2)
		}
	}

	// Final SHA-256 padding into 1 or 2 blocks on the stack.
	tail[tailLen] = 0x80
	nFinal := 1
	padEnd := 64
	if tailLen >= 56 {
		nFinal = 2
		padEnd = 128
	}
	clear(tail[tailLen+1 : padEnd-8])
	binary.BigEndian.PutUint64(tail[padEnd-8:padEnd], totalLen<<3)
	sha256BlocksSHANIAsm(&state, &tail[0], nFinal)

	var out [sha256.Size]byte
	for i := range 8 {
		binary.BigEndian.PutUint32(out[i*4:], state[i])
	}

	return out
}

// Sum256TwoPair computes SHA-256(p1A || p2) and SHA-256(p1B || p2) in lockstep
// using 2-way interleaved SHA-NI when len(p1A) == len(p1B).
func Sum256TwoPair(p1A, p1B, p2 []byte) ([sha256.Size]byte, [sha256.Size]byte) {
	if !hasSHANI || len(p1A) != len(p1B) {
		return Sum256Two(p1A, p2), Sum256Two(p1B, p2)
	}

	stateA := sha256IV
	stateB := sha256IV
	totalLen := uint64(len(p1A)) + uint64(len(p2))

	var tailA, tailB [128]byte
	tailLen := 0

	if n1 := len(p1A) >> 6; n1 > 0 {
		sha256TwoBlocksSHANIAsm(&stateA, &stateB, &p1A[0], &p1B[0], n1)
		p1A = p1A[n1<<6:]
		p1B = p1B[n1<<6:]
	}
	if len(p1A) > 0 {
		tailLen = copy(tailA[:], p1A)
		copy(tailB[:], p1B)
	}

	if len(p2) > 0 {
		if tailLen > 0 {
			need := 64 - tailLen
			if len(p2) >= need {
				copy(tailA[tailLen:64], p2[:need])
				copy(tailB[tailLen:64], p2[:need])
				sha256TwoBlocksSHANIAsm(&stateA, &stateB, &tailA[0], &tailB[0], 1)
				p2 = p2[need:]
				tailLen = 0
			} else {
				copy(tailA[tailLen:], p2)
				tailLen += copy(tailB[tailLen:], p2)
				p2 = nil
			}
		}
		if n2 := len(p2) >> 6; n2 > 0 {
			sha256TwoBlocksSHANIAsm(&stateA, &stateB, &p2[0], &p2[0], n2)
			p2 = p2[n2<<6:]
		}
		if len(p2) > 0 {
			copy(tailA[tailLen:], p2)
			tailLen += copy(tailB[tailLen:], p2)
		}
	}

	tailA[tailLen] = 0x80
	tailB[tailLen] = 0x80
	nFinal := 1
	padEnd := 64
	if tailLen >= 56 {
		nFinal = 2
		padEnd = 128
	}
	clear(tailA[tailLen+1 : padEnd-8])
	clear(tailB[tailLen+1 : padEnd-8])
	binary.BigEndian.PutUint64(tailA[padEnd-8:padEnd], totalLen<<3)
	binary.BigEndian.PutUint64(tailB[padEnd-8:padEnd], totalLen<<3)
	sha256TwoBlocksSHANIAsm(&stateA, &stateB, &tailA[0], &tailB[0], nFinal)

	var outA, outB [sha256.Size]byte
	for i := range 8 {
		binary.BigEndian.PutUint32(outA[i*4:], stateA[i])
		binary.BigEndian.PutUint32(outB[i*4:], stateB[i])
	}

	return outA, outB
}

// Sum256Pair computes SHA-256(a) and SHA-256(b) in lockstep via 2-way SHA-NI
// when len(a) == len(b) <= 247 (single-call stack fast path for Fiat-Shamir
// 512-bit challenge derivation).
func Sum256Pair(a, b []byte) ([sha256.Size]byte, [sha256.Size]byte) {
	if !hasSHANI || len(a) != len(b) || len(a) > 247 {
		return Sum256(a), Sum256(b)
	}
	stateA := sha256IV
	stateB := sha256IV
	var bufA, bufB [256]byte
	n := copy(bufA[:], a)
	copy(bufB[:], b)
	bufA[n] = 0x80
	bufB[n] = 0x80
	nBlocks := (n + 9 + 63) >> 6
	padEnd := nBlocks << 6
	clear(bufA[n+1 : padEnd-8])
	clear(bufB[n+1 : padEnd-8])
	bitLen := uint64(len(a)) << 3
	binary.BigEndian.PutUint64(bufA[padEnd-8:padEnd], bitLen)
	binary.BigEndian.PutUint64(bufB[padEnd-8:padEnd], bitLen)
	sha256TwoBlocksSHANIAsm(&stateA, &stateB, &bufA[0], &bufB[0], nBlocks)
	var outA, outB [sha256.Size]byte
	for i := range 8 {
		binary.BigEndian.PutUint32(outA[i*4:], stateA[i])
		binary.BigEndian.PutUint32(outB[i*4:], stateB[i])
	}

	return outA, outB
}
