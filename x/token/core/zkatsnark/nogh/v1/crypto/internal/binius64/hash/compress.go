// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package hash implements Binius64+1's raw 2-to-1 SHA-256 Merkle compression (with 4-lane
// hardware-accelerated Plan 9 assembly and pure-Go fallbacks), the QROM-hardened
// StreamHasherChallenger, and the single-tape Fiat-Shamir Transcript.
package hash

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
)

// SHA256StdIV is the standard FIPS 180-4 SHA-256 initial hash value.
var SHA256StdIV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

// BiniusCompressIV is SHA256("BINIUS SHA-256 COMPRESS") reinterpreted as [8]uint32 little-endian,
// matching crates/hash/src/sha256.rs::Sha256Compression::default().
var BiniusCompressIV [8]uint32

// sha256Pad504KW holds the precomputed K[r] + W[r] schedule for the constant 63-byte
// FIPS 180-4 second block (W[0..14]=0, W[15]=504) used by DeriveLeafSalt.
var sha256Pad504KW [64]uint32

func init() {
	sum := sha256.Sum256([]byte("BINIUS SHA-256 COMPRESS"))
	for i := range 8 {
		BiniusCompressIV[i] = binary.LittleEndian.Uint32(sum[4*i : 4*(i+1)])
	}
	var w [64]uint32
	w[15] = 63 * 8
	for i := 16; i < 64; i++ {
		s0 := bits.RotateLeft32(w[i-15], -7) ^ bits.RotateLeft32(w[i-15], -18) ^ (w[i-15] >> 3)
		s1 := bits.RotateLeft32(w[i-2], -17) ^ bits.RotateLeft32(w[i-2], -19) ^ (w[i-2] >> 10)
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}
	for i := range 64 {
		sha256Pad504KW[i] = sha256K[i] + w[i]
	}
}

// CompressBlock runs one raw 64-round FIPS 180-4 SHA-256 compression on state and a 64-byte block.
func CompressBlock(state *[8]uint32, block *[64]byte) {
	compressBlock(state, block)
}

// CompressBlocks4 runs four independent 64-round FIPS 180-4 SHA-256 compressions in parallel.
func CompressBlocks4(states *[4][8]uint32, blocks *[4][64]byte) {
	compressBlocks4(states, blocks)
}

// HasAVX512SHA256 reports whether the 16-way AVX-512F SHA-256 compression kernel is active.
func HasAVX512SHA256() bool {
	return hasAVX512SHA256()
}

// HasAVX512SHA256BW reports whether the AVX-512F+BW+VL 16-way transpose kernels are active.
func HasAVX512SHA256BW() bool {
	return hasAVX512SHA256BW()
}

// TransposeBlock16BE loads 16 strided 64-byte chunks into SoA big-endian uint32 layout.
// Callers must guard with HasAVX512SHA256BW().
func TransposeBlock16BE(dst *[16][16]uint32, base *byte, strideBytes uintptr) {
	transposeBlock16BE(dst, base, strideBytes)
}

// TransposeHalfBlock16BE loads 16 strided 32-byte chunks into SoA big-endian uint32 layout.
// Callers must guard with HasAVX512SHA256BW().
func TransposeHalfBlock16BE(dst *[8][16]uint32, base *byte, strideBytes uintptr) {
	transposeHalfBlock16BE(dst, base, strideBytes)
}

// CompressBlocks16SoA runs sixteen independent 64-round FIPS 180-4 SHA-256 compressions in
// Structure-of-Arrays (SoA) layout: states[w][lane] is state word w (0..7) for lane (0..15),
// and blocks[w][lane] is big-endian message word W[w] (0..15) for lane (0..15).
func CompressBlocks16SoA(states *[8][16]uint32, blocks *[16][16]uint32) {
	compressBlocks16SoA(states, blocks)
}

func compressBlocks16SoAGeneric(states *[8][16]uint32, blocks *[16][16]uint32) {
	var st4 [4][8]uint32
	var blk4 [4][64]byte
	for g := range 4 {
		base := g * 4
		for l := range 4 {
			lane := base + l
			for w := range 8 {
				st4[l][w] = states[w][lane]
			}
			for w := range 16 {
				binary.BigEndian.PutUint32(blk4[l][4*w:4*(w+1)], blocks[w][lane])
			}
		}
		compressBlocks4(&st4, &blk4)
		for l := range 4 {
			lane := base + l
			for w := range 8 {
				states[w][lane] = st4[l][w]
			}
		}
	}
}

// Compress2To1Batch16 computes sixteen independent 2-to-1 Merkle inner-node compressions using
// the 16-way AVX-512F kernel when available (or 4-lane fallback otherwise).
func Compress2To1Batch16(dst *[16][32]byte, left, right *[16][32]byte) {
	if !hasAVX512SHA256() {
		for g := range 4 {
			base := g * 4
			var l4, r4, d4 [4][32]byte
			for l := range 4 {
				l4[l] = left[base+l]
				r4[l] = right[base+l]
			}
			Compress2To1Batch4(&d4, &l4, &r4)
			for l := range 4 {
				dst[base+l] = d4[l]
			}
		}

		return
	}
	var states [8][16]uint32
	var blocks [16][16]uint32
	for w := range 8 {
		iv := BiniusCompressIV[w]
		for lane := range 16 {
			states[w][lane] = iv
		}
	}
	for lane := range 16 {
		l := &left[lane]
		r := &right[lane]
		for w := range 8 {
			blocks[w][lane] = binary.BigEndian.Uint32(l[4*w : 4*(w+1)])
			blocks[8+w][lane] = binary.BigEndian.Uint32(r[4*w : 4*(w+1)])
		}
	}
	compressBlocks16SoA(&states, &blocks)
	for lane := range 16 {
		d := &dst[lane]
		for w := range 8 {
			binary.LittleEndian.PutUint32(d[4*w:4*(w+1)], states[w][lane])
		}
	}
}

// Compress2To1Slice16 computes sixteen independent 2-to-1 Merkle inner-node compressions from
// 16 contiguous (left, right) digest pairs directly into dst without intermediate Go copies.
func Compress2To1Slice16(dst *[16][32]byte, pairs *[32][32]byte) {
	compress2To1Slice16(dst, pairs)
}

func compress2To1Slice16Generic(dst *[16][32]byte, pairs *[32][32]byte) {
	var l16, r16 [16][32]byte
	for lane := range 16 {
		l16[lane] = pairs[2*lane]
		r16[lane] = pairs[2*lane+1]
	}
	Compress2To1Batch16(dst, &l16, &r16)
}

// StoreDigest16BE transposes 8x16 SoA SHA-256 state words and writes 16 contiguous big-endian
// 32-byte digests into dst.
func StoreDigest16BE(dst *[16][32]byte, states *[8][16]uint32) {
	storeDigest16BE(dst, states)
}

func storeDigest16BEGeneric(dst *[16][32]byte, states *[8][16]uint32) {
	for lane := range 16 {
		d := &dst[lane]
		for w := range 8 {
			binary.BigEndian.PutUint32(d[4*w:4*(w+1)], states[w][lane])
		}
	}
}

// CompressPad504Block16SoA runs 16-way SHA-256 compression on the constant 63-byte FIPS 180-4
// padding block (W[0..14]=0, W[15]=504) used as Block 1 of DeriveLeafSalt.
func CompressPad504Block16SoA(states *[8][16]uint32) {
	compressPad504Block16SoA(states)
}

func compressPad504Block16SoAGeneric(states *[8][16]uint32) {
	var blk [16][16]uint32
	for lane := range 16 {
		blk[15][lane] = 63 * 8
	}
	compressBlocks16SoA(states, &blk)
}

// Compress2To1 computes Binius64+1's domain-separated 2-to-1 SHA-256 Merkle inner-node compression.
// Output is the 8-word state reinterpreted as 32 bytes in little-endian word order.
func Compress2To1(left, right [32]byte) [32]byte {
	var block [64]byte
	copy(block[0:32], left[:])
	copy(block[32:64], right[:])
	state := BiniusCompressIV
	compressBlock(&state, &block)
	var out [32]byte
	for i := range 8 {
		binary.LittleEndian.PutUint32(out[4*i:4*(i+1)], state[i])
	}

	return out
}

// Compress2To1Batch4 computes four independent 2-to-1 Merkle inner-node compressions using the
// 4-lane hardware-accelerated kernel (or pure-Go fallback).
func Compress2To1Batch4(dst *[4][32]byte, left, right *[4][32]byte) {
	var blocks [4][64]byte
	var states [4][8]uint32
	for lane := range 4 {
		copy(blocks[lane][0:32], left[lane][:])
		copy(blocks[lane][32:64], right[lane][:])
		states[lane] = BiniusCompressIV
	}
	compressBlocks4(&states, &blocks)
	for lane := range 4 {
		for i := range 8 {
			binary.LittleEndian.PutUint32(dst[lane][4*i:4*(i+1)], states[lane][i])
		}
	}
}
