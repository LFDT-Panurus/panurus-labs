// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package hash implements Binius64+1's raw 2-to-1 SHA-256 Merkle compression (with 4-lane
// hardware-accelerated Plan 9 assembly and pure-Go fallbacks), the QROM-hardened
// StreamHasherChallenger, and the single-tape Fiat-Shamir Transcript.
package hash

import (
	"crypto/sha256"
	"encoding/binary"
)

// SHA256StdIV is the standard FIPS 180-4 SHA-256 initial hash value.
var SHA256StdIV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

// BiniusCompressIV is SHA256("BINIUS SHA-256 COMPRESS") reinterpreted as [8]uint32 little-endian,
// matching crates/hash/src/sha256.rs::Sha256Compression::default().
var BiniusCompressIV [8]uint32

func init() {
	sum := sha256.Sum256([]byte("BINIUS SHA-256 COMPRESS"))
	for i := range 8 {
		BiniusCompressIV[i] = binary.LittleEndian.Uint32(sum[4*i : 4*(i+1)])
	}
}

// CompressBlock runs one raw 64-round FIPS 180-4 SHA-256 compression on state and a 64-byte block.
func CompressBlock(state *[8]uint32, block *[64]byte) {
	compressBlockImpl(state, block)
}

// CompressBlocks4 runs four independent 64-round FIPS 180-4 SHA-256 compressions in parallel.
func CompressBlocks4(states *[4][8]uint32, blocks *[4][64]byte) {
	compressBlocks4Impl(states, blocks)
}

// Compress2To1 computes Binius64+1's domain-separated 2-to-1 SHA-256 Merkle inner-node compression.
// Output is the 8-word state reinterpreted as 32 bytes in little-endian word order.
func Compress2To1(left, right [32]byte) [32]byte {
	var block [64]byte
	copy(block[0:32], left[:])
	copy(block[32:64], right[:])
	state := BiniusCompressIV
	compressBlockImpl(&state, &block)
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
	compressBlocks4Impl(&states, &blocks)
	for lane := range 4 {
		for i := range 8 {
			binary.LittleEndian.PutUint32(dst[lane][4*i:4*(i+1)], states[lane][i])
		}
	}
}

var (
	compressBlockImpl   = compressBlockGeneric
	compressBlocks4Impl = compressBlocks4Generic
)
