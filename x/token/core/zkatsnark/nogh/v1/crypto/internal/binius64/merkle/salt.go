// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package merkle implements Binius64+1's 256-bit salted binary Merkle trees, canonical
// deduplicated multiproof verification, and information-set terminal codeword verification.
package merkle

import (
	"encoding/binary"
	"math/bits"
	"unsafe"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
)

// LeafSaltElems is the number of B128 elements per 256-bit leaf salt (2 x 16 B = 32 B).
const LeafSaltElems = 2

const leafSaltDomain = "binius64+1/leaf-salt/v1" // 23 bytes; total preimage = 63 bytes (outside L_Π)

// DeriveLeafSalt deterministically derives a 256-bit per-leaf salt [2]B128 from a fresh 32-byte
// per-tree CSPRNG seed and leafIdx, matching crates/iop/src/merkle_tree/scheme.rs::derive_leaf_salt.
// Uses direct zero-allocation 2-block FIPS 180-4 SHA-256 compression (SHA-NI / NEON SHA2 / purego).
func DeriveLeafSalt(seed [32]byte, leafIdx uint64) [LeafSaltElems]field.B128 {
	var blk [64]byte
	copy(blk[0:23], leafSaltDomain)
	copy(blk[23:55], seed[:])
	binary.LittleEndian.PutUint64(blk[55:63], leafIdx)
	blk[63] = 0x80

	state := hash.SHA256StdIV
	hash.CompressBlock(&state, &blk)

	// Block 1: 56 zero bytes + 64-bit big-endian bit length (63 * 8 = 504).
	clear(blk[:])
	binary.BigEndian.PutUint64(blk[56:64], 63*8)
	hash.CompressBlock(&state, &blk)

	var digest [32]byte
	for i := range 8 {
		binary.BigEndian.PutUint32(digest[4*i:4*(i+1)], state[i])
	}

	return [LeafSaltElems]field.B128{
		{
			Lo: binary.LittleEndian.Uint64(digest[0:8]),
			Hi: binary.LittleEndian.Uint64(digest[8:16]),
		},
		{
			Lo: binary.LittleEndian.Uint64(digest[16:24]),
			Hi: binary.LittleEndian.Uint64(digest[24:32]),
		},
	}
}

// HashSaltedLeaf computes SHA256(serialize([salt0, salt1, payload...])) using direct
// zero-allocation 64-byte block compression (SHA-NI / NEON SHA2 / purego) for any leaf size.
func HashSaltedLeaf(salt [LeafSaltElems]field.B128, payload []field.B128) [32]byte {
	state := hash.SHA256StdIV
	var blk [64]byte

	// Write salt (32 bytes = 2 B128s) into first half of blk.
	salt[0].PutBytes(blk[0:16])
	salt[1].PutBytes(blk[16:32])
	pos := 32

	for _, elem := range payload {
		elem.PutBytes(blk[pos : pos+16])
		pos += 16
		if pos == 64 {
			hash.CompressBlock(&state, &blk)
			pos = 0
		}
	}

	// FIPS 180-4 padding: pos is always a multiple of 16 (0, 16, 32, or 48).
	totalBits := uint64(LeafSaltElems+len(payload)) * 128
	blk[pos] = 0x80
	clear(blk[pos+1:])
	if pos >= 56 {
		hash.CompressBlock(&state, &blk)
		clear(blk[:])
	}
	binary.BigEndian.PutUint64(blk[56:64], totalBits)
	hash.CompressBlock(&state, &blk)

	var out [32]byte
	for i := range 8 {
		binary.BigEndian.PutUint32(out[4*i:4*(i+1)], state[i])
	}

	return out
}

// saltedLeafBaseWords precomputes the 13 constant big-endian message words W[0..12]
// (leafSaltDomain[0:23] || seed[0:29]) and the 3-byte prefix of W[13] (seed[29:32])
// shared across all leaves in a tree.
type saltedLeafBaseWords struct {
	w         [13]uint32
	w13Prefix uint32
}

func newSaltedLeafBaseWords(seed [32]byte) saltedLeafBaseWords {
	var blk [56]byte
	copy(blk[0:23], leafSaltDomain)
	copy(blk[23:55], seed[:])
	var b saltedLeafBaseWords
	for w := range 13 {
		b.w[w] = binary.BigEndian.Uint32(blk[4*w : 4*(w+1)])
	}
	b.w13Prefix = (uint32(seed[29]) << 24) | (uint32(seed[30]) << 16) | (uint32(seed[31]) << 8)
	clear(blk[:])

	return b
}

// saltedLeafScratch holds reusable stack-allocated SoA buffers across all 16-leaf chunks of a
// tree so CommitSalted wipes once via a single defer instead of 4096 per-chunk defers.
type saltedLeafScratch struct {
	saltStates [8][16]uint32
	leafStates [8][16]uint32
	blk        [16][16]uint32
}

func (s *saltedLeafScratch) wipe() {
	clear(s.saltStates[:])
	clear(s.leafStates[:])
	clear(s.blk[:])
}

// hashSaltedLeaves16WithScratch derives 16 per-leaf salts and hashes 16 consecutive salted leaves
// [baseLeafIdx, baseLeafIdx+16) in parallel using 16-way SoA SHA-256 compression and caller-owned
// scratch buffers. data must have length >= 16 * leafSize.
func hashSaltedLeaves16WithScratch(dst *[16][32]byte, base *saltedLeafBaseWords, sc *saltedLeafScratch, baseLeafIdx uint64, data []field.B128, leafSize int) {
	saltStates := &sc.saltStates
	leafStates := &sc.leafStates
	blk := &sc.blk

	// 1. DeriveLeafSalt Block 0 for all 16 lanes.
	for w := range 8 {
		iv := hash.SHA256StdIV[w]
		for lane := range 16 {
			saltStates[w][lane] = iv
		}
	}
	for w := range 13 {
		bw := base.w[w]
		for lane := range 16 {
			blk[w][lane] = bw
		}
	}
	for lane := range 16 {
		idx := baseLeafIdx + uint64(lane)
		blk[13][lane] = base.w13Prefix | uint32(idx&0xFF)
		blk[14][lane] = (uint32((idx>>8)&0xFF) << 24) |
			(uint32((idx>>16)&0xFF) << 16) |
			(uint32((idx>>24)&0xFF) << 8) |
			uint32((idx>>32)&0xFF)
		blk[15][lane] = (uint32((idx>>40)&0xFF) << 24) |
			(uint32((idx>>48)&0xFF) << 16) |
			(uint32((idx>>56)&0xFF) << 8) |
			0x80
	}
	hash.CompressBlocks16SoA(saltStates, blk)

	// 2. DeriveLeafSalt Block 1: constant 63-byte FIPS 180-4 padding block (precomputed K+W).
	hash.CompressPad504Block16SoA(saltStates)

	// 3. HashSaltedLeaf for all 16 lanes.
	// Note: saltStates[0..7][lane] are already the exact big-endian uint32 words of the
	// serialized 32-byte salt [salt0, salt1] because BE32(LE64(BE32(s0)||BE32(s1))) == (s0, s1).
	for w := range 8 {
		iv := hash.SHA256StdIV[w]
		for lane := range 16 {
			leafStates[w][lane] = iv
		}
		blk[w] = saltStates[w]
	}
	pos := 8
	e := 0
	if hash.HasAVX512SHA256BW() && leafSize >= 2 && len(data) >= 16*leafSize {
		stride := uintptr(leafSize * 16)
		hash.TransposeHalfBlock16BE((*[8][16]uint32)(blk[8:16]), (*byte)(unsafe.Pointer(&data[0])), stride)
		hash.CompressBlocks16SoA(leafStates, blk)
		e = 2
		pos = 0
		for ; e+4 <= leafSize; e += 4 {
			hash.TransposeBlock16BE(blk, (*byte)(unsafe.Pointer(&data[e])), stride)
			hash.CompressBlocks16SoA(leafStates, blk)
		}
	}
	for ; e < leafSize; e++ {
		for lane := range 16 {
			elem := data[lane*leafSize+e]
			blk[pos][lane] = bits.ReverseBytes32(uint32(elem.Lo)) //nolint:gosec // intentional low-32-bit word split
			blk[pos+1][lane] = bits.ReverseBytes32(uint32(elem.Lo >> 32))
			blk[pos+2][lane] = bits.ReverseBytes32(uint32(elem.Hi)) //nolint:gosec // intentional low-32-bit word split
			blk[pos+3][lane] = bits.ReverseBytes32(uint32(elem.Hi >> 32))
		}
		pos += 4
		if pos == 16 {
			hash.CompressBlocks16SoA(leafStates, blk)
			pos = 0
		}
	}

	// FIPS 180-4 padding: pos is always in {0, 4, 8, 12} (< 14), so padding always fits in one block.
	totalBits := uint64(LeafSaltElems+leafSize) * 128 //nolint:gosec // leafSize >= 0
	hiBits := uint32(totalBits >> 32)
	loBits := uint32(totalBits) //nolint:gosec // intentional low-32-bit FIPS 180-4 length word
	for lane := range 16 {
		blk[pos][lane] = 0x80000000
	}
	if pos+1 < 14 {
		clear(blk[pos+1 : 14])
	}
	for lane := range 16 {
		blk[14][lane] = hiBits
		blk[15][lane] = loBits
	}
	hash.CompressBlocks16SoA(leafStates, blk)
	hash.StoreDigest16BE(dst, leafStates)
}

// hashSaltedLeavesKnownSalt16 hashes 16 salted leaves whose salts are already prepended in
// leaves (each leaf has length saltedLeafSize = LeafSaltElems + leafSize) using 16-way SoA SHA-256.
func hashSaltedLeavesKnownSalt16(dst *[16][32]byte, states *[8][16]uint32, blk *[16][16]uint32, leaves []field.B128, saltedLeafSize int) {
	for w := range 8 {
		iv := hash.SHA256StdIV[w]
		for lane := range 16 {
			states[w][lane] = iv
		}
	}
	pos := 0
	e := 0
	if hash.HasAVX512SHA256BW() && len(leaves) >= 16*saltedLeafSize {
		stride := uintptr(saltedLeafSize * 16)
		for ; e+4 <= saltedLeafSize; e += 4 {
			hash.TransposeBlock16BE(blk, (*byte)(unsafe.Pointer(&leaves[e])), stride)
			hash.CompressBlocks16SoA(states, blk)
		}
	}
	for ; e < saltedLeafSize; e++ {
		for lane := range 16 {
			elem := leaves[lane*saltedLeafSize+e]
			blk[pos][lane] = bits.ReverseBytes32(uint32(elem.Lo)) //nolint:gosec // intentional low-32-bit word split
			blk[pos+1][lane] = bits.ReverseBytes32(uint32(elem.Lo >> 32))
			blk[pos+2][lane] = bits.ReverseBytes32(uint32(elem.Hi)) //nolint:gosec // intentional low-32-bit word split
			blk[pos+3][lane] = bits.ReverseBytes32(uint32(elem.Hi >> 32))
		}
		pos += 4
		if pos == 16 {
			hash.CompressBlocks16SoA(states, blk)
			pos = 0
		}
	}

	// FIPS 180-4 padding: pos is always in {0, 4, 8, 12} (< 14), so padding always fits in one block.
	totalBits := uint64(saltedLeafSize) * 128 //nolint:gosec // saltedLeafSize >= 0
	hiBits := uint32(totalBits >> 32)
	loBits := uint32(totalBits) //nolint:gosec // intentional low-32-bit FIPS 180-4 length word
	for lane := range 16 {
		blk[pos][lane] = 0x80000000
	}
	if pos+1 < 14 {
		clear(blk[pos+1 : 14])
	}
	for lane := range 16 {
		blk[14][lane] = hiBits
		blk[15][lane] = loBits
	}
	hash.CompressBlocks16SoA(states, blk)
	hash.StoreDigest16BE(dst, states)
}
