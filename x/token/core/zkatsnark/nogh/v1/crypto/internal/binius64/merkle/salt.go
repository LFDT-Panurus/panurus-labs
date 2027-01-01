// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package merkle implements Binius64+1's 256-bit salted binary Merkle trees, canonical
// deduplicated multiproof verification, and information-set terminal codeword verification.
package merkle

import (
	"encoding/binary"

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
