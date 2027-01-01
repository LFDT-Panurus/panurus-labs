// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package merkle implements Binius64+1's 256-bit salted binary Merkle trees, canonical
// deduplicated multiproof verification, and information-set terminal codeword verification.
package merkle

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
)

// LeafSaltElems is the number of B128 elements per 256-bit leaf salt (2 x 16 B = 32 B).
const LeafSaltElems = 2

const leafSaltDomain = "binius64+1/leaf-salt/v1" // 23 bytes; total preimage = 63 bytes (outside L_Π)

// DeriveLeafSalt deterministically derives a 256-bit per-leaf salt [2]B128 from a fresh 32-byte
// per-tree CSPRNG seed and leafIdx, matching crates/iop/src/merkle_tree/scheme.rs::derive_leaf_salt.
func DeriveLeafSalt(seed [32]byte, leafIdx uint64) [LeafSaltElems]field.B128 {
	var preimage [63]byte
	copy(preimage[0:23], leafSaltDomain)
	copy(preimage[23:55], seed[:])
	binary.LittleEndian.PutUint64(preimage[55:63], leafIdx)
	digest := sha256.Sum256(preimage[:])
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

// HashSaltedLeaf computes SHA256(serialize([salt0, salt1, payload...])) without heap allocation
// for typical leaf sizes (up to 16 B128 elements = 288 bytes).
func HashSaltedLeaf(salt [LeafSaltElems]field.B128, payload []field.B128) [32]byte {
	totalBytes := (LeafSaltElems + len(payload)) * 16
	if totalBytes <= 288 {
		var stackBuf [288]byte
		salt[0].PutBytes(stackBuf[0:16])
		salt[1].PutBytes(stackBuf[16:32])
		for i, elem := range payload {
			elem.PutBytes(stackBuf[32+16*i : 48+16*i])
		}
		return sha256.Sum256(stackBuf[:totalBytes])
	}
	h := sha256.New()
	var tmp [16]byte
	salt[0].PutBytes(tmp[:])
	_, _ = h.Write(tmp[:])
	salt[1].PutBytes(tmp[:])
	_, _ = h.Write(tmp[:])
	for _, elem := range payload {
		elem.PutBytes(tmp[:])
		_, _ = h.Write(tmp[:])
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}
