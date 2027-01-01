// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/ntt"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

type levelNode struct {
	idx    uint64
	digest [32]byte
}

// VerifyCanonicalMultiproof reads and verifies a canonical deduplicated salted Merkle multiproof
// from vt against root, matching crates/iop/src/merkle_channel.rs::recv_openings.
// Returns the opened leaf payloads concatenated in rawIndices order (len == len(rawIndices)*leafSize).
func VerifyCanonicalMultiproof(
	vt *hash.VerifierTranscript,
	root [32]byte,
	treeDepth int,
	leafSize int,
	rawIndices []uint64,
) ([]field.B128, error) {
	if treeDepth < 0 || treeDepth > 30 {
		return nil, errors.Errorf("binius64/merkle: invalid treeDepth %d", treeDepth)
	}
	if leafSize <= 0 || leafSize > (1<<20) {
		return nil, errors.Errorf("binius64/merkle: invalid leafSize %d", leafSize)
	}
	if len(rawIndices) == 0 {
		return nil, nil
	}
	nLeaves := uint64(1) << uint(treeDepth)
	for _, idx := range rawIndices {
		if idx >= nLeaves {
			return nil, errors.Errorf("binius64/merkle: query index %d out of range [0, %d)", idx, nLeaves)
		}
	}

	// Deduplicate and sort ascending.
	uniqueIndices := append([]uint64(nil), rawIndices...)
	slices.Sort(uniqueIndices)
	uniqueIndices = slices.Compact(uniqueIndices)

	// Check remaining proof bytes before allocating to prevent OOM on truncated proofs.
	saltedLeafSize := LeafSaltElems + leafSize
	if need := len(uniqueIndices) * saltedLeafSize * 16; need > vt.Remaining() {
		return nil, errors.Errorf("binius64/merkle: canonical multiproof truncated: need %d leaf bytes, have %d", need, vt.Remaining())
	}
	uniqueElems := make([]field.B128, len(uniqueIndices)*saltedLeafSize)
	if err := vt.ReadDecommitmentB128Slice(uniqueElems); err != nil {
		return nil, err
	}

	cur := make([]levelNode, len(uniqueIndices))
	for i, idx := range uniqueIndices {
		base := i * saltedLeafSize
		salt := [LeafSaltElems]field.B128{uniqueElems[base], uniqueElems[base+1]}
		payload := uniqueElems[base+LeafSaltElems : base+saltedLeafSize]
		cur[i] = levelNode{
			idx:    idx,
			digest: HashSaltedLeaf(salt, payload),
		}
	}

	// Canonical bottom-up deduplicated sibling traversal.
	next := make([]levelNode, 0, len(cur))
	for range treeDepth {
		next = next[:0]
		i := 0
		for i < len(cur) {
			idx := cur[i].idx
			var parent [32]byte
			if idx&1 == 0 && i+1 < len(cur) && cur[i+1].idx == idx+1 {
				parent = hash.Compress2To1(cur[i].digest, cur[i+1].digest)
				i += 2
			} else {
				var sib [32]byte
				if err := vt.ReadDecommitment(sib[:]); err != nil {
					return nil, err
				}
				if idx&1 == 0 {
					parent = hash.Compress2To1(cur[i].digest, sib)
				} else {
					parent = hash.Compress2To1(sib, cur[i].digest)
				}
				i++
			}
			next = append(next, levelNode{idx: idx >> 1, digest: parent})
		}
		cur, next = next, cur
	}

	if len(cur) != 1 || cur[0].idx != 0 || cur[0].digest != root {
		return nil, errors.New("binius64/merkle: canonical multiproof root mismatch")
	}

	// Reconstruct flat leaf payloads in rawIndices order.
	out := make([]field.B128, len(rawIndices)*leafSize)
	for q, idx := range rawIndices {
		pos, ok := slices.BinarySearch(uniqueIndices, idx)
		if !ok {
			return nil, errors.New("binius64/merkle: internal error locating deduplicated index")
		}
		base := pos*saltedLeafSize + LeafSaltElems
		copy(out[q*leafSize:(q+1)*leafSize], uniqueElems[base:base+leafSize])
	}
	return out, nil
}

// VerifySaltedVector computes the salted Merkle root of data (split into leaves of size leafSize)
// using per-tree saltSeed and checks equality against root.
func VerifySaltedVector(root [32]byte, saltSeed [32]byte, data []field.B128, leafSize int) error {
	if leafSize <= 0 || len(data) == 0 || len(data)%leafSize != 0 {
		return errors.Errorf("binius64/merkle: invalid data len %d for leafSize %d", len(data), leafSize)
	}
	nLeaves := len(data) / leafSize
	if (nLeaves & (nLeaves - 1)) != 0 {
		return errors.Errorf("binius64/merkle: leaf count %d must be a power of two", nLeaves)
	}
	layer := make([][32]byte, nLeaves)
	for i := range nLeaves {
		salt := DeriveLeafSalt(saltSeed, uint64(i))
		layer[i] = HashSaltedLeaf(salt, data[i*leafSize:(i+1)*leafSize])
	}
	for len(layer) > 1 {
		half := len(layer) / 2
		next := layer[:half]
		i := 0
		for ; i+4 <= half; i += 4 {
			var l4, r4, dst4 [4][32]byte
			for lane := range 4 {
				l4[lane] = layer[2*(i+lane)]
				r4[lane] = layer[2*(i+lane)+1]
			}
			hash.Compress2To1Batch4(&dst4, &l4, &r4)
			for lane := range 4 {
				next[i+lane] = dst4[lane]
			}
		}
		for ; i < half; i++ {
			next[i] = hash.Compress2To1(layer[2*i], layer[2*i+1])
		}
		layer = next
	}
	if layer[0] != root {
		return errors.New("binius64/merkle: salted vector root mismatch")
	}
	return nil
}

// RecvCommittedInfoset reads the terminal salt_seed (32 B) and information-set prefix (kFin B128
// elements) from vt's decommitment tape, reconstructs the full RS codeword, and verifies it against
// root, matching crates/iop/src/merkle_channel.rs::recv_committed_infoset.
func RecvCommittedInfoset(
	vt *hash.VerifierTranscript,
	root [32]byte,
	logDim int,
	logInvRate int,
	leafSize int,
) ([]field.B128, error) {
	if logDim < 0 || logDim > 20 || logInvRate < 0 || logInvRate > 16 {
		return nil, errors.Errorf("binius64/merkle: invalid infoset params logDim=%d logInvRate=%d", logDim, logInvRate)
	}
	var saltSeed [32]byte
	if err := vt.ReadDecommitment(saltSeed[:]); err != nil {
		return nil, err
	}
	kFin := 1 << uint(logDim)
	if need := kFin * 16; need > vt.Remaining() {
		return nil, errors.Errorf("binius64/merkle: infoset truncated: need %d bytes, have %d", need, vt.Remaining())
	}
	infoset := make([]field.B128, kFin)
	if err := vt.ReadDecommitmentB128Slice(infoset); err != nil {
		return nil, err
	}
	codeword, err := ntt.ReconstructInfosetCodeword(infoset, logInvRate)
	if err != nil {
		return nil, err
	}
	if err := VerifySaltedVector(root, saltSeed, codeword, leafSize); err != nil {
		return nil, err
	}
	return codeword, nil
}
