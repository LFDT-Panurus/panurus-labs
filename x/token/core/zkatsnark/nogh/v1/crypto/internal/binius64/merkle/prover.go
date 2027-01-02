// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"crypto/rand"
	"io"
	"math/bits"
	"slices"
	"sync"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

const (
	minMerklePoolLog2     = 10 // 1024 digests = 32 KiB
	maxMerklePoolLog2     = 22 // 4M digests = 128 MiB
	maxMerkleFreelistLog2 = 17 // 131,072 digests = 4 MiB
)

type merkleNodeFreelist struct {
	mu    sync.Mutex
	items [][][32]byte
	_     [32]byte // pad to 64-byte cache line to avoid cross-bucket mutex false sharing
}

var (
	merkleNodeFreelists [maxMerkleFreelistLog2 - minMerklePoolLog2 + 1]merkleNodeFreelist
	merkleNodeLargePool [maxMerklePoolLog2 - maxMerkleFreelistLog2]sync.Pool
)

func merkleFreelistCap(bucket int) int {
	switch {
	case bucket <= 14: // 32 KiB .. 512 KiB
		return 64
	case bucket <= 16: // 1 MiB .. 2 MiB
		return 36
	default: // 4 MiB
		return 16
	}
}

func getMerkleNodes(n int) [][32]byte {
	if n <= 0 {
		return nil
	}
	bucket := bits.Len(uint(n - 1))
	if bucket < minMerklePoolLog2 || bucket > maxMerklePoolLog2 {
		return make([][32]byte, n)
	}
	if bucket <= maxMerkleFreelistLog2 {
		fl := &merkleNodeFreelists[bucket-minMerklePoolLog2]
		fl.mu.Lock()
		if k := len(fl.items); k > 0 {
			nodes := fl.items[k-1]
			fl.items[k-1] = nil
			fl.items = fl.items[:k-1]
			fl.mu.Unlock()

			return nodes[:n]
		}
		fl.mu.Unlock()

		return make([][32]byte, n, 1<<uint(bucket))
	}
	if ptr, ok := merkleNodeLargePool[bucket-maxMerkleFreelistLog2-1].Get().(*[][32]byte); ok && cap(*ptr) >= n {
		return (*ptr)[:n]
	}

	return make([][32]byte, n, 1<<uint(bucket))
}

func putMerkleNodes(nodes [][32]byte) {
	c := cap(nodes)
	if c == 0 {
		return
	}
	full := nodes[:c]
	clear(full)
	if (c & (c - 1)) != 0 {
		return
	}
	bucket := bits.TrailingZeros(uint(c))
	if bucket < minMerklePoolLog2 || bucket > maxMerklePoolLog2 {
		return
	}
	if bucket <= maxMerkleFreelistLog2 {
		fl := &merkleNodeFreelists[bucket-minMerklePoolLog2]
		limit := merkleFreelistCap(bucket)
		fl.mu.Lock()
		if len(fl.items) < limit {
			fl.items = append(fl.items, full)
		}
		fl.mu.Unlock()

		return
	}
	merkleNodeLargePool[bucket-maxMerkleFreelistLog2-1].Put(&full)
}

// SaltedTree holds a committed 256-bit salted binary Merkle tree and its per-tree CSPRNG salt seed.
type SaltedTree struct {
	Depth    int
	LeafSize int
	SaltSeed [32]byte
	Layers   [][][32]byte // Layers[0] = leaves, Layers[Depth] = [root]
	nodes    [][32]byte   // flat backing buffer for Layers; wiped & returned to pool in Wipe()
}

// CommitSalted commits to data (length nLeaves * leafSize, nLeaves power of two) with fresh 256-bit
// per-leaf salts derived from a fresh 32-byte CSPRNG salt seed, using 4-lane hardware-accelerated
// SHA-256 inner-node compression.
func CommitSalted(data []field.B128, leafSize int, rng io.Reader) (*SaltedTree, [32]byte, error) {
	if leafSize <= 0 || len(data) == 0 || len(data)%leafSize != 0 {
		return nil, [32]byte{}, errors.Errorf("binius64/merkle: invalid data len %d for leafSize %d", len(data), leafSize)
	}
	nLeaves := len(data) / leafSize
	if (nLeaves & (nLeaves - 1)) != 0 {
		return nil, [32]byte{}, errors.Errorf("binius64/merkle: leaf count %d must be a power of two", nLeaves)
	}
	if rng == nil {
		rng = rand.Reader
	}
	var seed [32]byte
	defer clear(seed[:])
	if _, err := io.ReadFull(rng, seed[:]); err != nil {
		return nil, [32]byte{}, errors.Wrap(err, "binius64/merkle: failed to sample CSPRNG salt_seed")
	}

	depth := bits.TrailingZeros(uint(nLeaves))
	layers := make([][][32]byte, depth+1)
	nodes := getMerkleNodes(2*nLeaves - 1)
	leaves := nodes[:nLeaves]
	use16 := hash.HasAVX512SHA256()
	if use16 && nLeaves >= 16 {
		base := newSaltedLeafBaseWords(seed)
		var sc saltedLeafScratch
		defer func() {
			clear(base.w[:])
			base.w13Prefix = 0
			sc.wipe()
		}()
		for i := 0; i < nLeaves; i += 16 {
			hashSaltedLeaves16WithScratch((*[16][32]byte)(leaves[i:i+16]), &base, &sc, uint64(i), data[i*leafSize:(i+16)*leafSize], leafSize)
		}
	} else {
		for i := range nLeaves {
			salt := DeriveLeafSalt(seed, uint64(i))
			leaves[i] = HashSaltedLeaf(salt, data[i*leafSize:(i+1)*leafSize])
		}
	}
	layers[0] = leaves

	cur := leaves
	offset := nLeaves
	for lvl := range depth {
		half := len(cur) / 2
		next := nodes[offset : offset+half]
		offset += half
		i := 0
		if use16 {
			for ; i+16 <= half; i += 16 {
				hash.Compress2To1Slice16((*[16][32]byte)(next[i:i+16]), (*[32][32]byte)(cur[2*i:2*(i+16)]))
			}
		}
		for ; i+4 <= half; i += 4 {
			var l4, r4, dst4 [4][32]byte
			for lane := range 4 {
				l4[lane] = cur[2*(i+lane)]
				r4[lane] = cur[2*(i+lane)+1]
			}
			hash.Compress2To1Batch4(&dst4, &l4, &r4)
			for lane := range 4 {
				next[i+lane] = dst4[lane]
			}
		}
		for ; i < half; i++ {
			next[i] = hash.Compress2To1(cur[2*i], cur[2*i+1])
		}
		layers[lvl+1] = next
		cur = next
	}

	tree := &SaltedTree{
		Depth:    depth,
		LeafSize: leafSize,
		SaltSeed: seed,
		Layers:   layers,
		nodes:    nodes,
	}

	return tree, layers[depth][0], nil
}

// Root returns the 32-byte Merkle root digest.
func (t *SaltedTree) Root() [32]byte {
	return t.Layers[t.Depth][0]
}

// OpenCanonicalMultiproof writes the canonical deduplicated salted Merkle multiproof for rawIndices
// into pt's decommitment tape, matching crates/iop-prover/src/merkle_channel.rs::send_openings.
func (t *SaltedTree) OpenCanonicalMultiproof(pt *hash.ProverTranscript, data []field.B128, rawIndices []uint64) error {
	if len(rawIndices) == 0 {
		return nil
	}
	nLeaves := uint64(1) << uint(t.Depth)
	if uint64(len(data)) != nLeaves*uint64(t.LeafSize) { //nolint:gosec // t.LeafSize >= 0
		return errors.Errorf("binius64/merkle: data length %d != %d leaves * %d leafSize", len(data), nLeaves, t.LeafSize)
	}
	for _, idx := range rawIndices {
		if idx >= nLeaves {
			return errors.Errorf("binius64/merkle: open index %d out of range [0, %d)", idx, nLeaves)
		}
	}

	unique := append([]uint64(nil), rawIndices...)
	slices.Sort(unique)
	unique = slices.Compact(unique)

	// 1. Write unique salted leaves [salt0, salt1, payload...] in ascending index order.
	for _, idx := range unique {
		salt := DeriveLeafSalt(t.SaltSeed, idx)
		pt.WriteDecommitmentB128(salt[0])
		pt.WriteDecommitmentB128(salt[1])
		start := int(idx) * t.LeafSize //nolint:gosec // idx < nLeaves validated above
		for j := range t.LeafSize {
			pt.WriteDecommitmentB128(data[start+j])
		}
	}

	// 2. Write canonical deduplicated sibling digests bottom-up.
	cur := unique
	next := make([]uint64, 0, len(cur))
	for lvl := range t.Depth {
		next = next[:0]
		layer := t.Layers[lvl]
		i := 0
		for i < len(cur) {
			idx := cur[i]
			if idx&1 == 0 && i+1 < len(cur) && cur[i+1] == idx+1 {
				i += 2
			} else {
				sib := layer[idx^1]
				pt.WriteDecommitment(sib[:])
				i++
			}
			next = append(next, idx>>1)
		}
		cur, next = next, cur
	}

	return nil
}

// SendCommittedInfoset writes the terminal tree's 32-byte salt_seed and information-set prefix
// into pt's decommitment tape, matching crates/iop-prover/src/merkle_channel.rs::send_committed_infoset.
func (t *SaltedTree) SendCommittedInfoset(pt *hash.ProverTranscript, infoset []field.B128) {
	pt.WriteDecommitment(t.SaltSeed[:])
	for _, elem := range infoset {
		pt.WriteDecommitmentB128(elem)
	}
}

// Wipe zeroes the tree's salt seed and internal digest layers, and returns the flat backing
// buffer to the internal pool.
func (t *SaltedTree) Wipe() {
	if t == nil {
		return
	}
	clear(t.SaltSeed[:])
	if t.nodes != nil {
		putMerkleNodes(t.nodes)
		t.nodes = nil
	} else {
		for i := range t.Layers {
			clear(t.Layers[i])
		}
	}
	t.Layers = nil
}
