/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"sync"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/internal/fastsha256"
)

// Digest is a 32-byte SHA-256 Merkle node digest.
type Digest = [sha256.Size]byte

// SaltSize is the per-leaf salt length in bytes for HVZK salted commitments.
const SaltSize = 32

const (
	prefixLeaf       byte = 0x00
	prefixNode       byte = 0x01
	prefixSaltedLeaf byte = 0x12
)

// ErrMerkle is returned when a Merkle authentication path or Octopus multi-proof fails.
var ErrMerkle = errors.New("goldilocks/whir: invalid Merkle proof")

type merkleTree struct {
	levels [][]Digest // levels[0] = leaves, levels[depth][0] = root
}

func hashNode(left, right Digest) Digest {
	var buf [1 + 2*sha256.Size]byte
	buf[0] = prefixNode
	copy(buf[1:1+sha256.Size], left[:])
	copy(buf[1+sha256.Size:], right[:])

	return fastsha256.Sum256(buf[:])
}

func fillBaseLeafBuf(buf []byte, leaf []fr.Element, salt []byte) []byte {
	if len(salt) > 0 {
		need := 1 + SaltSize + len(leaf)*fr.Bytes
		if cap(buf) < need {
			buf = make([]byte, need)
		} else {
			buf = buf[:need]
		}
		buf[0] = prefixSaltedLeaf
		copy(buf[1:1+SaltSize], salt)
		for i := range leaf {
			b := leaf[i].Bytes()
			copy(buf[1+SaltSize+i*fr.Bytes:1+SaltSize+(i+1)*fr.Bytes], b[:])
		}

		return buf
	}
	need := 1 + len(leaf)*fr.Bytes
	if cap(buf) < need {
		buf = make([]byte, need)
	} else {
		buf = buf[:need]
	}
	buf[0] = prefixLeaf
	for i := range leaf {
		b := leaf[i].Bytes()
		copy(buf[1+i*fr.Bytes:1+(i+1)*fr.Bytes], b[:])
	}

	return buf
}

func fillE4LeafBuf(buf []byte, leaf []e4.E4, salt []byte) []byte {
	if len(salt) > 0 {
		need := 1 + SaltSize + len(leaf)*e4.Bytes
		if cap(buf) < need {
			buf = make([]byte, need)
		} else {
			buf = buf[:need]
		}
		buf[0] = prefixSaltedLeaf
		copy(buf[1:1+SaltSize], salt)
		for i := range leaf {
			b := leaf[i].Bytes()
			copy(buf[1+SaltSize+i*e4.Bytes:1+SaltSize+(i+1)*e4.Bytes], b[:])
		}

		return buf
	}
	need := 1 + len(leaf)*e4.Bytes
	if cap(buf) < need {
		buf = make([]byte, need)
	} else {
		buf = buf[:need]
	}
	buf[0] = prefixLeaf
	for i := range leaf {
		b := leaf[i].Bytes()
		copy(buf[1+i*e4.Bytes:1+(i+1)*e4.Bytes], b[:])
	}

	return buf
}

func hashNodesRange(next, cur []Digest, start, end int) {
	i := start
	if fastsha256.HasAVX512() && end-i >= 16 {
		// Each internal node message is 65 bytes = 2 SHA-256 blocks (128 bytes padded).
		var msgs [16 * 128]byte
		for lane := range 16 {
			off := lane * 128
			msgs[off] = prefixNode
			msgs[off+65] = 0x80
			binary.BigEndian.PutUint64(msgs[off+120:off+128], 65*8)
		}
		var out [16]Digest
		for ; i+16 <= end; i += 16 {
			for lane := range 16 {
				off := lane * 128
				copy(msgs[off+1:off+33], cur[2*(i+lane)][:])
				copy(msgs[off+33:off+65], cur[2*(i+lane)+1][:])
			}
			fastsha256.Sum256Sixteen(&out, msgs[:], 128, 2)
			copy(next[i:i+16], out[:])
		}
	}
	var bufA, bufB [1 + 2*sha256.Size]byte
	bufA[0] = prefixNode
	bufB[0] = prefixNode
	for ; i+1 < end; i += 2 {
		copy(bufA[1:1+sha256.Size], cur[2*i][:])
		copy(bufA[1+sha256.Size:], cur[2*i+1][:])
		copy(bufB[1:1+sha256.Size], cur[2*i+2][:])
		copy(bufB[1+sha256.Size:], cur[2*i+3][:])
		next[i], next[i+1] = fastsha256.Sum256Pair(bufA[:], bufB[:])
	}
	if i < end {
		copy(bufA[1:1+sha256.Size], cur[2*i][:])
		copy(bufA[1+sha256.Size:], cur[2*i+1][:])
		next[i] = fastsha256.Sum256(bufA[:])
	}
}

func buildMerkleTree(leaves []Digest) *merkleTree {
	levels := [][]Digest{leaves}
	cur := leaves
	for len(cur) > 1 {
		next := make([]Digest, len(cur)/2)
		if len(next) >= 512 && par.Workers() > 1 {
			par.Range(len(next), 256, func(start, end int) {
				hashNodesRange(next, cur, start, end)
			})
		} else {
			hashNodesRange(next, cur, 0, len(next))
		}
		levels = append(levels, next)
		cur = next
	}

	return &merkleTree{levels: levels}
}

func (t *merkleTree) root() Digest {
	return t.levels[len(t.levels)-1][0]
}

// openOctopus produces the deduplicated Octopus batched Merkle co-path digests
// for query indices idxs (duplicates allowed).
func (t *merkleTree) openOctopus(idxs []int) []Digest {
	depth := len(t.levels) - 1
	if depth == 0 || len(idxs) == 0 {
		return nil
	}
	cur := dedupSorted(idxs)
	var copath []Digest
	for lvl := range depth {
		next := make([]int, 0, len(cur))
		for i := 0; i < len(cur); {
			node := cur[i]
			sib := node ^ 1
			if i+1 < len(cur) && cur[i+1] == sib {
				next = append(next, node>>1)
				i += 2
			} else {
				copath = append(copath, t.levels[lvl][sib])
				next = append(next, node>>1)
				i++
			}
		}
		cur = next
	}

	return copath
}

// RootCache caches verified upper-tree digests of a VerifyingKey's preprocessed
// Merkle root across Verify calls. Cache-invariant: verifyOctopus ALWAYS reads
// and byte-compares every expected wire co-path digest against cached nodes.
type RootCache struct {
	root   Digest
	leaves int
	mu     sync.RWMutex
	nodes  map[uint64]Digest // key: (uint64(lvl)<<32) | uint64(pos)
}

// NewRootCache creates an empty RootCache for a preprocessed Merkle tree.
func NewRootCache(root Digest, leaves int) *RootCache {
	return &RootCache{
		root:   root,
		leaves: leaves,
		nodes:  make(map[uint64]Digest),
	}
}

func cacheKey(lvl, pos int) uint64 {
	return (uint64(lvl) << 32) | uint64(pos) //nolint:gosec // bounded non-negative
}

// verifyOctopus verifies an Octopus batched Merkle multi-proof against root.
// leafDigests[i] corresponds to idxs[i] (if idxs contains duplicate positions,
// their leaf digests must match). When rc != nil, cached upper-tree nodes are
// byte-compared against wire co-path digests for strict cache-invariance.
func verifyOctopus(root Digest, depth int, idxs []int, leafDigests []Digest, copath []Digest, rc *RootCache) error {
	if rc != nil && rc.root != root {
		return ErrMerkle
	}
	if len(idxs) != len(leafDigests) || len(idxs) == 0 {
		return ErrMerkle
	}
	nLeaves := 1 << depth
	// Map unique sorted positions to their leaf digest; reject inconsistent duplicates.
	type posVal struct {
		pos int
		dig Digest
	}
	items := make([]posVal, len(idxs))
	for i, idx := range idxs {
		if idx < 0 || idx >= nLeaves {
			return ErrMerkle
		}
		items[i] = posVal{pos: idx, dig: leafDigests[i]}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].pos < items[j].pos })

	cur := items[:0]
	for _, it := range items {
		if len(cur) > 0 && cur[len(cur)-1].pos == it.pos {
			if cur[len(cur)-1].dig != it.dig {
				return ErrMerkle
			}

			continue
		}
		cur = append(cur, it)
	}

	cpIdx := 0
	var toCache []struct {
		lvl, pos int
		dig      Digest
	}
	for lvl := range depth {
		next := make([]posVal, 0, len(cur))
		for i := 0; i < len(cur); {
			node := cur[i]
			sibPos := node.pos ^ 1
			var left, right Digest
			if i+1 < len(cur) && cur[i+1].pos == sibPos {
				if node.pos < sibPos {
					left, right = node.dig, cur[i+1].dig
				} else {
					left, right = cur[i+1].dig, node.dig
				}
				i += 2
			} else {
				if cpIdx >= len(copath) {
					return ErrMerkle
				}
				sibDig := copath[cpIdx]
				cpIdx++
				// Cache-invariance: if rc already holds (lvl, sibPos), byte-compare!
				if rc != nil && lvl >= depth-12 {
					rc.mu.RLock()
					cached, ok := rc.nodes[cacheKey(lvl, sibPos)]
					rc.mu.RUnlock()
					if ok && cached != sibDig {
						return ErrMerkle
					}
					if !ok {
						toCache = append(toCache, struct {
							lvl, pos int
							dig      Digest
						}{lvl, sibPos, sibDig})
					}
				}
				if node.pos < sibPos {
					left, right = node.dig, sibDig
				} else {
					left, right = sibDig, node.dig
				}
				i++
			}
			parent := hashNode(left, right)
			next = append(next, posVal{pos: node.pos >> 1, dig: parent})
		}
		cur = next
	}
	if cpIdx != len(copath) || len(cur) != 1 || cur[0].dig != root {
		return ErrMerkle
	}
	if rc != nil && len(toCache) > 0 {
		rc.mu.Lock()
		for _, c := range toCache {
			rc.nodes[cacheKey(c.lvl, c.pos)] = c.dig
		}
		rc.mu.Unlock()
	}

	return nil
}

func dedupSorted(idxs []int) []int {
	cp := append([]int(nil), idxs...)
	sort.Ints(cp)
	out := cp[:0]
	for _, x := range cp {
		if len(out) == 0 || out[len(out)-1] != x {
			out = append(out, x)
		}
	}

	return out
}

func sampleSalts(nLeaves int) ([]byte, error) {
	total := nLeaves * SaltSize
	buf := make([]byte, total)
	if total <= 4096 {
		if _, err := rand.Read(buf); err != nil {
			clear(buf)

			return nil, errors.Wrap(err, "goldilocks/whir: salt sampling failed")
		}

		return buf, nil
	}
	var seed [32]byte
	defer clear(seed[:])
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, errors.Wrap(err, "goldilocks/whir: salt seed failed")
	}
	blk, err := aes.NewCipher(seed[:])
	if err != nil {
		return nil, errors.Wrap(err, "goldilocks/whir: salt cipher failed")
	}
	par.Range(nLeaves, max(256, nLeaves/max(1, par.Workers())), func(start, end int) {
		var iv [aes.BlockSize]byte
		binary.LittleEndian.PutUint64(iv[0:8], uint64(start)) //nolint:gosec // non-negative
		stream := cipher.NewCTR(blk, iv[:])
		dst := buf[start*SaltSize : end*SaltSize]
		stream.XORKeyStream(dst, dst)
	})

	return buf, nil
}
