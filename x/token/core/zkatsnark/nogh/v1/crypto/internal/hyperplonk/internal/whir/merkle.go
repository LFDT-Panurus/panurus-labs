/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"sync/atomic"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// bitRevIdx reverses the low width bits of v.
func bitRevIdx(v, width int) int {
	if width == 0 {
		return 0
	}

	return int(bits.Reverse(uint(v)) >> (bits.UintSize - width))
}

// bitRevSmall maps j ∈ [0, 2^k) to its k-bit reversal for k ≤ 4.
var bitRevSmall = [5][16]int{
	0: {0},
	1: {0, 1},
	2: {0, 2, 1, 3},
	3: {0, 4, 2, 6, 1, 5, 3, 7},
	4: {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15},
}

// Digest is a sha256 output.
type Digest = [sha256.Size]byte

// A leaf and an inner node are hashed with different prefixes, so a leaf can
// never be presented as an inner node (second-preimage resistance of the
// tree for a fixed depth and leaf size, which the verifier enforces).
//
// The prefixes also differ from the three the transcript uses (0x00, 0x01,
// 0x02), so that tree hashing, transcript absorption and challenge derivation
// are evaluations of the hash function on disjoint sets of inputs. BCS
// (ePrint 2016/116, §6) separates only the challenge oracle from the rest;
// this is stricter.
//
// A salted leaf is hashed together with a random 32-byte salt, under its own
// prefix. The hash of an unopened leaf then reveals nothing about its
// content; this is how BCS makes the Merkle commitment hiding (ePrint
// 2016/116, §7.4).
const (
	prefixLeaf       = 0x10
	prefixNode       = 0x11
	prefixSaltedLeaf = 0x12
)

// SaltSize is the length of a leaf salt in bytes.
const SaltSize = 32

// putStdElement writes a canonical standard-form (non-Montgomery) field element
// as 32 big-endian bytes into dst without invoking FromMont.
func putStdElement(dst []byte, e *fr.Element) {
	_ = dst[31]
	binary.BigEndian.PutUint64(dst[0:8], e[3])
	binary.BigEndian.PutUint64(dst[8:16], e[2])
	binary.BigEndian.PutUint64(dst[16:24], e[1])
	binary.BigEndian.PutUint64(dst[24:32], e[0])
}

func hashLeafBuf(buf []byte, vals []fr.Element, salt []byte, stdForm bool) Digest {
	need := 1 + len(salt) + len(vals)*fr.Bytes
	if need <= cap(buf) {
		b := buf[:need]
		off := 1
		if salt == nil {
			b[0] = prefixLeaf
		} else {
			b[0] = prefixSaltedLeaf
			off += copy(b[1:], salt)
		}
		if stdForm {
			for i := range vals {
				putStdElement(b[off:off+fr.Bytes], &vals[i])
				off += fr.Bytes
			}
		} else {
			for i := range vals {
				fr.BigEndian.PutElement((*[fr.Bytes]byte)(b[off:off+fr.Bytes]), vals[i])
				off += fr.Bytes
			}
		}

		return sha256.Sum256(b)
	}

	if stdForm {
		h := sha256.New()
		if salt == nil {
			h.Write([]byte{prefixLeaf})
		} else {
			h.Write([]byte{prefixSaltedLeaf})
			h.Write(salt)
		}
		var eb [fr.Bytes]byte
		for i := range vals {
			putStdElement(eb[:], &vals[i])
			h.Write(eb[:])
		}
		var d Digest
		h.Sum(d[:0])

		return d
	}

	return hashLeaf(vals, salt)
}

// maxStackLeafBuf covers up to 64 field elements + prefix + 32-byte salt
// (HyperPlonk leaves hold at most 3*16 = 48 elements).
const maxStackLeafBuf = 1 + SaltSize + 64*fr.Bytes

func hashLeaf(vals []fr.Element, salt []byte) Digest {
	need := 1 + len(salt) + len(vals)*fr.Bytes
	if need <= maxStackLeafBuf {
		var buf [maxStackLeafBuf]byte
		off := 1
		if salt == nil {
			buf[0] = prefixLeaf
		} else {
			buf[0] = prefixSaltedLeaf
			off += copy(buf[1:], salt)
		}
		for i := range vals {
			b := vals[i].Bytes()
			copy(buf[off:off+fr.Bytes], b[:])
			off += fr.Bytes
		}

		return sha256.Sum256(buf[:off])
	}
	h := sha256.New()
	if salt == nil {
		h.Write([]byte{prefixLeaf})
	} else {
		h.Write([]byte{prefixSaltedLeaf})
		h.Write(salt)
	}
	for i := range vals {
		b := vals[i].Bytes()
		h.Write(b[:])
	}
	var d Digest
	h.Sum(d[:0])

	return d
}

func hashNode(l, r *Digest) Digest {
	var buf [1 + 2*sha256.Size]byte
	buf[0] = prefixNode
	copy(buf[1:1+sha256.Size], l[:])
	copy(buf[1+sha256.Size:], r[:])

	return sha256.Sum256(buf[:])
}

// merkleTree stores all levels; levels[0] are the leaf hashes.
// slab holds the backing memory for all levels when allocated contiguously.
type merkleTree struct {
	levels [][]Digest
	slab   []Digest
}

// packStdLeaf16 writes the 16 bit-reversed standard-form field elements of a
// k=4 leaf in natural order into dst (length >= 512).
//
//lint:ignore U1000 pure-Go reference used on non-arm64, purego builds, and tests
func packStdLeaf16(dst []byte, c []fr.Element) {
	_ = dst[16*fr.Bytes-1]
	_ = c[15]
	putStdElement(dst[0*fr.Bytes:1*fr.Bytes], &c[0])
	putStdElement(dst[1*fr.Bytes:2*fr.Bytes], &c[8])
	putStdElement(dst[2*fr.Bytes:3*fr.Bytes], &c[4])
	putStdElement(dst[3*fr.Bytes:4*fr.Bytes], &c[12])
	putStdElement(dst[4*fr.Bytes:5*fr.Bytes], &c[2])
	putStdElement(dst[5*fr.Bytes:6*fr.Bytes], &c[10])
	putStdElement(dst[6*fr.Bytes:7*fr.Bytes], &c[6])
	putStdElement(dst[7*fr.Bytes:8*fr.Bytes], &c[14])
	putStdElement(dst[8*fr.Bytes:9*fr.Bytes], &c[1])
	putStdElement(dst[9*fr.Bytes:10*fr.Bytes], &c[9])
	putStdElement(dst[10*fr.Bytes:11*fr.Bytes], &c[5])
	putStdElement(dst[11*fr.Bytes:12*fr.Bytes], &c[13])
	putStdElement(dst[12*fr.Bytes:13*fr.Bytes], &c[3])
	putStdElement(dst[13*fr.Bytes:14*fr.Bytes], &c[11])
	putStdElement(dst[14*fr.Bytes:15*fr.Bytes], &c[7])
	putStdElement(dst[15*fr.Bytes:16*fr.Bytes], &c[15])
}

// hashBitRevBlock hashes the contiguous bit-reversed codeword slice for leaves
// leafRev ∈ [startLeafRev, endLeafRev) into level[bitRevIdx(leafRev, logNb)].
// saltBuf, if non-nil, holds SaltSize bytes per leaf in natural leaf order.
func hashBitRevBlock(level []Digest, cw []fr.Element, k, logNb, startLeafRev, endLeafRev int, saltBuf []byte, stdForm bool) {
	stride := 1 << k
	// Fast path for the common case: k == 4 (16 elements per leaf) in standard form.
	if stdForm && k == 4 {
		hasSalt := saltBuf != nil
		dataOff := 1
		prefix := byte(prefixLeaf)
		if hasSalt {
			prefix = prefixSaltedLeaf
			dataOff = 1 + SaltSize
		}
		totalLen := dataOff + 16*fr.Bytes // 513 or 545 bytes -> 9 SHA-256 blocks (576 bytes)
		if hasHWSHA256 {
			var bufA, bufB [9 * 64]byte
			bufA[0] = prefix
			bufB[0] = prefix
			bufA[totalLen] = 0x80
			bufB[totalLen] = 0x80
			binary.BigEndian.PutUint64(bufA[9*64-8:], uint64(totalLen)*8)
			binary.BigEndian.PutUint64(bufB[9*64-8:], uint64(totalLen)*8)
			dstA := bufA[dataOff:totalLen]
			dstB := bufB[dataOff:totalLen]
			leafRev := startLeafRev
			for ; leafRev+1 < endLeafRev; leafRev += 2 {
				i0 := bitRevIdx(leafRev, logNb)
				i1 := bitRevIdx(leafRev+1, logNb)
				if hasSalt {
					copy(bufA[1:1+SaltSize], saltBuf[i0*SaltSize:(i0+1)*SaltSize])
					copy(bufB[1:1+SaltSize], saltBuf[i1*SaltSize:(i1+1)*SaltSize])
				}
				packStdLeaf16Fast(dstA, cw[leafRev<<4:(leafRev<<4)+16])
				packStdLeaf16Fast(dstB, cw[(leafRev+1)<<4:((leafRev+1)<<4)+16])
				sha256TwoPadded(&level[i0], &level[i1], bufA[:], bufB[:], 9)
			}
			if leafRev < endLeafRev {
				i := bitRevIdx(leafRev, logNb)
				if hasSalt {
					copy(bufA[1:1+SaltSize], saltBuf[i*SaltSize:(i+1)*SaltSize])
				}
				packStdLeaf16Fast(dstA, cw[leafRev<<4:(leafRev<<4)+16])
				level[i] = sha256.Sum256(bufA[:totalLen])
			}

			return
		}
		var buf [maxStackLeafBuf]byte
		buf[0] = prefix
		dst := buf[dataOff:totalLen]
		for leafRev := startLeafRev; leafRev < endLeafRev; leafRev++ {
			i := bitRevIdx(leafRev, logNb)
			if hasSalt {
				copy(buf[1:1+SaltSize], saltBuf[i*SaltSize:(i+1)*SaltSize])
			}
			packStdLeaf16Fast(dst, cw[leafRev<<4:(leafRev<<4)+16])
			level[i] = sha256.Sum256(buf[:totalLen])
		}

		return
	}
	var buf [maxStackLeafBuf]byte
	var revK []int
	if k <= 4 {
		revK = bitRevSmall[k][:stride]
	}
	for leafRev := startLeafRev; leafRev < endLeafRev; leafRev++ {
		i := bitRevIdx(leafRev, logNb)
		var salt []byte
		if saltBuf != nil {
			salt = saltBuf[i*SaltSize : (i+1)*SaltSize]
		}
		need := 1 + len(salt) + stride*fr.Bytes
		base := leafRev << k
		if need <= len(buf) {
			off := 1
			if salt == nil {
				buf[0] = prefixLeaf
			} else {
				buf[0] = prefixSaltedLeaf
				off += copy(buf[1:], salt)
			}
			if stdForm {
				if revK != nil {
					for _, rj := range revK {
						putStdElement(buf[off:off+fr.Bytes], &cw[base+rj])
						off += fr.Bytes
					}
				} else {
					for j := range stride {
						putStdElement(buf[off:off+fr.Bytes], &cw[base+bitRevIdx(j, k)])
						off += fr.Bytes
					}
				}
			} else if revK != nil {
				for _, rj := range revK {
					fr.BigEndian.PutElement((*[fr.Bytes]byte)(buf[off:off+fr.Bytes]), cw[base+rj])
					off += fr.Bytes
				}
			} else {
				for j := range stride {
					fr.BigEndian.PutElement((*[fr.Bytes]byte)(buf[off:off+fr.Bytes]), cw[base+bitRevIdx(j, k)])
					off += fr.Bytes
				}
			}
			level[i] = sha256.Sum256(buf[:off])
		} else {
			h := sha256.New()
			if salt == nil {
				h.Write([]byte{prefixLeaf})
			} else {
				h.Write([]byte{prefixSaltedLeaf})
				h.Write(salt)
			}
			var eb [fr.Bytes]byte
			for j := range stride {
				if stdForm {
					putStdElement(eb[:], &cw[base+bitRevIdx(j, k)])
				} else {
					eb = cw[base+bitRevIdx(j, k)].Bytes()
				}
				h.Write(eb[:])
			}
			h.Sum(level[i][:0])
		}
	}
}

// newMerkleTreeFromBitRevCodewords builds a Merkle tree directly from
// bit-reversed codewords. For natural leaf i, its 2^k elements in each codeword
// are contiguous at cw[(bitRevIdx(i, logNb)<<k) + bitRevIdx(j, k)].
func newMerkleTreeFromBitRevCodewords(codewords [][]fr.Element, k int, saltBuf []byte, stdForm bool) *merkleTree {
	nb := len(codewords[0]) >> k
	logNb := bits.TrailingZeros(uint(nb))
	stride := 1 << k
	leafElems := len(codewords) * stride
	slab := make([]Digest, 2*nb-1)
	level := slab[:nb:nb]
	if len(codewords) == 1 {
		cw := codewords[0]
		if nb < 512 || par.Workers() <= 1 {
			hashBitRevBlock(level, cw, k, logNb, 0, nb, saltBuf, stdForm)
		} else {
			par.Range(nb, 256, func(start, end int) {
				hashBitRevBlock(level, cw, k, logNb, start, end, saltBuf, stdForm)
			})
		}

		return buildMerkleLevelsFromSlab(slab, nb)
	}
	var revK []int
	if k <= 4 {
		revK = bitRevSmall[k][:stride]
	}
	par.Range(nb, 256, func(start, end int) {
		var buf [maxStackLeafBuf]byte
		for leafRev := start; leafRev < end; leafRev++ {
			i := bitRevIdx(leafRev, logNb)
			var salt []byte
			if saltBuf != nil {
				salt = saltBuf[i*SaltSize : (i+1)*SaltSize]
			}
			need := 1 + len(salt) + leafElems*fr.Bytes
			base := leafRev << k
			if need <= len(buf) {
				off := 1
				if salt == nil {
					buf[0] = prefixLeaf
				} else {
					buf[0] = prefixSaltedLeaf
					off += copy(buf[1:], salt)
				}
				for _, cw := range codewords {
					if stdForm {
						if revK != nil {
							for _, rj := range revK {
								putStdElement(buf[off:off+fr.Bytes], &cw[base+rj])
								off += fr.Bytes
							}
						} else {
							for j := range stride {
								putStdElement(buf[off:off+fr.Bytes], &cw[base+bitRevIdx(j, k)])
								off += fr.Bytes
							}
						}
					} else if revK != nil {
						for _, rj := range revK {
							fr.BigEndian.PutElement((*[fr.Bytes]byte)(buf[off:off+fr.Bytes]), cw[base+rj])
							off += fr.Bytes
						}
					} else {
						for j := range stride {
							fr.BigEndian.PutElement((*[fr.Bytes]byte)(buf[off:off+fr.Bytes]), cw[base+bitRevIdx(j, k)])
							off += fr.Bytes
						}
					}
				}
				level[i] = sha256.Sum256(buf[:off])
			} else {
				h := sha256.New()
				if salt == nil {
					h.Write([]byte{prefixLeaf})
				} else {
					h.Write([]byte{prefixSaltedLeaf})
					h.Write(salt)
				}
				var eb [fr.Bytes]byte
				for _, cw := range codewords {
					for j := range stride {
						if stdForm {
							putStdElement(eb[:], &cw[base+bitRevIdx(j, k)])
						} else {
							eb = cw[base+bitRevIdx(j, k)].Bytes()
						}
						h.Write(eb[:])
					}
				}
				h.Sum(level[i][:0])
			}
		}
	})

	return buildMerkleLevelsFromSlab(slab, nb)
}

// newMerkleTree builds a tree over a power-of-two number of leaves.
//
//lint:ignore U1000 used by tests
func newMerkleTree(leaves [][]fr.Element, salts [][]byte) *merkleTree {
	level := make([]Digest, len(leaves))
	par.Range(len(leaves), 256, func(start, end int) {
		var buf [maxStackLeafBuf]byte
		for i := start; i < end; i++ {
			var salt []byte
			if salts != nil {
				salt = salts[i]
			}
			level[i] = hashLeafBuf(buf[:], leaves[i], salt, false)
		}
	})

	return buildMerkleLevels(level)
}

//lint:ignore U1000 used by tests
func buildMerkleLevels(level []Digest) *merkleTree {
	nb := len(level)
	slab := make([]Digest, 2*nb-1)
	copy(slab[:nb], level)

	return buildMerkleLevelsFromSlab(slab, nb)
}

func hashNodeRange(next, cur []Digest, start, end int) {
	if hasHWSHA256 && end-start >= 2 {
		var bufA, bufB [2 * 64]byte
		bufA[0] = prefixNode
		bufB[0] = prefixNode
		bufA[1+2*sha256.Size] = 0x80
		bufB[1+2*sha256.Size] = 0x80
		binary.BigEndian.PutUint64(bufA[2*64-8:], uint64(1+2*sha256.Size)*8)
		binary.BigEndian.PutUint64(bufB[2*64-8:], uint64(1+2*sha256.Size)*8)
		i := start
		for ; i+1 < end; i += 2 {
			copy(bufA[1:1+sha256.Size], cur[2*i][:])
			copy(bufA[1+sha256.Size:1+2*sha256.Size], cur[2*i+1][:])
			copy(bufB[1:1+sha256.Size], cur[2*i+2][:])
			copy(bufB[1+sha256.Size:1+2*sha256.Size], cur[2*i+3][:])
			sha256TwoPadded(&next[i], &next[i+1], bufA[:], bufB[:], 2)
		}
		if i < end {
			next[i] = hashNode(&cur[2*i], &cur[2*i+1])
		}

		return
	}
	for i := start; i < end; i++ {
		next[i] = hashNode(&cur[2*i], &cur[2*i+1])
	}
}

func buildMerkleLevelsFromSlab(slab []Digest, nb int) *merkleTree {
	depth := bits.TrailingZeros(uint(nb)) + 1
	levels := make([][]Digest, depth)
	off := 0
	for l := range depth {
		sz := nb >> l
		levels[l] = slab[off : off+sz : off+sz]
		off += sz
	}
	if nb >= 4096 && par.Workers() > 1 {
		topLvl := 4
		if nb >= 16384 {
			topLvl = 6
		}
		nbSub := 1 << topLvl
		subDepth := depth - 1 - topLvl // levels per subtree
		par.Range(nbSub, 1, func(start, end int) {
			for s := start; s < end; s++ {
				for l := range subDepth {
					nextLen := (nb >> (l + 1)) >> topLvl
					base := s * nextLen
					hashNodeRange(levels[l+1], levels[l], base, base+nextLen)
				}
			}
		})
		for l := subDepth; l < depth-1; l++ {
			hashNodeRange(levels[l+1], levels[l], 0, len(levels[l+1]))
		}

		return &merkleTree{levels: levels, slab: slab}
	}
	for l := range depth - 1 {
		hashNodeRange(levels[l+1], levels[l], 0, len(levels[l+1]))
	}

	return &merkleTree{levels: levels, slab: slab}
}

func (t *merkleTree) root() Digest { return t.levels[len(t.levels)-1][0] }

// path returns the sibling hashes from leaf idx up to the root.
//
//lint:ignore U1000 used by tests
func (t *merkleTree) path(idx int) []Digest {
	p := make([]Digest, 0, len(t.levels)-1)
	for _, level := range t.levels[:len(t.levels)-1] {
		p = append(p, level[idx^1])
		idx >>= 1
	}

	return p
}

// merkleCacheSize is the number of heap-indexed entries cached per Merkle tree
// during a single round's query verification. Heap index 1 is the root, and
// indices 2..511 cover the top 8 levels below the root (all nodes at depth
// 1..8 from the root). Caching verified nodes and their siblings eliminates
// redundant SHA-256 recomputation across queries while still checking every
// sibling digest in every queried path against the unique verified sibling.
const merkleCacheSize = 512

type merkleCache struct {
	nodes [merkleCacheSize]Digest
	valid [merkleCacheSize / 64]uint64
}

func (c *merkleCache) reset() {
	clear(c.valid[:])
}

func (c *merkleCache) has(heapIdx int) bool {
	return c.valid[heapIdx>>6]&(1<<uint(heapIdx&63)) != 0
}

func (c *merkleCache) set(heapIdx int, d Digest) {
	c.nodes[heapIdx] = d
	c.valid[heapIdx>>6] |= 1 << uint(heapIdx&63)
}

// verifyPath checks that leaf sits at position idx of a tree with nbLeaves
// leaves and the given root.
//
//lint:ignore U1000 used by tests
func verifyPath(root Digest, nbLeaves, idx int, leaf []fr.Element, salt []byte, path []Digest) bool {
	var buf [maxStackLeafBuf]byte

	return verifyPathWithCache(nil, buf[:], root, nbLeaves, idx, leaf, salt, path, false)
}

// verifyPathWithCache is verifyPath reusing scratch buffer buf and caching
// verified upper-tree nodes in cache (when non-nil). Every sibling in path is
// still checked: hashed below the first cached node, and compared byte-for-byte
// against the verified sibling digest above it.
func verifyPathWithCache(cache *merkleCache, buf []byte, root Digest, nbLeaves, idx int, leaf []fr.Element, salt []byte, path []Digest, stdForm bool) bool {
	if nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return false
	}
	depth := bits.TrailingZeros(uint(nbLeaves))
	if len(path) != depth || idx < 0 || idx >= nbLeaves {
		return false
	}
	cur := hashLeafBuf(buf, leaf, salt, stdForm)
	if cache == nil {
		for i := range path {
			if idx&1 == 0 {
				cur = hashNode(&cur, &path[i])
			} else {
				cur = hashNode(&path[i], &cur)
			}
			idx >>= 1
		}

		return cur == root
	}

	type pendingEntry struct {
		heapIdx int
		lvl     int
		cur     Digest
	}
	var pending [9]pendingEntry
	nPending := 0

	pos := idx
	for lvl := range depth {
		shift := depth - lvl
		if shift < 9 { // (1 << shift) + pos < 512
			heapIdx := (1 << shift) + pos
			if cache.has(heapIdx) {
				if cur != cache.nodes[heapIdx] {
					return false
				}
				// Verify every remaining sibling in path against the cached verified tree.
				for h, rem := heapIdx, lvl; h > 1; h, rem = h>>1, rem+1 {
					if path[rem] != cache.nodes[h^1] {
						return false
					}
				}
				// Commit newly verified lower nodes to cache.
				for i := range nPending {
					e := &pending[i]
					cache.set(e.heapIdx, e.cur)
					cache.set(e.heapIdx^1, path[e.lvl])
				}

				return true
			}
			pending[nPending] = pendingEntry{heapIdx: heapIdx, lvl: lvl, cur: cur}
			nPending++
		}
		if pos&1 == 0 {
			cur = hashNode(&cur, &path[lvl])
		} else {
			cur = hashNode(&path[lvl], &cur)
		}
		pos >>= 1
	}
	if cur != root {
		return false
	}
	for i := range nPending {
		e := &pending[i]
		cache.set(e.heapIdx, e.cur)
		cache.set(e.heapIdx^1, path[e.lvl])
	}

	return true
}

// maxRootCacheShift caps the depth of a per-VerifyingKey RootCache so its
// memory footprint never exceeds 2^15 * 36 bytes (~1.18 MB) per key.
const (
	maxRootCacheShift = 15
	maxRootCacheNodes = 1 << maxRootCacheShift
)

// RootCache is a concurrency-safe, lock-free cache of cryptographically
// verified Merkle tree nodes for a fixed root digest (e.g., a preprocessed
// VerifyingKey.Root). A node is only cached after a full path from it to root
// has been verified; every lookup verifies both the leaf hash and every
// sibling digest along the path up to the root.
type RootCache struct {
	root     Digest
	nbLeaves int
	maxShift int
	state    []atomic.Uint32 // 0 = empty, 1 = writing, 2 = ready
	nodes    []Digest
}

// NewRootCache allocates a verified Merkle node cache for root over a tree
// with nbLeaves leaves (a power of two).
func NewRootCache(root Digest, nbLeaves int) *RootCache {
	n := max(min(2*nbLeaves, maxRootCacheNodes), 2)
	rc := &RootCache{
		root:     root,
		nbLeaves: nbLeaves,
		maxShift: bits.TrailingZeros(uint(n)),
		state:    make([]atomic.Uint32, n),
		nodes:    make([]Digest, n),
	}
	rc.nodes[1] = root
	rc.state[1].Store(2)

	return rc
}

// Root returns the Merkle root this cache is bound to.
func (rc *RootCache) Root() Digest { return rc.root }

func (rc *RootCache) set(heapIdx int, d Digest) {
	if heapIdx <= 1 || heapIdx >= len(rc.state) {
		return
	}
	if rc.state[heapIdx].CompareAndSwap(0, 1) {
		rc.nodes[heapIdx] = d
		rc.state[heapIdx].Store(2)
	}
}

func verifyPathWithRootCache(rc *RootCache, fallback *merkleCache, buf []byte, root Digest, nbLeaves, idx int, leaf []fr.Element, salt []byte, path []Digest, stdForm bool) bool {
	if rc == nil || rc.root != root || rc.nbLeaves != nbLeaves {
		return verifyPathWithCache(fallback, buf, root, nbLeaves, idx, leaf, salt, path, stdForm)
	}
	if nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return false
	}
	depth := bits.TrailingZeros(uint(nbLeaves))
	if len(path) != depth || idx < 0 || idx >= nbLeaves {
		return false
	}
	cur := hashLeafBuf(buf, leaf, salt, stdForm)

	type pendingEntry struct {
		heapIdx int
		lvl     int
		cur     Digest
	}
	var pending [maxRootCacheShift]pendingEntry
	nPending := 0

	pos := idx
	for lvl := range depth {
		shift := depth - lvl
		if shift < rc.maxShift {
			heapIdx := (1 << shift) + pos
			if rc.state[heapIdx].Load() == 2 {
				if cur != rc.nodes[heapIdx] {
					return false
				}
				allMatched := true
				for h, rem := heapIdx, lvl; h > 1; h, rem = h>>1, rem+1 {
					if rc.state[h^1].Load() != 2 || path[rem] != rc.nodes[h^1] {
						allMatched = false

						break
					}
				}
				if allMatched {
					for i := nPending - 1; i >= 0; i-- {
						e := &pending[i]
						rc.set(e.heapIdx^1, path[e.lvl])
						rc.set(e.heapIdx, e.cur)
					}

					return true
				}
			}
			pending[nPending] = pendingEntry{heapIdx: heapIdx, lvl: lvl, cur: cur}
			nPending++
		}
		if pos&1 == 0 {
			cur = hashNode(&cur, &path[lvl])
		} else {
			cur = hashNode(&path[lvl], &cur)
		}
		pos >>= 1
	}
	if cur != root {
		return false
	}
	for i := nPending - 1; i >= 0; i-- {
		e := &pending[i]
		rc.set(e.heapIdx^1, path[e.lvl])
		rc.set(e.heapIdx, e.cur)
	}

	return true
}
