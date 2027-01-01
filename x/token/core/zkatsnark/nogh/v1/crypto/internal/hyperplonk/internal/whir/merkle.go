/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"slices"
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

func hashLeafBuf(buf []byte, vals []fr.Element, rawLeaf, salt []byte, stdForm bool) Digest {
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
		if len(rawLeaf) == len(vals)*fr.Bytes {
			copy(b[off:], rawLeaf)
		} else if stdForm {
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

	if len(rawLeaf) == len(vals)*fr.Bytes {
		h := sha256.New()
		if salt == nil {
			h.Write([]byte{prefixLeaf})
		} else {
			h.Write([]byte{prefixSaltedLeaf})
			h.Write(salt)
		}
		h.Write(rawLeaf)
		var d Digest
		h.Sum(d[:0])

		return d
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
const (
	maxStackLeafBuf  = 1 + SaltSize + 64*fr.Bytes
	maxPaddedLeafBuf = ((maxStackLeafBuf + 72) / 64) * 64
)

var batchVerifySHA256 atomic.Bool

func init() {
	batchVerifySHA256.Store(hasFastSHA256())
}

// SetBatchVerifySHA256 enables or disables 2-way hardware SHA-256 batching
// during Merkle query verification. It defaults to true when hardware SHA-256
// is available.
func SetBatchVerifySHA256(enabled bool) {
	batchVerifySHA256.Store(enabled)
}

// BatchVerifySHA256 reports whether 2-way hardware SHA-256 batching is enabled
// for Merkle query verification.
func BatchVerifySHA256() bool {
	return batchVerifySHA256.Load()
}

func fillLeafPadded(buf []byte, vals []fr.Element, rawLeaf, salt []byte, stdForm bool) (int, bool) {
	totalLen := 1 + len(salt) + len(vals)*fr.Bytes
	nBlocks := (totalLen + 72) / 64
	paddedLen := nBlocks * 64
	if paddedLen > len(buf) {
		return 0, false
	}
	off := 1
	if salt == nil {
		buf[0] = prefixLeaf
	} else {
		buf[0] = prefixSaltedLeaf
		off += copy(buf[1:], salt)
	}
	if len(rawLeaf) == len(vals)*fr.Bytes {
		copy(buf[off:], rawLeaf)
	} else if stdForm {
		for i := range vals {
			putStdElement(buf[off:off+fr.Bytes], &vals[i])
			off += fr.Bytes
		}
	} else {
		for i := range vals {
			fr.BigEndian.PutElement((*[fr.Bytes]byte)(buf[off:off+fr.Bytes]), vals[i])
			off += fr.Bytes
		}
	}
	buf[totalLen] = 0x80
	clear(buf[totalLen+1 : paddedLen-8])
	binary.BigEndian.PutUint64(buf[paddedLen-8:paddedLen], uint64(totalLen)*8)

	return nBlocks, true
}

func hashLeafPairBuf(
	bufA, bufB []byte,
	valsA []fr.Element, rawA, saltA []byte, stdA bool,
	valsB []fr.Element, rawB, saltB []byte, stdB bool,
) (Digest, Digest) {
	if hasHWSHA256 {
		nBlocksA, okA := fillLeafPadded(bufA, valsA, rawA, saltA, stdA)
		if okA {
			nBlocksB, okB := fillLeafPadded(bufB, valsB, rawB, saltB, stdB)
			if okB && nBlocksA == nBlocksB {
				var dA, dB Digest
				sha256TwoPadded(&dA, &dB, bufA, bufB, nBlocksA)

				return dA, dB
			}
		}
	}

	return hashLeafBuf(bufA, valsA, rawA, saltA, stdA), hashLeafBuf(bufB, valsB, rawB, saltB, stdB)
}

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
	hashBitRevBlockWithSaltOrder(level, cw, k, logNb, startLeafRev, endLeafRev, saltBuf, stdForm, false)
}

// hashBitRevBlockWithSaltOrder is hashBitRevBlock where saltBitRev=true means
// saltBuf is indexed sequentially by leafRev (bit-reversed leaf order) instead
// of natural leaf order, eliminating L2/L3 cache misses on salt reads.
func hashBitRevBlockWithSaltOrder(level []Digest, cw []fr.Element, k, logNb, startLeafRev, endLeafRev int, saltBuf []byte, stdForm, saltBitRev bool) {
	stride := 1 << k
	// Fast path for the common case: k == 4 (16 elements per leaf) in standard form.
	if stdForm && k == 4 {
		hasSalt := saltBuf != nil
		if (!hasSalt || saltBitRev) && hashBitRevLeaves16Fast(level, cw, saltBuf, logNb, startLeafRev, endLeafRev) {
			return
		}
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
					s0, s1 := i0, i1
					if saltBitRev {
						s0, s1 = leafRev, leafRev+1
					}
					copy(bufA[1:1+SaltSize], saltBuf[s0*SaltSize:(s0+1)*SaltSize])
					copy(bufB[1:1+SaltSize], saltBuf[s1*SaltSize:(s1+1)*SaltSize])
				}
				packStdLeaf16Fast(dstA, cw[leafRev<<4:(leafRev<<4)+16])
				packStdLeaf16Fast(dstB, cw[(leafRev+1)<<4:((leafRev+1)<<4)+16])
				sha256TwoPadded(&level[i0], &level[i1], bufA[:], bufB[:], 9)
			}
			if leafRev < endLeafRev {
				i := bitRevIdx(leafRev, logNb)
				if hasSalt {
					s := i
					if saltBitRev {
						s = leafRev
					}
					copy(bufA[1:1+SaltSize], saltBuf[s*SaltSize:(s+1)*SaltSize])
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
				s := i
				if saltBitRev {
					s = leafRev
				}
				copy(buf[1:1+SaltSize], saltBuf[s*SaltSize:(s+1)*SaltSize])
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
			s := i
			if saltBitRev {
				s = leafRev
			}
			salt = saltBuf[s*SaltSize : (s+1)*SaltSize]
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
			level[i] = hashLeafBuf(buf[:], leaves[i], nil, salt, false)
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
	start = hashNodeRange16Fast(next, cur, start, end)
	if start >= end {
		return
	}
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

// wrapPrebuiltMerkleSlab builds a merkleTree view over a slab whose leaf and
// internal levels have already been populated (e.g., on GPU).
func wrapPrebuiltMerkleSlab(slab []Digest, nb int) *merkleTree {
	depth := bits.TrailingZeros(uint(nb)) + 1
	levels := make([][]Digest, depth)
	off := 0
	for l := range depth {
		sz := nb >> l
		levels[l] = slab[off : off+sz : off+sz]
		off += sz
	}

	return &merkleTree{levels: levels, slab: slab}
}

func buildMerkleLevelsFromSlab(slab []Digest, nb int) *merkleTree {
	return buildMerkleLevelsFromSlabMode(slab, nb, false)
}

func buildMerkleLevelsFromSlabMode(slab []Digest, nb int, serial bool) *merkleTree {
	depth := bits.TrailingZeros(uint(nb)) + 1
	levels := make([][]Digest, depth)
	off := 0
	for l := range depth {
		sz := nb >> l
		levels[l] = slab[off : off+sz : off+sz]
		off += sz
	}
	if !serial && nb >= 4096 && par.Workers() > 1 {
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

// octopusPath appends the canonical Octopus batched Merkle co-path for the
// sorted, strictly ascending unique leaf indices sortedUniqIdx into dst and
// returns the extended slice. posBuf is a scratch buffer of length >=
// len(sortedUniqIdx).
//
// At each level lvl = 0..depth-1, active node positions are kept sorted and
// deduplicated; for each active position pos whose sibling pos^1 is not in the
// active set, t.levels[lvl][pos^1] is emitted in ascending pos order.
func (t *merkleTree) octopusPath(dst []Digest, posBuf []int, sortedUniqIdx []int) []Digest {
	depth := len(t.levels) - 1
	if depth <= 0 || len(sortedUniqIdx) == 0 {
		return dst
	}
	cur := posBuf[:len(sortedUniqIdx)]
	copy(cur, sortedUniqIdx)
	for lvl := range depth {
		level := t.levels[lvl]
		nNext := 0
		for i := 0; i < len(cur); {
			pos := cur[i]
			if pos&1 == 0 {
				if i+1 < len(cur) && cur[i+1] == pos+1 {
					cur[nNext] = pos >> 1
					nNext++
					i += 2

					continue
				}
				dst = append(dst, level[pos^1])
				cur[nNext] = pos >> 1
				nNext++
				i++
			} else {
				dst = append(dst, level[pos^1])
				cur[nNext] = pos >> 1
				nNext++
				i++
			}
		}
		cur = cur[:nNext]
	}

	return dst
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

	return verifyPathWithCache(nil, buf[:], root, nbLeaves, idx, leaf, nil, salt, path, false)
}

// verifyPathWithCache is verifyPath reusing scratch buffer buf and caching
// verified upper-tree nodes in cache (when non-nil). Every sibling in path is
// still checked: hashed below the first cached node, and compared byte-for-byte
// against the verified sibling digest above it.
func verifyPathWithCache(cache *merkleCache, buf []byte, root Digest, nbLeaves, idx int, leaf []fr.Element, rawLeaf, salt []byte, path []Digest, stdForm bool) bool {
	if nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return false
	}
	depth := bits.TrailingZeros(uint(nbLeaves))
	if len(path) != depth || idx < 0 || idx >= nbLeaves {
		return false
	}
	cur := hashLeafBuf(buf, leaf, rawLeaf, salt, stdForm)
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

func verifyPathWithRootCache(rc *RootCache, fallback *merkleCache, buf []byte, root Digest, nbLeaves, idx int, leaf []fr.Element, rawLeaf, salt []byte, path []Digest, stdForm bool) bool {
	if rc == nil || rc.root != root || rc.nbLeaves != nbLeaves {
		return verifyPathWithCache(fallback, buf, root, nbLeaves, idx, leaf, rawLeaf, salt, path, stdForm)
	}
	if nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return false
	}
	depth := bits.TrailingZeros(uint(nbLeaves))
	if len(path) != depth || idx < 0 || idx >= nbLeaves {
		return false
	}
	cur := hashLeafBuf(buf, leaf, rawLeaf, salt, stdForm)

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

// verifyPathPairWithCache verifies two Merkle paths of the same tree depth
// together, batching leaf and internal-node SHA-256 compressions via 2-way
// hardware SHA-256 while preserving exact merkleCache and root semantics.
// cacheA and cacheB may alias the same merkleCache (for two queries on one
// tree) or refer to distinct caches (e.g., W and M in Round 0).
func verifyPathPairWithCache(
	cacheA, cacheB *merkleCache,
	bufA, bufB []byte,
	rootA, rootB Digest,
	nbLeaves, idxA, idxB int,
	leafA, leafB []fr.Element,
	rawA, rawB []byte,
	saltA, saltB []byte,
	pathA, pathB []Digest,
	stdA, stdB bool,
) bool {
	if nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return false
	}
	depth := bits.TrailingZeros(uint(nbLeaves))
	if len(pathA) != depth || len(pathB) != depth ||
		idxA < 0 || idxA >= nbLeaves || idxB < 0 || idxB >= nbLeaves {
		return false
	}
	curA, curB := hashLeafPairBuf(bufA, bufB, leafA, rawA, saltA, stdA, leafB, rawB, saltB, stdB)

	type pendingEntry struct {
		heapIdx int
		lvl     int
		cur     Digest
	}
	var pendingA, pendingB [9]pendingEntry
	nPendingA, nPendingB := 0, 0
	doneA, doneB := false, false

	var nodeBufA, nodeBufB [2 * 64]byte
	if hasHWSHA256 && depth > 0 {
		nodeBufA[0] = prefixNode
		nodeBufB[0] = prefixNode
		nodeBufA[1+2*sha256.Size] = 0x80
		nodeBufB[1+2*sha256.Size] = 0x80
		binary.BigEndian.PutUint64(nodeBufA[2*64-8:], uint64(1+2*sha256.Size)*8)
		binary.BigEndian.PutUint64(nodeBufB[2*64-8:], uint64(1+2*sha256.Size)*8)
	}

	posA, posB := idxA, idxB
	for lvl := range depth {
		shift := depth - lvl
		if shift < 9 {
			if !doneA && cacheA != nil {
				heapIdx := (1 << shift) + posA
				if cacheA.has(heapIdx) {
					if curA != cacheA.nodes[heapIdx] {
						return false
					}
					for h, rem := heapIdx, lvl; h > 1; h, rem = h>>1, rem+1 {
						if pathA[rem] != cacheA.nodes[h^1] {
							return false
						}
					}
					for i := range nPendingA {
						e := &pendingA[i]
						cacheA.set(e.heapIdx, e.cur)
						cacheA.set(e.heapIdx^1, pathA[e.lvl])
					}
					doneA = true
				} else {
					pendingA[nPendingA] = pendingEntry{heapIdx: heapIdx, lvl: lvl, cur: curA}
					nPendingA++
				}
			}
			if !doneB && cacheB != nil {
				heapIdx := (1 << shift) + posB
				if cacheB.has(heapIdx) {
					if curB != cacheB.nodes[heapIdx] {
						return false
					}
					for h, rem := heapIdx, lvl; h > 1; h, rem = h>>1, rem+1 {
						if pathB[rem] != cacheB.nodes[h^1] {
							return false
						}
					}
					for i := range nPendingB {
						e := &pendingB[i]
						cacheB.set(e.heapIdx, e.cur)
						cacheB.set(e.heapIdx^1, pathB[e.lvl])
					}
					doneB = true
				} else {
					pendingB[nPendingB] = pendingEntry{heapIdx: heapIdx, lvl: lvl, cur: curB}
					nPendingB++
				}
			}
			if doneA && doneB {
				return true
			}
		}
		if !doneA && !doneB && hasHWSHA256 {
			if posA&1 == 0 {
				copy(nodeBufA[1:1+sha256.Size], curA[:])
				copy(nodeBufA[1+sha256.Size:1+2*sha256.Size], pathA[lvl][:])
			} else {
				copy(nodeBufA[1:1+sha256.Size], pathA[lvl][:])
				copy(nodeBufA[1+sha256.Size:1+2*sha256.Size], curA[:])
			}
			if posB&1 == 0 {
				copy(nodeBufB[1:1+sha256.Size], curB[:])
				copy(nodeBufB[1+sha256.Size:1+2*sha256.Size], pathB[lvl][:])
			} else {
				copy(nodeBufB[1:1+sha256.Size], pathB[lvl][:])
				copy(nodeBufB[1+sha256.Size:1+2*sha256.Size], curB[:])
			}
			sha256TwoPadded(&curA, &curB, nodeBufA[:], nodeBufB[:], 2)
			posA >>= 1
			posB >>= 1
		} else {
			if !doneA {
				if posA&1 == 0 {
					curA = hashNode(&curA, &pathA[lvl])
				} else {
					curA = hashNode(&pathA[lvl], &curA)
				}
				posA >>= 1
			}
			if !doneB {
				if posB&1 == 0 {
					curB = hashNode(&curB, &pathB[lvl])
				} else {
					curB = hashNode(&pathB[lvl], &curB)
				}
				posB >>= 1
			}
		}
	}
	if !doneA && curA != rootA {
		return false
	}
	if !doneB && curB != rootB {
		return false
	}
	if !doneA && cacheA != nil {
		for i := range nPendingA {
			e := &pendingA[i]
			cacheA.set(e.heapIdx, e.cur)
			cacheA.set(e.heapIdx^1, pathA[e.lvl])
		}
	}
	if !doneB && cacheB != nil {
		for i := range nPendingB {
			e := &pendingB[i]
			cacheB.set(e.heapIdx, e.cur)
			cacheB.set(e.heapIdx^1, pathB[e.lvl])
		}
	}

	return true
}

// verifyPathPairWithRootCache verifies two Merkle paths against the same root
// and concurrency-safe RootCache using 2-way hardware SHA-256 batching while
// preserving exact RootCache byte-for-byte sibling checks.
func verifyPathPairWithRootCache(
	rc *RootCache,
	fallback *merkleCache,
	bufA, bufB []byte,
	root Digest,
	nbLeaves, idxA, idxB int,
	leafA, leafB []fr.Element,
	rawA, rawB []byte,
	saltA, saltB []byte,
	pathA, pathB []Digest,
	stdA, stdB bool,
) bool {
	if rc == nil || rc.root != root || rc.nbLeaves != nbLeaves {
		return verifyPathPairWithCache(fallback, fallback, bufA, bufB, root, root, nbLeaves, idxA, idxB, leafA, leafB, rawA, rawB, saltA, saltB, pathA, pathB, stdA, stdB)
	}
	if nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return false
	}
	depth := bits.TrailingZeros(uint(nbLeaves))
	if len(pathA) != depth || len(pathB) != depth ||
		idxA < 0 || idxA >= nbLeaves || idxB < 0 || idxB >= nbLeaves {
		return false
	}
	curA, curB := hashLeafPairBuf(bufA, bufB, leafA, rawA, saltA, stdA, leafB, rawB, saltB, stdB)

	type pendingEntry struct {
		heapIdx int
		lvl     int
		cur     Digest
	}
	var pendingA, pendingB [maxRootCacheShift]pendingEntry
	nPendingA, nPendingB := 0, 0
	doneA, doneB := false, false

	var nodeBufA, nodeBufB [2 * 64]byte
	if hasHWSHA256 && depth > 0 {
		nodeBufA[0] = prefixNode
		nodeBufB[0] = prefixNode
		nodeBufA[1+2*sha256.Size] = 0x80
		nodeBufB[1+2*sha256.Size] = 0x80
		binary.BigEndian.PutUint64(nodeBufA[2*64-8:], uint64(1+2*sha256.Size)*8)
		binary.BigEndian.PutUint64(nodeBufB[2*64-8:], uint64(1+2*sha256.Size)*8)
	}

	posA, posB := idxA, idxB
	for lvl := range depth {
		shift := depth - lvl
		if shift < rc.maxShift {
			if !doneA {
				heapIdx := (1 << shift) + posA
				if rc.state[heapIdx].Load() == 2 {
					if curA != rc.nodes[heapIdx] {
						return false
					}
					allMatched := true
					for h, rem := heapIdx, lvl; h > 1; h, rem = h>>1, rem+1 {
						if rc.state[h^1].Load() != 2 || pathA[rem] != rc.nodes[h^1] {
							allMatched = false

							break
						}
					}
					if allMatched {
						for i := nPendingA - 1; i >= 0; i-- {
							e := &pendingA[i]
							rc.set(e.heapIdx^1, pathA[e.lvl])
							rc.set(e.heapIdx, e.cur)
						}
						doneA = true
					}
				}
				if !doneA {
					pendingA[nPendingA] = pendingEntry{heapIdx: heapIdx, lvl: lvl, cur: curA}
					nPendingA++
				}
			}
			if !doneB {
				heapIdx := (1 << shift) + posB
				if rc.state[heapIdx].Load() == 2 {
					if curB != rc.nodes[heapIdx] {
						return false
					}
					allMatched := true
					for h, rem := heapIdx, lvl; h > 1; h, rem = h>>1, rem+1 {
						if rc.state[h^1].Load() != 2 || pathB[rem] != rc.nodes[h^1] {
							allMatched = false

							break
						}
					}
					if allMatched {
						for i := nPendingB - 1; i >= 0; i-- {
							e := &pendingB[i]
							rc.set(e.heapIdx^1, pathB[e.lvl])
							rc.set(e.heapIdx, e.cur)
						}
						doneB = true
					}
				}
				if !doneB {
					pendingB[nPendingB] = pendingEntry{heapIdx: heapIdx, lvl: lvl, cur: curB}
					nPendingB++
				}
			}
			if doneA && doneB {
				return true
			}
		}
		if !doneA && !doneB && hasHWSHA256 {
			if posA&1 == 0 {
				copy(nodeBufA[1:1+sha256.Size], curA[:])
				copy(nodeBufA[1+sha256.Size:1+2*sha256.Size], pathA[lvl][:])
			} else {
				copy(nodeBufA[1:1+sha256.Size], pathA[lvl][:])
				copy(nodeBufA[1+sha256.Size:1+2*sha256.Size], curA[:])
			}
			if posB&1 == 0 {
				copy(nodeBufB[1:1+sha256.Size], curB[:])
				copy(nodeBufB[1+sha256.Size:1+2*sha256.Size], pathB[lvl][:])
			} else {
				copy(nodeBufB[1:1+sha256.Size], pathB[lvl][:])
				copy(nodeBufB[1+sha256.Size:1+2*sha256.Size], curB[:])
			}
			sha256TwoPadded(&curA, &curB, nodeBufA[:], nodeBufB[:], 2)
			posA >>= 1
			posB >>= 1
		} else {
			if !doneA {
				if posA&1 == 0 {
					curA = hashNode(&curA, &pathA[lvl])
				} else {
					curA = hashNode(&pathA[lvl], &curA)
				}
				posA >>= 1
			}
			if !doneB {
				if posB&1 == 0 {
					curB = hashNode(&curB, &pathB[lvl])
				} else {
					curB = hashNode(&pathB[lvl], &curB)
				}
				posB >>= 1
			}
		}
	}
	if !doneA && curA != root {
		return false
	}
	if !doneB && curB != root {
		return false
	}
	if !doneA {
		for i := nPendingA - 1; i >= 0; i-- {
			e := &pendingA[i]
			rc.set(e.heapIdx^1, pathA[e.lvl])
			rc.set(e.heapIdx, e.cur)
		}
	}
	if !doneB {
		for i := nPendingB - 1; i >= 0; i-- {
			e := &pendingB[i]
			rc.set(e.heapIdx^1, pathB[e.lvl])
			rc.set(e.heapIdx, e.cur)
		}
	}

	return true
}

type octopusPendingRC struct {
	heapIdx int
	d       Digest
}

// verifyOctopusTree verifies a canonical Octopus batched Merkle multi-proof
// for one tree against root (and optional concurrency-safe RootCache rc).
//
// sortedUniqIdx must be strictly ascending, non-empty, and in [0, nbLeaves).
// firstQ[u] gives the index in queries whose Leaves[tree] and Salts[tree] hold
// the opened leaf for sortedUniqIdx[u].
//
// RootCache cache-invariance: when rc is bound to (root, nbLeaves), every wire
// digest in coPath is still consumed and verified byte-for-byte against
// rc.nodes[sibHeapIdx] whenever that sibling is cached, and every active node
// at a cached level is verified against rc.nodes[heapIdx]. Newly verified nodes
// are committed to rc only after both the final root and coPath exhaustion
// checks succeed.
func verifyOctopusTree(
	rc *RootCache,
	bufA, bufB []byte,
	posScratch []int,
	hashScratch []Digest,
	pendingScratch []octopusPendingRC,
	root Digest,
	nbLeaves int,
	sortedUniqIdx []int,
	firstQ []int,
	queries []Query,
	tree int,
	salted bool,
	coPath []Digest,
	useBatchSHA bool,
) ([]int, []Digest, []octopusPendingRC, bool) {
	if nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return posScratch, hashScratch, pendingScratch, false
	}
	m := len(sortedUniqIdx)
	if m == 0 {
		return posScratch, hashScratch, pendingScratch, len(coPath) == 0
	}
	if sortedUniqIdx[0] < 0 || sortedUniqIdx[m-1] >= nbLeaves {
		return posScratch, hashScratch, pendingScratch, false
	}
	depth := bits.TrailingZeros(uint(nbLeaves))

	if cap(posScratch) < m {
		posScratch = make([]int, m)
	}
	pos := posScratch[:m]
	copy(pos, sortedUniqIdx)

	if cap(hashScratch) < m {
		hashScratch = make([]Digest, m)
	}
	hashes := hashScratch[:m]

	// Step 1: Hash each unique queried leaf (16-way AVX-512F, then 2-way HW SHA-256).
	u := 0
	if useBatchSHA {
		u = hashLeaves16Fast(hashes, queries, firstQ, tree, salted)
		if hasHWSHA256 {
			for ; u+1 < m; u += 2 {
				qA := queries[firstQ[u]]
				qB := queries[firstQ[u+1]]
				var saltA, saltB []byte
				if salted {
					saltA = qA.Salts[tree]
					saltB = qB.Salts[tree]
				}
				hashes[u], hashes[u+1] = hashLeafPairBuf(
					bufA, bufB,
					qA.Leaves[tree], queryRawLeaf(&qA, tree), saltA, qA.StdLeaves,
					qB.Leaves[tree], queryRawLeaf(&qB, tree), saltB, qB.StdLeaves,
				)
			}
		}
	}
	for ; u < m; u++ {
		q := queries[firstQ[u]]
		var salt []byte
		if salted {
			salt = q.Salts[tree]
		}
		hashes[u] = hashLeafBuf(bufA, q.Leaves[tree], queryRawLeaf(&q, tree), salt, q.StdLeaves)
	}

	// Step 2: Walk upward level-by-level, combining active sibling pairs and
	// consuming co-path digests in canonical ascending position order.
	useRC := rc != nil && rc.root == root && rc.nbLeaves == nbLeaves
	pendingRC := pendingScratch[:0]

	var coIdx int
	if useBatchSHA && canHashNodes16Fast() && depth > 0 {
		var ok bool
		pos, hashes, pendingRC, coIdx, ok = verifyOctopusClimb16(
			rc, useRC, depth, pos, hashes, pendingRC, coPath,
		)
		if !ok {
			return posScratch, hashScratch, pendingRC, false
		}
	} else {
		var nodeBufA, nodeBufB [2 * 64]byte
		batchNodes := useBatchSHA && hasHWSHA256 && depth > 0
		if batchNodes {
			nodeBufA[0] = prefixNode
			nodeBufB[0] = prefixNode
			nodeBufA[1+2*sha256.Size] = 0x80
			nodeBufB[1+2*sha256.Size] = 0x80
			binary.BigEndian.PutUint64(nodeBufA[2*64-8:], uint64(1+2*sha256.Size)*8)
			binary.BigEndian.PutUint64(nodeBufB[2*64-8:], uint64(1+2*sha256.Size)*8)
		}

		for lvl := range depth {
			shift := depth - lvl
			checkRC := useRC && shift < rc.maxShift
			nNext := 0
			hasPend := false
			pendSlot := 0

			for i := 0; i < len(pos); {
				p := pos[i]
				var left, right Digest
				parentPos := p >> 1
				if p&1 == 0 {
					if i+1 < len(pos) && pos[i+1] == p+1 {
						left = hashes[i]
						right = hashes[i+1]
						i += 2
					} else {
						if coIdx >= len(coPath) {
							return posScratch, hashScratch, pendingRC, false
						}
						left = hashes[i]
						right = coPath[coIdx]
						coIdx++
						i++
					}
				} else {
					if coIdx >= len(coPath) {
						return posScratch, hashScratch, pendingRC, false
					}
					left = coPath[coIdx]
					coIdx++
					right = hashes[i]
					i++
				}

				parentCached := false
				if checkRC {
					leftHeap := (1 << shift) + (parentPos << 1)
					rightHeap := leftHeap | 1
					var leftCached, rightCached bool
					if rc.state[leftHeap].Load() == 2 {
						if left != rc.nodes[leftHeap] {
							return posScratch, hashScratch, pendingRC, false
						}
						leftCached = true
					} else {
						pendingRC = append(pendingRC, octopusPendingRC{heapIdx: leftHeap, d: left})
					}
					if rc.state[rightHeap].Load() == 2 {
						if right != rc.nodes[rightHeap] {
							return posScratch, hashScratch, pendingRC, false
						}
						rightCached = true
					} else {
						pendingRC = append(pendingRC, octopusPendingRC{heapIdx: rightHeap, d: right})
					}
					if leftCached && rightCached {
						parentHeap := leftHeap >> 1
						if rc.state[parentHeap].Load() == 2 {
							hashes[nNext] = rc.nodes[parentHeap]
							parentCached = true
						}
					}
				}

				if !parentCached {
					if batchNodes {
						if !hasPend {
							copy(nodeBufA[1:1+sha256.Size], left[:])
							copy(nodeBufA[1+sha256.Size:1+2*sha256.Size], right[:])
							pendSlot = nNext
							hasPend = true
						} else {
							copy(nodeBufB[1:1+sha256.Size], left[:])
							copy(nodeBufB[1+sha256.Size:1+2*sha256.Size], right[:])
							sha256TwoPadded(&hashes[pendSlot], &hashes[nNext], nodeBufA[:], nodeBufB[:], 2)
							hasPend = false
						}
					} else {
						hashes[nNext] = hashNode(&left, &right)
					}
				}
				pos[nNext] = parentPos
				nNext++
			}
			if hasPend {
				hashes[pendSlot] = sha256.Sum256(nodeBufA[:1+2*sha256.Size])
			}
			pos = pos[:nNext]
			hashes = hashes[:nNext]
		}
	}

	if len(pos) != 1 || pos[0] != 0 || hashes[0] != root || coIdx != len(coPath) {
		return posScratch, hashScratch, pendingRC, false
	}

	// Commit newly verified nodes top-down only after the full proof passed.
	if useRC {
		for _, p := range slices.Backward(pendingRC) {
			rc.set(p.heapIdx, p.d)
		}
	}

	return posScratch, hashScratch, pendingRC, true
}

// verifyOctopusClimb16 executes Step 2 of verifyOctopusTree using 16-way
// AVX-512F SHA-256 for internal node hashing, with a 2-way SHA-NI + scalar
// tail flush at the end of each tree level. Separated into its own helper so
// non-AVX-512 targets do not pay for the 2 KiB nodeBufs stack frame.
//
//go:noinline
func verifyOctopusClimb16(
	rc *RootCache,
	useRC bool,
	depth int,
	pos []int,
	hashes []Digest,
	pendingRC []octopusPendingRC,
	coPath []Digest,
) ([]int, []Digest, []octopusPendingRC, int, bool) {
	var nodeBufs [16 * 128]byte
	for k := range 16 {
		base := k * 128
		nodeBufs[base] = prefixNode
		nodeBufs[base+1+2*sha256.Size] = 0x80
		binary.BigEndian.PutUint64(nodeBufs[base+120:base+128], uint64(1+2*sha256.Size)*8)
	}

	var pendSlots [16]int
	coIdx := 0
	for lvl := range depth {
		shift := depth - lvl
		checkRC := useRC && shift < rc.maxShift
		nNext := 0
		pendCount := 0

		for i := 0; i < len(pos); {
			p := pos[i]
			var left, right Digest
			parentPos := p >> 1
			if p&1 == 0 {
				if i+1 < len(pos) && pos[i+1] == p+1 {
					left = hashes[i]
					right = hashes[i+1]
					i += 2
				} else {
					if coIdx >= len(coPath) {
						return pos, hashes, pendingRC, coIdx, false
					}
					left = hashes[i]
					right = coPath[coIdx]
					coIdx++
					i++
				}
			} else {
				if coIdx >= len(coPath) {
					return pos, hashes, pendingRC, coIdx, false
				}
				left = coPath[coIdx]
				coIdx++
				right = hashes[i]
				i++
			}

			parentCached := false
			if checkRC {
				leftHeap := (1 << shift) + (parentPos << 1)
				rightHeap := leftHeap | 1
				var leftCached, rightCached bool
				if rc.state[leftHeap].Load() == 2 {
					if left != rc.nodes[leftHeap] {
						return pos, hashes, pendingRC, coIdx, false
					}
					leftCached = true
				} else {
					pendingRC = append(pendingRC, octopusPendingRC{heapIdx: leftHeap, d: left})
				}
				if rc.state[rightHeap].Load() == 2 {
					if right != rc.nodes[rightHeap] {
						return pos, hashes, pendingRC, coIdx, false
					}
					rightCached = true
				} else {
					pendingRC = append(pendingRC, octopusPendingRC{heapIdx: rightHeap, d: right})
				}
				if leftCached && rightCached {
					parentHeap := leftHeap >> 1
					if rc.state[parentHeap].Load() == 2 {
						hashes[nNext] = rc.nodes[parentHeap]
						parentCached = true
					}
				}
			}

			if !parentCached {
				base := pendCount * 128
				copy(nodeBufs[base+1:base+1+sha256.Size], left[:])
				copy(nodeBufs[base+1+sha256.Size:base+1+2*sha256.Size], right[:])
				pendSlots[pendCount] = nNext
				pendCount++
				if pendCount == 16 {
					hashNodes16Fast(hashes, &pendSlots, &nodeBufs)
					pendCount = 0
				}
			}
			pos[nNext] = parentPos
			nNext++
		}

		// Flush remaining < 16 pending internal nodes at the end of this level.
		k := 0
		if hasHWSHA256 {
			for ; k+1 < pendCount; k += 2 {
				b0 := k * 128
				b1 := (k + 1) * 128
				sha256TwoPadded(&hashes[pendSlots[k]], &hashes[pendSlots[k+1]], nodeBufs[b0:b0+128], nodeBufs[b1:b1+128], 2)
			}
		}
		for ; k < pendCount; k++ {
			base := k * 128
			hashes[pendSlots[k]] = sha256.Sum256(nodeBufs[base : base+1+2*sha256.Size])
		}

		pos = pos[:nNext]
		hashes = hashes[:nNext]
	}

	return pos, hashes, pendingRC, coIdx, true
}
