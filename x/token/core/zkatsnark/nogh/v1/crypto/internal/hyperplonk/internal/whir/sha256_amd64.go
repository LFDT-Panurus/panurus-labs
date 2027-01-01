//go:build amd64 && !purego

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
	"golang.org/x/sys/cpu"
)

// hasHWSHA256 reports whether the CPU supports Intel/AMD SHA-NI together with
// SSE4.1, SSSE3, and AVX (so VZEROUPPER is valid at kernel entry).
var hasHWSHA256 = hasSHANIAsm() && cpu.X86.HasAVX && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3

// hasAVX512SHA256 reports whether 16-way AVX-512F + AVX-512VL + AVX-512BW SHA-256 is supported.
var hasAVX512SHA256 = cpu.X86.HasAVX512F && cpu.X86.HasAVX512VL && cpu.X86.HasAVX512BW

// preferAVX512SHA256 toggles preferring 16-way AVX-512F over 2-way SHA-NI
// when both are present. Enabled by default because 16-way AVX-512F is ~1.67x
// faster than 2-way SHA-NI on Sapphire Rapids (and also serves as the
// multi-buffer fast path on non-SHA-NI AVX-512 Xeons).
var preferAVX512SHA256 atomic.Bool

func init() {
	preferAVX512SHA256.Store(true)
}

// SetPreferAVX512SHA256 selects 16-way AVX-512F SHA-256 over 2-way SHA-NI for
// Round-0 leaf hashing when both are supported by the CPU.
func SetPreferAVX512SHA256(prefer bool) {
	preferAVX512SHA256.Store(prefer)
}

// hasSSSE3 reports whether PSHUFB is available for packStdLeaf16Asm.
var hasSSSE3 = cpu.X86.HasSSSE3

// Standard SHA-256 initial hash values and round constants, referenced by sha256_amd64.s.
//
//lint:ignore U1000 referenced from sha256_amd64.s
var sha256IV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

//lint:ignore U1000 referenced from sha256_amd64.s
var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

//go:noescape
func hasSHANIAsm() bool

//go:noescape
func sha256TwoBlocksAsm(dstA, dstB, msgA, msgB *byte, nBlocks int)

//go:noescape
func packStdLeaf16Asm(dst *byte, c *fr.Element)

//go:noescape
func hashBitRevLeaves16Asm(level *Digest, cw *fr.Element, salt *byte, logNb, startLeafRev, endLeafRev int)

//go:noescape
func sha256SixteenBlocksAVX512Asm(dst *byte, msgs *byte, msgStride, nBlocks int)

//go:noescape
func packStdLeaf16AVX512Asm(dst *byte, c *fr.Element)

//go:noescape
func packStdLeaves16BatchAVX512Asm(msgs *byte, cw *fr.Element, salt *byte, stride int)

func hashBitRevLeaves16AVX512(level []Digest, cw []fr.Element, saltBuf []byte, logNb, startLeafRev, endLeafRev int) bool {
	if !hasAVX512SHA256 || logNb < 1 || endLeafRev-startLeafRev < 16 {
		return false
	}
	const stride = 9 * 64 // 576 bytes: enough for 513B unsalted or 545B salted leaf
	var msgs [16 * stride]byte
	var digests [16]Digest
	salted := saltBuf != nil
	nBlocks := 9
	if salted {
		for lane := range 16 {
			base := lane * stride
			msgs[base] = prefixSaltedLeaf
			msgs[base+545] = 0x80
			// 545 * 8 = 4360 = 0x1108
			msgs[base+574] = 0x11
			msgs[base+575] = 0x08
		}
	} else {
		for lane := range 16 {
			base := lane * stride
			msgs[base] = prefixLeaf
			msgs[base+513] = 0x80
			// 513 * 8 = 4104 = 0x1008
			msgs[base+574] = 0x10
			msgs[base+575] = 0x08
		}
	}
	shift := uint(64 - logNb)
	batchEnd := startLeafRev + ((endLeafRev - startLeafRev) &^ 15)
	for lr := startLeafRev; lr < batchEnd; lr += 16 {
		var saltPtr *byte
		if salted {
			saltPtr = &saltBuf[lr*SaltSize]
		}
		packStdLeaves16BatchAVX512Asm(&msgs[0], &cw[lr<<4], saltPtr, stride)
		sha256SixteenBlocksAVX512Asm(&digests[0][0], &msgs[0], stride, nBlocks)
		for lane := range 16 {
			revIdx := int(bits.Reverse64(uint64(lr+lane)) >> shift) //nolint:gosec // non-negative leaf index
			level[revIdx] = digests[lane]
		}
	}
	clear(msgs[:])
	clear(digests[:])

	return batchEnd == endLeafRev
}

func hashNodeRange16Fast(next, cur []Digest, start, end int) int {
	if !hasAVX512SHA256 || (!preferAVX512SHA256.Load() && hasHWSHA256) || end-start < 16 {
		return start
	}
	const stride = 2 * 64 // 128 bytes for 65-byte internal node
	var msgs [16 * stride]byte
	for lane := range 16 {
		base := lane * stride
		msgs[base] = prefixNode
		msgs[base+65] = 0x80
		// 65 * 8 = 520 = 0x0208
		msgs[base+126] = 0x02
		msgs[base+127] = 0x08
	}
	i := start
	for ; i+15 < end; i += 16 {
		for lane := range 16 {
			base := lane * stride
			idx := i + lane
			copy(msgs[base+1:base+33], cur[2*idx][:])
			copy(msgs[base+33:base+65], cur[2*idx+1][:])
		}
		sha256SixteenBlocksAVX512Asm(&next[i][0], &msgs[0], stride, 2)
	}
	clear(msgs[:])

	return i
}

// hashLeaves16Fast hashes leaves for queries[qIdx] (where qIdx = qIndices[u]
// if qIndices != nil, else u) on the given tree in 16-way AVX-512F batches.
// Returns the number of leaves hashed (a multiple of 16).
func hashLeaves16Fast(dst []Digest, queries []Query, qIndices []int, tree int, salted bool) int {
	m := len(dst)
	if !hasAVX512SHA256 || (!preferAVX512SHA256.Load() && hasHWSHA256) || m < 16 {
		return 0
	}
	getQ := func(u int) *Query {
		if qIndices != nil {
			return &queries[qIndices[u]]
		}

		return &queries[u]
	}
	q0 := getQ(0)
	if tree >= len(q0.Leaves) {
		return 0
	}
	saltLen := 0
	if salted && tree < len(q0.Salts) {
		saltLen = len(q0.Salts[tree])
	}
	totalLen0 := 1 + saltLen + len(q0.Leaves[tree])*fr.Bytes
	nBlocks := (totalLen0 + 72) / 64
	stride := nBlocks * 64
	if stride > maxPaddedLeafBuf {
		return 0
	}
	var msgs [16 * maxPaddedLeafBuf]byte
	u := 0
	for ; u+15 < m; u += 16 {
		ok := true
		for lane := range 16 {
			q := getQ(u + lane)
			var salt []byte
			if salted && tree < len(q.Salts) {
				salt = q.Salts[tree]
			}
			nb, fits := fillLeafPadded(msgs[lane*stride:(lane+1)*stride], q.Leaves[tree], queryRawLeaf(q, tree), salt, q.StdLeaves)
			if !fits || nb != nBlocks {
				ok = false

				break
			}
		}
		if !ok {
			break
		}
		sha256SixteenBlocksAVX512Asm(&dst[u][0], &msgs[0], stride, nBlocks)
	}

	return u
}

func hashBitRevLeaves16Fast(level []Digest, cw []fr.Element, saltBuf []byte, logNb, startLeafRev, endLeafRev int) bool {
	if hasAVX512SHA256 && (!hasHWSHA256 || preferAVX512SHA256.Load()) && endLeafRev-startLeafRev >= 16 {
		if hashBitRevLeaves16AVX512(level, cw, saltBuf, logNb, startLeafRev, endLeafRev) {
			return true
		}
	}
	if !hasHWSHA256 || logNb < 1 || startLeafRev&1 != 0 || endLeafRev-startLeafRev < 2 {
		return false
	}
	evenEnd := startLeafRev + ((endLeafRev - startLeafRev) &^ 1)
	_ = level[(1<<logNb)-1]
	_ = cw[(evenEnd<<4)-1]
	var saltPtr *byte
	if saltBuf != nil {
		_ = saltBuf[evenEnd*SaltSize-1]
		saltPtr = &saltBuf[0]
	}
	hashBitRevLeaves16Asm(&level[0], &cw[0], saltPtr, logNb, startLeafRev, evenEnd)

	return evenEnd == endLeafRev
}

func sha256TwoPadded(dstA, dstB *Digest, msgA, msgB []byte, nBlocks int) {
	if !hasHWSHA256 {
		panic("whir: sha256TwoPadded called without hardware SHA-256 support")
	}
	if nBlocks <= 0 {
		panic("whir: sha256TwoPadded requires nBlocks > 0")
	}
	_ = msgA[nBlocks*64-1]
	_ = msgB[nBlocks*64-1]
	sha256TwoBlocksAsm(&dstA[0], &dstB[0], &msgA[0], &msgB[0], nBlocks)
}

func packStdLeaf16Fast(dst []byte, c []fr.Element) {
	if hasAVX512SHA256 {
		_ = dst[16*fr.Bytes-1]
		_ = c[15]
		packStdLeaf16AVX512Asm(&dst[0], &c[0])

		return
	}
	if !hasSSSE3 {
		packStdLeaf16(dst, c)

		return
	}
	_ = dst[16*fr.Bytes-1]
	_ = c[15]
	packStdLeaf16Asm(&dst[0], &c[0])
}

// verifyPaths16Fast verifies 16 Merkle authentication paths of the same tree
// in lockstep using 16-way AVX-512F SHA-256 for both leaf hashing and internal
// node climbing. Returns (handled=true, ok) when AVX-512 SHA-256 handled the
// batch, or (false, false) to fall back to the 2-way/scalar path.
func verifyPaths16Fast(
	rc *RootCache,
	root Digest,
	nbLeaves int,
	idxs []int,
	queries []Query,
	tree int,
	salted bool,
) (handled, ok bool) {
	if !hasAVX512SHA256 || !batchVerifySHA256.Load() || (!preferAVX512SHA256.Load() && hasHWSHA256) {
		return false, false
	}
	if len(idxs) < 16 || len(queries) < 16 || nbLeaves <= 0 || nbLeaves&(nbLeaves-1) != 0 {
		return false, false
	}
	if rc != nil && (rc.root != root || rc.nbLeaves != nbLeaves) {
		rc = nil
	}
	depth := bits.TrailingZeros(uint(nbLeaves))
	for k := range 16 {
		if idxs[k] < 0 || idxs[k] >= nbLeaves || tree >= len(queries[k].Paths) || len(queries[k].Paths[tree]) != depth {
			return true, false
		}
	}

	var cur [16]Digest
	if hashLeaves16Fast(cur[:], queries[:16], nil, tree, salted) != 16 {
		return false, false
	}
	if rc != nil {
		return true, verifyPaths16WithRootCache(&cur, rc, root, depth, idxs, queries, tree)
	}

	var nodeBufs [16 * 128]byte
	if depth > 0 {
		for k := range 16 {
			base := k * 128
			nodeBufs[base] = prefixNode
			nodeBufs[base+1+2*sha256.Size] = 0x80
			binary.BigEndian.PutUint64(nodeBufs[base+120:base+128], uint64(1+2*sha256.Size)*8)
		}
	}

	var pos [16]int
	copy(pos[:], idxs[:16])

	for lvl := range depth {
		for k := range 16 {
			base := k * 128
			sib := &queries[k].Paths[tree][lvl]
			if pos[k]&1 == 0 {
				copy(nodeBufs[base+1:base+1+sha256.Size], cur[k][:])
				copy(nodeBufs[base+1+sha256.Size:base+1+2*sha256.Size], sib[:])
			} else {
				copy(nodeBufs[base+1:base+1+sha256.Size], sib[:])
				copy(nodeBufs[base+1+sha256.Size:base+1+2*sha256.Size], cur[k][:])
			}
			pos[k] >>= 1
		}
		sha256SixteenBlocksAVX512Asm(&cur[0][0], &nodeBufs[0], 128, 2)
	}

	for k := range 16 {
		if cur[k] != root {
			return true, false
		}
	}

	return true, true
}

//go:noinline
func verifyPaths16WithRootCache(
	cur *[16]Digest,
	rc *RootCache,
	root Digest,
	depth int,
	idxs []int,
	queries []Query,
	tree int,
) bool {
	type pendingEntry struct {
		heapIdx int
		lvl     int
		cur     Digest
	}
	var pending [16][maxRootCacheShift]pendingEntry
	var nPending [16]int

	var nodeBufs [16 * 128]byte
	if depth > 0 {
		for k := range 16 {
			base := k * 128
			nodeBufs[base] = prefixNode
			nodeBufs[base+1+2*sha256.Size] = 0x80
			binary.BigEndian.PutUint64(nodeBufs[base+120:base+128], uint64(1+2*sha256.Size)*8)
		}
	}

	var pos [16]int
	copy(pos[:], idxs[:16])
	var doneMask uint16

	for lvl := range depth {
		shift := depth - lvl
		if shift < rc.maxShift {
			for k := range 16 {
				if doneMask&(1<<k) != 0 {
					continue
				}
				heapIdx := (1 << shift) + pos[k]
				if rc.state[heapIdx].Load() == 2 {
					if cur[k] != rc.nodes[heapIdx] {
						return false
					}
					path := queries[k].Paths[tree]
					allMatched := true
					for h, rem := heapIdx, lvl; h > 1; h, rem = h>>1, rem+1 {
						if rc.state[h^1].Load() != 2 || path[rem] != rc.nodes[h^1] {
							allMatched = false

							break
						}
					}
					if allMatched {
						for i := nPending[k] - 1; i >= 0; i-- {
							e := &pending[k][i]
							rc.set(e.heapIdx^1, path[e.lvl])
							rc.set(e.heapIdx, e.cur)
						}
						doneMask |= 1 << k

						continue
					}
				}
				pending[k][nPending[k]] = pendingEntry{heapIdx: heapIdx, lvl: lvl, cur: cur[k]}
				nPending[k]++
			}
			if doneMask == 0xffff {
				return true
			}
		}

		for k := range 16 {
			if doneMask&(1<<k) != 0 {
				continue
			}
			base := k * 128
			sib := &queries[k].Paths[tree][lvl]
			if pos[k]&1 == 0 {
				copy(nodeBufs[base+1:base+1+sha256.Size], cur[k][:])
				copy(nodeBufs[base+1+sha256.Size:base+1+2*sha256.Size], sib[:])
			} else {
				copy(nodeBufs[base+1:base+1+sha256.Size], sib[:])
				copy(nodeBufs[base+1+sha256.Size:base+1+2*sha256.Size], cur[k][:])
			}
			pos[k] >>= 1
		}
		sha256SixteenBlocksAVX512Asm(&cur[0][0], &nodeBufs[0], 128, 2)
	}

	for k := range 16 {
		if doneMask&(1<<k) != 0 {
			continue
		}
		if cur[k] != root {
			return false
		}
		path := queries[k].Paths[tree]
		for i := nPending[k] - 1; i >= 0; i-- {
			e := &pending[k][i]
			rc.set(e.heapIdx^1, path[e.lvl])
			rc.set(e.heapIdx, e.cur)
		}
	}

	return true
}

func hasFastSHA256() bool {
	return hasHWSHA256 || hasAVX512SHA256
}

func canHashNodes16Fast() bool {
	return hasAVX512SHA256 && (preferAVX512SHA256.Load() || !hasHWSHA256)
}

func hashNodes16Fast(dst []Digest, slots *[16]int, nodeBufs *[16 * 128]byte) {
	var out [16]Digest
	sha256SixteenBlocksAVX512Asm(&out[0][0], &nodeBufs[0], 128, 2)
	for k := range 16 {
		dst[slots[k]] = out[k]
	}
}
