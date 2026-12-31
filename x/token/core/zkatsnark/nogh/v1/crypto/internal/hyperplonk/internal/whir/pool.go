/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"math/bits"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// Size-bucketed pools for large temporary prover slices (codewords, Merkle
// slabs, weight tables, salts). Bucket b holds slices of exact length 1<<b
// (or (2<<b)-1 for Merkle slabs). Only slices up to 1<<24 elements (~512 MB
// for fr slices) are pooled.
//
// For the largest codeword buckets (22 <= b <= 24, 128..512 MB), a small
// bounded free-list (capacity 2 per bucket) retains wiped slices across GC
// cycles so consecutive large proofs reuse already-mapped memory without
// triggering repeated 512 MB OS allocations, page faults, and GC thrashing.
const (
	minPoolLog       = 6 // 64 elements
	maxPoolLog       = 24
	minRetainPoolLog = 6 // retain wiped slices across GC to avoid sync.Pool interface-boxing allocs
)

func retainLimit(b int) int {
	p := runtime.GOMAXPROCS(0)
	if b <= 17 {
		return max(16, 6*p)
	}
	if b <= 19 {
		return max(12, 4*p)
	}
	if b == 20 {
		return max(8, 2*p)
	}
	if b == 21 {
		return max(4, p)
	}

	return 2
}

type frFreeList struct {
	mu    sync.Mutex
	items [][]fr.Element
	_     [40]byte // pad to avoid false sharing across NUMA shards
}

func (l *frFreeList) get() []fr.Element {
	l.mu.Lock()
	n := len(l.items)
	if n == 0 {
		l.mu.Unlock()

		return nil
	}
	s := l.items[n-1]
	l.items[n-1] = nil
	l.items = l.items[:n-1]
	l.mu.Unlock()

	return s
}

func (l *frFreeList) put(s []fr.Element, limit int) bool {
	l.mu.Lock()
	if len(l.items) >= limit {
		l.mu.Unlock()

		return false
	}
	l.items = append(l.items, s)
	l.mu.Unlock()

	return true
}

func (l *frFreeList) drain() {
	l.mu.Lock()
	clear(l.items)
	l.items = nil
	l.mu.Unlock()
}

type digestFreeList struct {
	mu    sync.Mutex
	items [][]Digest
	_     [40]byte // pad to avoid false sharing across NUMA shards
}

func (l *digestFreeList) get() []Digest {
	l.mu.Lock()
	n := len(l.items)
	if n == 0 {
		l.mu.Unlock()

		return nil
	}
	s := l.items[n-1]
	l.items[n-1] = nil
	l.items = l.items[:n-1]
	l.mu.Unlock()

	return s
}

func (l *digestFreeList) put(s []Digest, limit int) bool {
	l.mu.Lock()
	if len(l.items) >= limit {
		l.mu.Unlock()

		return false
	}
	l.items = append(l.items, s)
	l.mu.Unlock()

	return true
}

func (l *digestFreeList) drain() {
	l.mu.Lock()
	clear(l.items)
	l.items = nil
	l.mu.Unlock()
}

type saltFreeList struct {
	mu    sync.Mutex
	items [][]byte
	_     [40]byte // pad to avoid false sharing across NUMA shards
}

func (l *saltFreeList) get() []byte {
	l.mu.Lock()
	n := len(l.items)
	if n == 0 {
		l.mu.Unlock()

		return nil
	}
	s := l.items[n-1]
	l.items[n-1] = nil
	l.items = l.items[:n-1]
	l.mu.Unlock()

	return s
}

func (l *saltFreeList) put(s []byte, limit int) bool {
	l.mu.Lock()
	if len(l.items) >= limit {
		l.mu.Unlock()

		return false
	}
	l.items = append(l.items, s)
	l.mu.Unlock()

	return true
}

var (
	frPools          [maxPoolLog + 1]sync.Pool
	frRetained       [maxPoolShards][maxPoolLog + 1]frFreeList
	publicFrPools    [maxPoolLog + 1]sync.Pool
	publicFrRetained [maxPoolShards][maxPoolLog + 1]frFreeList
	digestPools      [maxPoolLog + 1]sync.Pool
	digestRetained   [maxPoolShards][maxPoolLog + 1]digestFreeList
	saltPools        [maxPoolLog + 1]sync.Pool
	saltRetained     [maxPoolShards][maxPoolLog + 1]saltFreeList
)

func shardRetainLimit(b int) int {
	return max(1, (retainLimit(b)+numPoolShards-1)/numPoolShards)
}

// DrainProverPools releases all slices retained in the prover-side WHIR free-lists
// so verifier-only processes (or benchmarks after fixture generation) do not pin
// multi-gigabyte prover buffers in Go's live heap. Secret slices are already wiped
// on return to the pool.
func DrainProverPools() {
	for s := range maxPoolShards {
		for b := minPoolLog; b <= maxPoolLog; b++ {
			frRetained[s][b].drain()
			publicFrRetained[s][b].drain()
			digestRetained[s][b].drain()
			saltRetained[s][b].drain()
		}
	}
	proofArenaMu.Lock()
	clear(proofArenaFree)
	proofArenaFree = nil
	proofArenaMu.Unlock()
}

// GetFrSlice returns a slice of length n from the size-bucketed pool when n is
// a supported power of two, or allocates a new slice otherwise.
func GetFrSlice(n int, zero bool) []fr.Element { return getFrSlice(n, zero) }

// PutFrSlice wipes and returns a slice previously obtained from GetFrSlice to
// the pool. Callers MUST only pass the exact slice returned by GetFrSlice
// (never a sub-slice) to avoid aliasing across pool buckets.
func PutFrSlice(s []fr.Element) { putFrSlice(s) }

func clearFrParallel(s []fr.Element) {
	if len(s) >= 1<<16 && par.Workers() > 1 {
		par.Range(len(s), 1<<14, func(start, end int) {
			frvec.Clear(s[start:end])
		})

		return
	}
	frvec.Clear(s)
}

func getFrSlice(n int, zero bool) []fr.Element {
	if n >= 1<<minPoolLog && n <= 1<<maxPoolLog && n&(n-1) == 0 {
		b := bits.TrailingZeros(uint(n))
		if b >= minRetainPoolLog {
			shard := currentPoolShard()
			if s := frRetained[shard][b].get(); s != nil {
				// Retained slices are already cleared on putFrSlice.
				return s
			}
			for alt := range numPoolShards {
				if alt != shard {
					if s := frRetained[alt][b].get(); s != nil {
						return s
					}
				}
			}
		}
		if v := frPools[b].Get(); v != nil {
			// Pooled slices are already cleared on putFrSlice.
			return *v.(*[]fr.Element)
		}
	}

	return make([]fr.Element, n)
}

func putFrSlice(s []fr.Element) {
	clearFrParallel(s)
	n := cap(s)
	if len(s) == n && n >= 1<<minPoolLog && n <= 1<<maxPoolLog && n&(n-1) == 0 {
		b := bits.TrailingZeros(uint(n))
		if b >= minRetainPoolLog && frRetained[currentPoolShard()][b].put(s, shardRetainLimit(b)) {
			return
		}
		frPools[b].Put(&s)
	}
}

// getPublicFrSlice returns a pooled slice for provably public (verifier/challenge-
// derived) values such as eq tables, form weights, and FFT buckets. Because it
// is isolated from the secret pool, putPublicFrSlice skips wiping on return;
// callers requiring zeroed elements MUST pass zero=true.
func getPublicFrSlice(n int, zero bool) []fr.Element {
	if n >= 1<<minPoolLog && n <= 1<<maxPoolLog && n&(n-1) == 0 {
		b := bits.TrailingZeros(uint(n))
		if b >= minRetainPoolLog {
			shard := currentPoolShard()
			if s := publicFrRetained[shard][b].get(); s != nil {
				if zero {
					clearFrParallel(s)
				}

				return s
			}
			for alt := range numPoolShards {
				if alt != shard {
					if s := publicFrRetained[alt][b].get(); s != nil {
						if zero {
							clearFrParallel(s)
						}

						return s
					}
				}
			}
		}
		if v := publicFrPools[b].Get(); v != nil {
			s := *v.(*[]fr.Element)
			if zero {
				clearFrParallel(s)
			}

			return s
		}
	}

	return make([]fr.Element, n)
}

// putPublicFrSlice returns a public-only slice previously obtained from
// getPublicFrSlice without wiping it. NEVER pass secret witness/mask data here.
func putPublicFrSlice(s []fr.Element) {
	n := cap(s)
	if len(s) == n && n >= 1<<minPoolLog && n <= 1<<maxPoolLog && n&(n-1) == 0 {
		b := bits.TrailingZeros(uint(n))
		if b >= minRetainPoolLog && publicFrRetained[currentPoolShard()][b].put(s, shardRetainLimit(b)) {
			return
		}
		publicFrPools[b].Put(&s)
	}
}

func getDigestSlab(nbLeaves int) []Digest {
	if nbLeaves <= 0 {
		return nil
	}
	need := 2*nbLeaves - 1
	if nbLeaves >= 1<<minPoolLog && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 {
		b := bits.TrailingZeros(uint(nbLeaves))
		if b >= minRetainPoolLog {
			if s := digestRetained[currentPoolShard()][b].get(); s != nil {
				return s
			}
		}
		if v := digestPools[b].Get(); v != nil {
			return *v.(*[]Digest)
		}
	}

	return make([]Digest, need)
}

func putDigestSlab(slab []Digest, nbLeaves int) {
	if nbLeaves >= 1<<minPoolLog && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 && cap(slab) == 2*nbLeaves-1 {
		slab = slab[:cap(slab)]
		b := bits.TrailingZeros(uint(nbLeaves))
		if b >= minRetainPoolLog && digestRetained[currentPoolShard()][b].put(slab, shardRetainLimit(b)) {
			return
		}
		digestPools[b].Put(&slab)
	}
}

func getSaltBuf(nbLeaves int) []byte {
	need := SaltSize * nbLeaves
	if nbLeaves >= 1<<minPoolLog && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 {
		b := bits.TrailingZeros(uint(nbLeaves))
		if b >= minRetainPoolLog {
			if s := saltRetained[currentPoolShard()][b].get(); s != nil {
				return s
			}
		}
		if v := saltPools[b].Get(); v != nil {
			return *v.(*[]byte)
		}
	}

	return make([]byte, need)
}

func putSaltBuf(buf []byte, nbLeaves int) {
	clear(buf)
	if nbLeaves >= 1<<minPoolLog && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 && cap(buf) == SaltSize*nbLeaves {
		buf = buf[:cap(buf)]
		b := bits.TrailingZeros(uint(nbLeaves))
		if b >= minRetainPoolLog && saltRetained[currentPoolShard()][b].put(buf, shardRetainLimit(b)) {
			return
		}
		saltPools[b].Put(&buf)
	}
}

func (l *saltFreeList) drain() {
	l.mu.Lock()
	clear(l.items)
	l.items = nil
	l.mu.Unlock()
}

var (
	proofArenaMu   sync.Mutex
	proofArenaFree []*proofArena
)

func getProofArena() *proofArena {
	proofArenaMu.Lock()
	if n := len(proofArenaFree); n > 0 {
		a := proofArenaFree[n-1]
		proofArenaFree[n-1] = nil
		proofArenaFree = proofArenaFree[:n-1]
		proofArenaMu.Unlock()

		return a
	}
	proofArenaMu.Unlock()

	return proofArenaPool.Get().(*proofArena)
}

func putProofArena(a *proofArena) {
	limit := max(4, runtime.GOMAXPROCS(0))
	proofArenaMu.Lock()
	if len(proofArenaFree) < limit {
		proofArenaFree = append(proofArenaFree, a)
		proofArenaMu.Unlock()

		return
	}
	proofArenaMu.Unlock()
	proofArenaPool.Put(a)
}
