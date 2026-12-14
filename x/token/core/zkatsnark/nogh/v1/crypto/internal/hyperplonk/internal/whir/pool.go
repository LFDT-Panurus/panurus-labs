/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"math/bits"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// Size-bucketed pools for large temporary prover slices (codewords, Merkle
// slabs, weight tables, salts). Bucket b holds slices of exact length 1<<b
// (or (2<<b)-1 for Merkle slabs). Only slices up to 1<<22 elements (~128 MB
// for fr slices, ~256 MB for Merkle digest slabs) are pooled.
const (
	minPoolLog = 10 // 1024 elements
	maxPoolLog = 22
)

var (
	frPools     [maxPoolLog + 1]sync.Pool
	digestPools [maxPoolLog + 1]sync.Pool
	saltPools   [maxPoolLog + 1]sync.Pool
)

// GetFrSlice returns a slice of length n from the size-bucketed pool when n is
// a supported power of two, or allocates a new slice otherwise.
func GetFrSlice(n int, zero bool) []fr.Element { return getFrSlice(n, zero) }

// PutFrSlice wipes and returns a slice previously obtained from GetFrSlice to
// the pool. Callers MUST only pass the exact slice returned by GetFrSlice
// (never a sub-slice) to avoid aliasing across pool buckets.
func PutFrSlice(s []fr.Element) { putFrSlice(s) }

func getFrSlice(n int, zero bool) []fr.Element {
	if n >= 1<<minPoolLog && n <= 1<<maxPoolLog && n&(n-1) == 0 {
		b := bits.TrailingZeros(uint(n))
		if v := frPools[b].Get(); v != nil {
			s := *v.(*[]fr.Element)
			if zero {
				clear(s)
			}

			return s
		}
	}

	return make([]fr.Element, n)
}

func putFrSlice(s []fr.Element) {
	clear(s)
	n := cap(s)
	if n >= 1<<minPoolLog && n <= 1<<maxPoolLog && n&(n-1) == 0 {
		s = s[:n]
		b := bits.TrailingZeros(uint(n))
		frPools[b].Put(&s)
	}
}

func getDigestSlab(nbLeaves int) []Digest {
	if nbLeaves <= 0 {
		return nil
	}
	need := 2*nbLeaves - 1
	if nbLeaves >= 1<<(minPoolLog-2) && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 {
		b := bits.TrailingZeros(uint(nbLeaves))
		if v := digestPools[b].Get(); v != nil {
			return *v.(*[]Digest)
		}
	}

	return make([]Digest, need)
}

func putDigestSlab(slab []Digest, nbLeaves int) {
	if nbLeaves >= 1<<(minPoolLog-2) && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 && cap(slab) == 2*nbLeaves-1 {
		slab = slab[:cap(slab)]
		b := bits.TrailingZeros(uint(nbLeaves))
		digestPools[b].Put(&slab)
	}
}

func getSaltBuf(nbLeaves int) []byte {
	need := SaltSize * nbLeaves
	if nbLeaves >= 1<<(minPoolLog-2) && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 {
		b := bits.TrailingZeros(uint(nbLeaves))
		if v := saltPools[b].Get(); v != nil {
			return *v.(*[]byte)
		}
	}

	return make([]byte, need)
}

func putSaltBuf(buf []byte, nbLeaves int) {
	clear(buf)
	if nbLeaves >= 1<<(minPoolLog-2) && nbLeaves <= 1<<maxPoolLog && nbLeaves&(nbLeaves-1) == 0 && cap(buf) == SaltSize*nbLeaves {
		buf = buf[:cap(buf)]
		b := bits.TrailingZeros(uint(nbLeaves))
		saltPools[b].Put(&buf)
	}
}
