/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"math/bits"
	"runtime"
	"sync"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

const maxPoolLog = 24

type baseSlabBucket struct {
	mu    sync.Mutex
	items [][]fr.Element
}

type e4SlabBucket struct {
	mu    sync.Mutex
	items [][]e4.E4
}

var (
	baseSlabPools [maxPoolLog + 1]baseSlabBucket
	e4SlabPools   [maxPoolLog + 1]e4SlabBucket
)

func retainLimit(logN int) int {
	p := runtime.GOMAXPROCS(0)
	if logN >= 21 {
		return max(4, p)
	}

	return max(8, 2*p)
}

// GetBaseSlab returns a length-(1<<logN) Goldilocks base-field slice from the pool.
func GetBaseSlab(logN int) []fr.Element {
	n := 1 << logN
	if logN >= 10 && logN <= maxPoolLog {
		b := &baseSlabPools[logN]
		b.mu.Lock()
		if k := len(b.items); k > 0 {
			s := b.items[k-1]
			b.items[k-1] = nil
			b.items = b.items[:k-1]
			b.mu.Unlock()

			return s
		}
		b.mu.Unlock()
	}

	return make([]fr.Element, n)
}

// PutBaseSlab wipes s and returns it to the pool.
func PutBaseSlab(s []fr.Element, logN int) {
	if s == nil {
		return
	}
	clear(s)
	if logN >= 10 && logN <= maxPoolLog && len(s) == 1<<logN {
		b := &baseSlabPools[logN]
		b.mu.Lock()
		if len(b.items) < retainLimit(logN) {
			b.items = append(b.items, s)
		}
		b.mu.Unlock()
	}
}

// GetE4Slab returns a length-(1<<logN) E4 slice from the pool (zeroed).
func GetE4Slab(logN int) []e4.E4 {
	n := 1 << logN
	if logN >= 9 && logN <= maxPoolLog {
		b := &e4SlabPools[logN]
		b.mu.Lock()
		if k := len(b.items); k > 0 {
			s := b.items[k-1]
			b.items[k-1] = nil
			b.items = b.items[:k-1]
			b.mu.Unlock()

			return s
		}
		b.mu.Unlock()
	}

	return make([]e4.E4, n)
}

// PutE4Slab wipes s and returns it to the pool.
func PutE4Slab(s []e4.E4, logN int) {
	if s == nil {
		return
	}
	clear(s)
	if logN >= 9 && logN <= maxPoolLog && len(s) == 1<<logN {
		b := &e4SlabPools[logN]
		b.mu.Lock()
		if len(b.items) < retainLimit(logN) {
			b.items = append(b.items, s)
		}
		b.mu.Unlock()
	}
}

func getBaseSlab(logN int) []fr.Element { return GetBaseSlab(logN) }
func putBaseSlab(s []fr.Element, logN int) {
	PutBaseSlab(s, logN)
}
func getE4Slab(logN int) []e4.E4 { return GetE4Slab(logN) }
func putE4Slab(s []e4.E4, logN int) {
	PutE4Slab(s, logN)
}

func lenToLog(n int) int {
	if n <= 0 || n&(n-1) != 0 {
		return -1
	}

	return bits.TrailingZeros(uint(n))
}
