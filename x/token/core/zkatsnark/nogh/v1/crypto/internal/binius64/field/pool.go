// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package field

import (
	"math/bits"
	"sync"
)

const (
	// minPoolLog2 = 10 (1024 B128s = 16 KiB); smaller slices are cheap to allocate directly.
	minPoolLog2 = 10
	// maxPoolLog2 = 22 (4,194,304 B128s = 64 MiB); larger slices are never pooled.
	maxPoolLog2 = 22
	// maxFreelistLog2 = 18 (262,144 B128s = 4 MiB); buckets <= 18 use a bounded GC-resilient
	// freelist to avoid W=32 sync.Pool GC-eviction spikes; larger buckets fall back to sync.Pool.
	maxFreelistLog2 = 18
)

type b128Freelist struct {
	mu    sync.Mutex
	items [][]B128
	_     [32]byte // pad to 64-byte cache line to avoid cross-bucket mutex false sharing
}

var (
	b128Freelists [maxFreelistLog2 - minPoolLog2 + 1]b128Freelist
	b128LargePool [maxPoolLog2 - maxFreelistLog2]sync.Pool
)

func b128FreelistCap(bucket int) int {
	switch {
	case bucket <= 14: // 16 KiB .. 256 KiB
		return 64
	case bucket <= 16: // 512 KiB .. 1 MiB
		return 40
	case bucket == 17: // 2 MiB
		return 36
	default: // 4 MiB
		return 16
	}
}

// GetB128Buf returns a zeroed B128 slice of exact length n, reusing a pooled backing array
// when n falls in [2^minPoolLog2, 2^maxPoolLog2]. Callers must return it via PutB128Buf.
func GetB128Buf(n int) []B128 {
	if n <= 0 {
		return nil
	}
	bucket := bits.Len(uint(n - 1))
	if bucket < minPoolLog2 || bucket > maxPoolLog2 {
		return make([]B128, n)
	}
	if bucket <= maxFreelistLog2 {
		fl := &b128Freelists[bucket-minPoolLog2]
		fl.mu.Lock()
		if k := len(fl.items); k > 0 {
			buf := fl.items[k-1]
			fl.items[k-1] = nil
			fl.items = fl.items[:k-1]
			fl.mu.Unlock()
			// PutB128Buf unconditionally zeroes the full capacity before pooling.
			return buf[:n]
		}
		fl.mu.Unlock()

		return make([]B128, n, 1<<uint(bucket))
	}
	if ptr, ok := b128LargePool[bucket-maxFreelistLog2-1].Get().(*[]B128); ok && cap(*ptr) >= n {
		return (*ptr)[:n]
	}

	return make([]B128, n, 1<<uint(bucket))
}

// PutB128Buf unconditionally zeroes the full capacity of buf (preserving witness/masking
// secrecy across requests) and returns it to the size-bucketed pool when eligible.
func PutB128Buf(buf []B128) {
	c := cap(buf)
	if c == 0 {
		return
	}
	full := buf[:c]
	clear(full)
	if (c & (c - 1)) != 0 {
		return
	}
	bucket := bits.TrailingZeros(uint(c))
	if bucket < minPoolLog2 || bucket > maxPoolLog2 {
		return
	}
	if bucket <= maxFreelistLog2 {
		fl := &b128Freelists[bucket-minPoolLog2]
		limit := b128FreelistCap(bucket)
		fl.mu.Lock()
		if len(fl.items) < limit {
			fl.items = append(fl.items, full)
		}
		fl.mu.Unlock()

		return
	}
	b128LargePool[bucket-maxFreelistLog2-1].Put(&full)
}
