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
)

var b128Pools [maxPoolLog2 - minPoolLog2 + 1]sync.Pool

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
	idx := bucket - minPoolLog2
	if ptr, ok := b128Pools[idx].Get().(*[]B128); ok && cap(*ptr) >= n {
		// PutB128Buf unconditionally zeroes the full capacity before pooling.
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
	b128Pools[bucket-minPoolLog2].Put(&full)
}
