/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package par runs loops over index ranges on all CPUs.
package par

import (
	"runtime"
	"sync"
	"sync/atomic"
)

var activeWorkers atomic.Int64

// Enter records that the calling goroutine is performing CPU-bound work so
// nested par.Range / FFT calls avoid oversubscribing GOMAXPROCS. Pair with Leave.
func Enter() { activeWorkers.Add(1) }

// Leave balances a prior Enter call.
func Leave() { activeWorkers.Add(-1) }

// Claim reserves up to want additional worker slots from the GOMAXPROCS budget
// and returns the number granted (0..want). Pair with Release.
func Claim(want int) int {
	if want <= 0 {
		return 0
	}
	limit := int64(runtime.GOMAXPROCS(0))
	for {
		cur := activeWorkers.Load()
		avail := limit - cur
		if avail <= 0 {
			return 0
		}
		take := min(int64(want), avail)
		if activeWorkers.CompareAndSwap(cur, cur+take) {
			return int(take)
		}
	}
}

// Release returns n worker slots previously obtained from Claim.
func Release(n int) {
	if n > 0 {
		activeWorkers.Add(-int64(n))
	}
}

// Range calls f(start, end) on disjoint sub-ranges covering [0, n), in
// parallel when n is at least 2·minChunk and worker slots are available, and
// returns when all calls have returned. f must not write to memory shared
// between sub-ranges.
func Range(n, minChunk int, f func(start, end int)) {
	if n <= 0 {
		return
	}
	if minChunk <= 0 {
		minChunk = 1
	}
	maxProcs := runtime.GOMAXPROCS(0)
	if n < 2*minChunk || maxProcs <= 1 {
		f(0, n)

		return
	}
	want := min(maxProcs, n/minChunk)
	extra := Claim(want - 1)
	if extra == 0 {
		f(0, n)

		return
	}
	defer Release(extra)

	workers := 1 + extra
	chunk := (n + workers - 1) / workers
	var wg sync.WaitGroup
	defer wg.Wait()
	// Run the first workers-1 chunks in goroutines and the last chunk inline.
	start := 0
	for start+chunk < n {
		s := start
		e := start + chunk
		wg.Go(func() {
			f(s, e)
		})
		start = e
	}
	f(start, n)
}

// Workers is the number of sub-ranges Range would use at most right now.
func Workers() int {
	avail := int64(runtime.GOMAXPROCS(0)) - activeWorkers.Load()
	if avail <= 1 {
		return 1
	}

	return int(avail)
}
