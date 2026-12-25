/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package par_test

import (
	"math"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

func TestRangeWaitsForWorkersOnPanic(t *testing.T) {
	par.Enter()
	defer par.Leave()

	var workersRunning atomic.Int32
	var unwoundWhileRunning atomic.Bool
	var panicked any

	func() {
		defer func() {
			panicked = recover()
			if workersRunning.Load() > 0 {
				unwoundWhileRunning.Store(true)
			}
		}()
		par.Range(1000, 10, func(start, end int) {
			if start == 0 {
				time.Sleep(5 * time.Millisecond)
				panic("boom")
			}
			workersRunning.Add(1)
			time.Sleep(20 * time.Millisecond)
			workersRunning.Add(-1)
		})
	}()

	require.Equal(t, "boom", panicked)
	require.False(t, unwoundWhileRunning.Load(), "par.Range must wait for all workers before unwinding on panic")
}

func TestRangeExtremeMinChunk(t *testing.T) {
	var calls atomic.Int32
	var covered atomic.Int64
	par.Range(10, math.MaxInt, func(start, end int) {
		calls.Add(1)
		covered.Add(int64(end - start))
	})
	require.Equal(t, int32(1), calls.Load(), "extreme minChunk must take sequential fast path without 2*minChunk overflow")
	require.Equal(t, int64(10), covered.Load())
}

func TestClaimFairShare(t *testing.T) {
	maxProcs := runtime.GOMAXPROCS(0)
	if maxProcs < 4 {
		t.Skip("requires GOMAXPROCS >= 4")
	}

	par.Enter()
	par.Enter()
	defer par.Leave()
	defer par.Leave()

	got1 := par.Claim(maxProcs - 1)
	defer par.Release(got1)
	got2 := par.Claim(maxProcs - 1)
	defer par.Release(got2)

	wantFair1 := (maxProcs+1)/2 - 1
	wantFair2 := maxProcs/2 - 1
	require.Equal(t, wantFair1, got1, "first prover must be capped to ceil fair share")
	require.Equal(t, wantFair2, got2, "second prover must also receive its fair share without starvation")
}

func TestClaimFractionalRemainder(t *testing.T) {
	maxProcs := runtime.GOMAXPROCS(0)
	if maxProcs < 4 {
		t.Skip("requires GOMAXPROCS >= 4")
	}

	// Simulate W = maxProcs - 1 provers: 1 remainder core should be claimable
	// instead of idling, while total granted extras never exceed 1.
	provers := maxProcs - 1
	for range provers {
		par.Enter()
	}
	defer func() {
		for range provers {
			par.Leave()
		}
	}()

	got1 := par.Claim(maxProcs)
	defer par.Release(got1)
	got2 := par.Claim(maxProcs)
	defer par.Release(got2)

	require.Equal(t, 1, got1, "first prover should claim the single idle remainder core")
	require.Equal(t, 0, got2, "no further cores remain after remainder is claimed")
}

func TestRangePreserves8Alignment(t *testing.T) {
	orig := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(orig)

	for _, procs := range []int{3, 5, 6, 7, 10} {
		runtime.GOMAXPROCS(procs)
		var unaligned atomic.Int64
		var covered atomic.Int64
		par.Range(32768, 1024, func(start, end int) {
			if start&7 != 0 {
				unaligned.Add(1)
			}
			covered.Add(int64(end - start))
		})
		require.Zero(t, unaligned.Load(), "GOMAXPROCS=%d produced unaligned start", procs)
		require.Equal(t, int64(32768), covered.Load(), "GOMAXPROCS=%d did not cover full range", procs)
	}
}
