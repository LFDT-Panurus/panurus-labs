/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package par_test

import (
	"math"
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
