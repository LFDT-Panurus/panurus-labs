/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

type maskPoolTestCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *maskPoolTestCircuit) Define(api frontend.API) error {
	sq := api.Mul(c.X, c.X)
	api.AssertIsEqual(api.Add(sq, c.X, 5), c.Y)

	return nil
}

func compileMaskPoolCircuit(t *testing.T) (*cs.SparseR1CS, witness.Witness, fr.Vector) {
	t.Helper()

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &maskPoolTestCircuit{})
	require.NoError(t, err)
	spr := ccs.(*cs.SparseR1CS)

	assignment := &maskPoolTestCircuit{X: 3, Y: 17}
	fullW, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	require.NoError(t, err)
	pubW, err := fullW.Public()
	require.NoError(t, err)
	public := pubW.Vector().(fr.Vector)

	return spr, fullW, public
}

func waitForMaskPoolLen(t *testing.T, pk *ProvingKey, want int) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if pk.maskPoolLen() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	require.GreaterOrEqual(t, pk.maskPoolLen(), want, "timed out waiting for mask pool to fill")
}

func TestMaskPoolDefaultDisabledAndSetupOptions(t *testing.T) {
	require.Equal(t, 0, DefaultMaskPoolCapacity())

	spr, fullW, public := compileMaskPoolCircuit(t)

	// Default Setup leaves mask pool disabled.
	pkDefault, vkDefault, err := Setup(spr, UniqueDecoding)
	require.NoError(t, err)
	assert.Equal(t, 0, pkDefault.maskPoolLen())
	assert.Equal(t, int64(0), activeMaskPools.Load())

	proof, err := Prove(spr, pkDefault, fullW)
	require.NoError(t, err)
	require.NoError(t, Verify(proof, vkDefault, public))
	proof.Release()

	// Explicit SetupOptions.MaskPoolCapacity enables the pool.
	pkOpt, vkOpt, err := SetupWithOptions(spr, nil, SetupOptions{
		Regime:           UniqueDecoding,
		MaskPoolCapacity: 2,
	})
	require.NoError(t, err)
	defer pkOpt.DisableMaskPool()

	waitForMaskPoolLen(t, pkOpt, 2)
	assert.Equal(t, 2, pkOpt.maskPoolLen())

	proof, err = Prove(spr, pkOpt, fullW)
	require.NoError(t, err)
	require.NoError(t, Verify(proof, vkOpt, public))
	proof.Release()

	// Package-wide default capacity applies when SetupOptions.MaskPoolCapacity == 0.
	SetDefaultMaskPoolCapacity(2)
	defer SetDefaultMaskPoolCapacity(0)
	require.Equal(t, 2, DefaultMaskPoolCapacity())

	pkGlobal, vkGlobal, err := Setup(spr, UniqueDecoding)
	require.NoError(t, err)
	defer pkGlobal.DisableMaskPool()

	waitForMaskPoolLen(t, pkGlobal, 2)
	assert.Equal(t, 2, pkGlobal.maskPoolLen())

	proof, err = Prove(spr, pkGlobal, fullW)
	require.NoError(t, err)
	require.NoError(t, Verify(proof, vkGlobal, public))
	proof.Release()

	// Negative SetupOptions.MaskPoolCapacity explicitly opts out of global default.
	pkOptOut, _, err := SetupWithOptions(spr, nil, SetupOptions{
		Regime:           UniqueDecoding,
		MaskPoolCapacity: -1,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, pkOptOut.maskPoolLen())

	// Negative SetDefaultMaskPoolCapacity clamps to 0.
	SetDefaultMaskPoolCapacity(-5)
	assert.Equal(t, 0, DefaultMaskPoolCapacity())
}

func TestMaskPoolLifecycleAndNoGoroutineLeak(t *testing.T) {
	spr, fullW, public := compileMaskPoolCircuit(t)
	pk, vk, err := Setup(spr, UniqueDecoding)
	require.NoError(t, err)

	// Warm up any one-time package worker pools (e.g. par.initPool) before
	// measuring the baseline goroutine count.
	warmProof, err := Prove(spr, pk, fullW)
	require.NoError(t, err)
	require.NoError(t, Verify(warmProof, vk, public))
	warmProof.Release()

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// Enable -> fill -> resize -> re-enable -> disable.
	pk.EnableMaskPool(2)
	waitForMaskPoolLen(t, pk, 2)

	// Idempotent call at same capacity should keep pool intact.
	pk.EnableMaskPool(2)
	assert.Equal(t, 2, pk.maskPoolLen())

	// Resize upward.
	pk.EnableMaskPool(4)
	waitForMaskPoolLen(t, pk, 4)

	// Resize downward.
	pk.EnableMaskPool(1)
	waitForMaskPoolLen(t, pk, 1)

	// Disable via capacity <= 0.
	pk.EnableMaskPool(0)
	assert.Equal(t, 0, pk.maskPoolLen())
	assert.Equal(t, int64(0), activeMaskPools.Load())

	// Re-enable and disable explicitly (including idempotent second DisableMaskPool).
	pk.EnableMaskPool(3)
	waitForMaskPoolLen(t, pk, 3)

	pk.DisableMaskPool()
	pk.DisableMaskPool()
	assert.Equal(t, 0, pk.maskPoolLen())
	assert.Equal(t, int64(0), activeMaskPools.Load())

	// Confirm popped result is empty after disable.
	seed, cm, ok := pk.popMask()
	assert.False(t, ok)
	assert.Nil(t, seed)
	assert.Nil(t, cm)

	// Wait briefly for scheduler to reap exited goroutines and check for leaks.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), baseGoroutines, "mask pool goroutine leaked after DisableMaskPool")
}

func TestMaskPoolFreshness(t *testing.T) {
	spr, fullW, public := compileMaskPoolCircuit(t)
	pk, vk, err := Setup(spr, UniqueDecoding)
	require.NoError(t, err)
	pk.EnableMaskPool(4)
	defer pk.DisableMaskPool()

	waitForMaskPoolLen(t, pk, 4)

	const numProofs = 8
	seenRoots := make(map[whir.Digest]struct{}, numProofs)
	for i := range numProofs {
		proof, err := Prove(spr, pk, fullW)
		require.NoError(t, err, "proof %d failed", i)
		require.NoError(t, Verify(proof, vk, public), "verify %d failed", i)

		root := proof.Opening.MaskRoot
		_, dup := seenRoots[root]
		require.False(t, dup, "duplicate MaskRoot detected on proof %d", i)
		seenRoots[root] = struct{}{}

		proof.Release()
	}
	assert.Len(t, seenRoots, numProofs)
}

func TestMaskPoolConcurrentProveVerifyAndBurstFallback(t *testing.T) {
	spr, fullW, public := compileMaskPoolCircuit(t)
	pk, vk, err := Setup(spr, UniqueDecoding)
	require.NoError(t, err)

	// Small pool capacity (2) under a larger concurrent burst (12 goroutines)
	// exercises both pooled fast-path consumption and seamless on-demand fallback
	// when the pool is drained.
	pk.EnableMaskPool(2)
	defer pk.DisableMaskPool()

	waitForMaskPoolLen(t, pk, 2)

	const workers = 12
	type result struct {
		root whir.Digest
		err  error
	}
	results := make([]result, workers)

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			<-start
			proof, err := Prove(spr, pk, fullW)
			if err != nil {
				results[idx].err = err

				return
			}
			defer proof.Release()
			if err := Verify(proof, vk, public); err != nil {
				results[idx].err = err

				return
			}
			results[idx].root = proof.Opening.MaskRoot
		}(i)
	}
	close(start)
	wg.Wait()

	seenRoots := make(map[whir.Digest]struct{}, workers)
	for i, r := range results {
		require.NoError(t, r.err, "worker %d failed", i)
		_, dup := seenRoots[r.root]
		require.False(t, dup, "worker %d reused MaskRoot", i)
		seenRoots[r.root] = struct{}{}
	}
	assert.Len(t, seenRoots, workers)
}
