/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir/internal/cuda"
)

func TestGPUDispatchFallback(t *testing.T) {
	// CUDA backend is a scaffold and must report unavailable and fall back cleanly.
	require.False(t, cuda.Available())

	// Small inputs below the GPU dispatch threshold (n < 512 or size < GPUMinDomainSize())
	// must return ok=false on every platform (including -tags metal).
	small := make(polynomial.MultiLin, 16)
	for i := range small {
		small[i].SetUint64(uint64(i + 1))
	}
	coeffs, rel, ok := gpuEncodeBitRevAndHashZeroCopy(small, 6, 2, nil, nil, true)
	require.False(t, ok)
	require.Nil(t, coeffs)
	require.Nil(t, rel)

	// encodeBitRevAndHash must succeed via GPU or CPU fallback on all builds.
	got := encodeBitRevAndHash(small, 6, 2, nil, nil, true)
	defer putFrSlice(got)
	require.Len(t, got, 1<<6)
	var nonZero bool
	for i := range got {
		if !got[i].IsZero() {
			nonZero = true

			break
		}
	}
	require.True(t, nonZero, "encoded codeword should be non-zero")
}

func TestGPUMinDomainSize(t *testing.T) {
	prev := GPUMinDomainSize()
	t.Cleanup(func() { SetGPUMinDomainSize(prev) })

	// Default threshold must be 1 << 16.
	require.Equal(t, 1<<16, prev)

	table := make(polynomial.MultiLin, 1<<15)
	for i := range table {
		table[i].SetUint64(uint64(i + 1))
	}

	// Raising threshold to 2^20 keeps domain 2^16 on CPU.
	SetGPUMinDomainSize(1 << 20)
	require.Equal(t, 1<<20, GPUMinDomainSize())
	coeffs, rel, ok := gpuEncodeBitRevAndHashZeroCopy(table, 16, 4, nil, nil, true)
	require.False(t, ok)
	require.Nil(t, coeffs)
	require.Nil(t, rel)

	// Setting minSize <= 0 disables GPU offload completely.
	for _, disabled := range []int{0, -1} {
		SetGPUMinDomainSize(disabled)
		require.Equal(t, disabled, GPUMinDomainSize())

		coeffs, rel, ok = gpuEncodeBitRevAndHashZeroCopy(table, 16, 4, nil, nil, true)
		require.False(t, ok)
		require.Nil(t, coeffs)
		require.Nil(t, rel)
	}
}
