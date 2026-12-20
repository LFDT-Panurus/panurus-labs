/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"sync/atomic"
	"unsafe"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir/internal/cuda"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir/internal/metal"
)

const defaultGPUMinDomainSize = 1 << 16

var gpuMinDomainSize atomic.Int64

func init() {
	gpuMinDomainSize.Store(defaultGPUMinDomainSize)
}

// SetGPUMinDomainSize sets the minimum RS domain size required to dispatch
// encoding and leaf hashing to a GPU backend. Setting minSize <= 0 disables
// GPU offload completely, forcing the CPU path at runtime.
func SetGPUMinDomainSize(minSize int) {
	gpuMinDomainSize.Store(int64(minSize))
}

// GPUMinDomainSize returns the current minimum RS domain size required for
// GPU offload. A value <= 0 indicates that GPU offload is disabled.
func GPUMinDomainSize() int {
	return int(gpuMinDomainSize.Load())
}

func gpuAvailable() bool {
	return metal.Available() || cuda.Available()
}

func gpuEncodeBitRevAndHash(
	table polynomial.MultiLin,
	logDomain, foldK int,
	level []Digest,
	saltBuf []byte,
	stdForm bool,
) ([]fr.Element, bool) {
	cw, rel, ok := gpuEncodeBitRevAndHashZeroCopy(table, logDomain, foldK, level, saltBuf, stdForm)
	if !ok {
		return nil, false
	}
	coeffs := getFrSlice(len(cw), false)
	copy(coeffs, cw)
	rel()

	return coeffs, true
}

func gpuEncodeBitRevAndHashZeroCopy(
	table polynomial.MultiLin,
	logDomain, foldK int,
	level []Digest,
	saltBuf []byte,
	stdForm bool,
) ([]fr.Element, func(), bool) {
	minSize := GPUMinDomainSize()
	if minSize <= 0 {
		return nil, nil, false
	}
	n := len(table)
	size := 1 << logDomain
	if n < 512 || size < minSize || size < (1<<16) || size <= n || n&(n-1) != 0 || !gpuAvailable() {
		return nil, nil, false
	}
	subDom := domain(n)
	subTwiddles, err := subDom.Twiddles()
	if err != nil {
		return nil, nil, false
	}
	var levelRaw [][32]byte
	if len(level) > 0 {
		levelRaw = unsafe.Slice((*[32]byte)(unsafe.Pointer(&level[0])), len(level))
	}
	if metal.Available() {
		return metal.EncodeBitRevAndHashZeroCopy(table, logDomain, foldK, levelRaw, saltBuf, stdForm, subTwiddles, twiddlePrefix)
	}
	if cuda.Available() {
		return cuda.EncodeBitRevAndHashZeroCopy(table, logDomain, foldK, levelRaw, saltBuf, stdForm, subTwiddles, twiddlePrefix)
	}

	return nil, nil, false
}

// gpuEncodeBitRevAndBuildTreeZeroCopy offloads RS encoding, leaf hashing, and
// internal Merkle level hashing to Metal in a single command buffer when
// available and above the configured minimum domain size.
func gpuEncodeBitRevAndBuildTreeZeroCopy(
	table polynomial.MultiLin,
	logDomain, foldK int,
	slab []Digest,
	saltBuf []byte,
	stdForm bool,
) ([]fr.Element, func(), bool) {
	minSize := GPUMinDomainSize()
	if minSize <= 0 || !metal.Available() || len(slab) == 0 {
		return nil, nil, false
	}
	n := len(table)
	size := 1 << logDomain
	if n < 512 || size < minSize || size < (1<<16) || size <= n || n&(n-1) != 0 {
		return nil, nil, false
	}
	subDom := domain(n)
	subTwiddles, err := subDom.Twiddles()
	if err != nil {
		return nil, nil, false
	}
	var slabRaw [][32]byte
	if len(slab) > 0 {
		slabRaw = unsafe.Slice((*[32]byte)(unsafe.Pointer(&slab[0])), len(slab))
	}
	cw, _, rel, ok := metal.EncodeBitRevAndBuildTreeZeroCopy(table, logDomain, foldK, slabRaw, saltBuf, stdForm, subTwiddles, twiddlePrefix)
	if !ok {
		return nil, nil, false
	}

	return cw, rel, true
}
