//go:build cuda && cgo

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package cuda provides the CUDA GPU backend scaffold for WHIR RS encoding and
// Merkle leaf hashing, enabled with -tags cuda (and CGO_ENABLED=1).
//
// Status: scaffold only — Available currently returns false and all entry points
// fall back to CPU until the CUDA C/PTX kernels and CGo/nvcc linkage are added.
//
// Kernel & ABI contract (mirrors whir/internal/metal):
//   - Field representation: BN254 scalar field element [4]uint64 little-endian,
//     identical in memory to 8 little-endian uint32 limbs.
//   - Pipeline stages for EncodeBitRevAndHashZeroCopy:
//     1. Hypercube transform (radix-4 / radix-2 / shared-memory 512-element block)
//     2. Bit-reversal and optional FromMont conversion (when stdForm == true)
//     3. Pruned RS expansion stages using expandTwiddles (twPrefixFn(logDomain-s, n))
//     4. DIF FFT over each size-n block using subTwiddles and a 511-element
//     shared-memory twiddle table for the bottom 9 stages (block size 512)
//     5. Optional SHA-256 Merkle leaf hashing when len(levelDst) > 0
//   - Concurrency: wrap blocking GPU waits (cudaStreamSynchronize) with
//     par.Suspend() / par.Resume() so Go worker goroutines do not starve CPU
//     parallel tasks.
//   - Memory & security: the returned release function MUST be idempotent,
//     wipe the codeword buffer (zero secret witness evaluations) before
//     returning it to the pinned/managed pool, and wipe scratch/salt buffers
//     before returning them.
package cuda

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

// Available reports whether the CUDA GPU backend is enabled and initialized.
// Returns false until the CUDA kernels and driver linkage are implemented.
func Available() bool { return false }

// EncodeBitRevAndHash executes WHIR RS encoding (and optional leaf hashing) on
// a CUDA GPU, writing results into coeffsDst and levelDst.
// Returns false when the CUDA backend is unavailable so the caller falls back
// to CPU execution.
func EncodeBitRevAndHash(
	_ []fr.Element,
	_ []fr.Element,
	_, _ int,
	_ [][32]byte,
	_ []byte,
	_ bool,
	_ [][]fr.Element,
	_ func(logDom, n int) []fr.Element,
) bool {
	return false
}

// EncodeBitRevAndHashZeroCopy executes WHIR RS encoding (and optional leaf
// hashing) on a CUDA GPU, returning a slice backed by pinned/managed host-visible
// memory along with an idempotent release function that wipes and returns the
// buffer to the CUDA pool.
// Returns (nil, nil, false) when the CUDA backend is unavailable.
func EncodeBitRevAndHashZeroCopy(
	_ []fr.Element,
	_, _ int,
	_ [][32]byte,
	_ []byte,
	_ bool,
	_ [][]fr.Element,
	_ func(logDom, n int) []fr.Element,
) ([]fr.Element, func(), bool) {
	return nil, nil, false
}
