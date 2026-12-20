//go:build darwin && arm64 && metal && cgo

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir/internal/metal"
)

func TestMetalEncodeBitRevAndHashMatchesCPU(t *testing.T) {
	require.True(t, metal.Available(), "Metal device should initialize on Apple Silicon")

	prev := GPUMinDomainSize()
	SetGPUMinDomainSize(1 << 16)
	t.Cleanup(func() { SetGPUMinDomainSize(prev) })

	for _, tc := range []struct {
		name      string
		logN      int
		logDomain int
		foldK     int
		salted    bool
		stdForm   bool
	}{
		{"n15_d16_std_salted", 15, 16, 4, true, true},
		{"n15_d16_std_unsalted", 15, 16, 4, false, true},
		{"n15_d16_mont_unsalted", 15, 16, 4, false, false},
		{"n16_d17_std_salted", 16, 17, 4, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 1 << tc.logN
			size := 1 << tc.logDomain
			nbLeaves := size >> tc.foldK

			table := make(polynomial.MultiLin, n)
			for i := range table {
				_, err := table[i].SetRandom()
				require.NoError(t, err)
			}
			var salt []byte
			if tc.salted {
				salt = make([]byte, SaltSize*nbLeaves)
				_, err := rand.Read(salt)
				require.NoError(t, err)
			}

			gotLevel := make([]Digest, nbLeaves)
			gotCoeffs, ok := gpuEncodeBitRevAndHash(table, tc.logDomain, tc.foldK, gotLevel, salt, tc.stdForm)
			require.True(t, ok, "gpuEncodeBitRevAndHash should succeed")
			defer putFrSlice(gotCoeffs)

			// Compare against CPU reference (encodeBitRevStd/encodeBitRev + hashBitRevBlock).
			wantCoeffs := encodeBitRevCPU(table, tc.logDomain, tc.stdForm)
			defer putFrSlice(wantCoeffs)
			require.Equal(t, wantCoeffs, gotCoeffs, "codeword mismatch")

			wantLevel := make([]Digest, nbLeaves)
			hashBitRevBlock(wantLevel, wantCoeffs, tc.foldK, tc.logDomain-tc.foldK, 0, nbLeaves, salt, tc.stdForm)
			require.Equal(t, wantLevel, gotLevel, "Merkle leaf digest mismatch")
		})
	}
}

func encodeBitRevCPU(table polynomial.MultiLin, logDomain int, stdForm bool) []fr.Element {
	// Temporarily force CPU path by running the exact CPU hypercube+FFT logic on a copy.
	n := len(table)
	size := 1 << logDomain
	coeffs := getFrSlice(size, false)
	copy(coeffs[:n], table)
	c := coeffs[:n]
	for half := n / 2; half >= 1; half /= 2 {
		for off := 0; off < n; off += 2 * half {
			for i := off; i < off+half; i++ {
				c[i+half].Sub(&c[i+half], &c[i])
			}
		}
	}
	bitReversePar(c)
	if stdForm {
		fromMontLazy(c)
	}
	subDom := domain(n)
	subTwiddles, _ := subDom.Twiddles()
	numBlocks := size / n
	k := 0
	for 1<<k < numBlocks {
		k++
	}
	for s := range k {
		blocks := 1 << s
		blkSize := size >> s
		half := blkSize >> 1
		tw := twiddlePrefix(logDomain-s, n)
		for b := range blocks {
			base := b * blkSize
			coeffs[base+half] = coeffs[base]
			mulVecLazy(coeffs[base+half+1:base+half+n], coeffs[base+1:base+n], tw[1:n])
		}
	}
	for b := range numBlocks {
		difFFTLazy(coeffs[b*n:(b+1)*n], subTwiddles, 0)
	}

	return coeffs
}

func TestMetalGPUThresholdControl(t *testing.T) {
	require.True(t, metal.Available(), "Metal device should initialize on Apple Silicon")

	prev := GPUMinDomainSize()
	t.Cleanup(func() { SetGPUMinDomainSize(prev) })

	table := make(polynomial.MultiLin, 1<<15)
	for i := range table {
		table[i].SetUint64(uint64(i + 1))
	}

	// Default threshold (1 << 16) engages Metal GPU offload for 2^16 domains.
	require.Equal(t, 1<<16, prev)
	cw, rel, ok := gpuEncodeBitRevAndHashZeroCopy(table, 16, 4, nil, nil, true)
	require.True(t, ok, "domain 2^16 should dispatch to GPU at default threshold 2^16")
	require.Len(t, cw, 1<<16)
	require.NotNil(t, rel)
	rel()

	// Raising threshold to 1 << 20 keeps 2^16 domain on CPU.
	SetGPUMinDomainSize(1 << 20)
	cw, rel, ok = gpuEncodeBitRevAndHashZeroCopy(table, 16, 4, nil, nil, true)
	require.False(t, ok, "domain 2^16 should not dispatch to GPU when threshold is 2^20")
	require.Nil(t, cw)
	require.Nil(t, rel)

	// Setting threshold to 0 disables GPU offload completely.
	SetGPUMinDomainSize(0)
	cw, rel, ok = gpuEncodeBitRevAndHashZeroCopy(table, 16, 4, nil, nil, true)
	require.False(t, ok, "GPU offload must be disabled when threshold is 0")
	require.Nil(t, cw)
	require.Nil(t, rel)
}

func TestMetalReleasedBufferZeroed(t *testing.T) {
	require.True(t, metal.Available(), "Metal device should initialize on Apple Silicon")

	prev := GPUMinDomainSize()
	SetGPUMinDomainSize(1 << 16)
	t.Cleanup(func() { SetGPUMinDomainSize(prev) })

	for _, tc := range []struct {
		name      string
		logN      int
		logDomain int
	}{
		{"d16", 15, 16},
		{"d17", 16, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := make(polynomial.MultiLin, 1<<tc.logN)
			for i := range table {
				_, err := table[i].SetRandom()
				require.NoError(t, err)
			}

			cw, rel, ok := gpuEncodeBitRevAndHashZeroCopy(table, tc.logDomain, 4, nil, nil, true)
			require.True(t, ok)
			require.Len(t, cw, 1<<tc.logDomain)
			require.NotNil(t, rel)

			// Confirm the codeword buffer holds non-zero data before release.
			var nonZero bool
			for i := range cw {
				if !cw[i].IsZero() {
					nonZero = true

					break
				}
			}
			require.True(t, nonZero, "expected non-zero codeword before release")

			// Release wipes the backing unified-memory buffer before returning it to the pool.
			rel()
			for i := range cw {
				require.True(t, cw[i].IsZero(), "released Metal buffer element %d was not zeroed", i)
			}

			// Second release must be a safe no-op.
			rel()
		})
	}
}

func TestMetalEncodeBitRevAndBuildTreeMatchesCPU(t *testing.T) {
	require.True(t, metal.Available(), "Metal device should initialize on Apple Silicon")

	for _, tc := range []struct {
		name      string
		logN      int
		logDomain int
		foldK     int
		salted    bool
		stdForm   bool
		prealloc  bool
	}{
		{"n15_d16_k4_std_salted_prealloc", 15, 16, 4, true, true, true},
		{"n15_d16_k4_std_unsalted_prealloc", 15, 16, 4, false, true, true},
		{"n15_d16_k4_mont_salted_alloc", 15, 16, 4, true, false, false},
		{"n15_d16_k4_mont_unsalted_alloc", 15, 16, 4, false, false, false},
		{"n15_d16_k2_std_salted_prealloc", 15, 16, 2, true, true, true},
		{"n16_d17_k4_std_salted_alloc", 16, 17, 4, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 1 << tc.logN
			size := 1 << tc.logDomain
			nbLeaves := size >> tc.foldK

			table := make(polynomial.MultiLin, n)
			for i := range table {
				_, err := table[i].SetRandom()
				require.NoError(t, err)
			}
			var salt []byte
			if tc.salted {
				salt = make([]byte, SaltSize*nbLeaves)
				_, err := rand.Read(salt)
				require.NoError(t, err)
			}

			subDom := domain(n)
			subTwiddles, err := subDom.Twiddles()
			require.NoError(t, err)

			var slabDst [][32]byte
			if tc.prealloc {
				slabDst = make([][32]byte, 2*nbLeaves-1)
			}

			gotCoeffs, gotSlab, rel, ok := metal.EncodeBitRevAndBuildTreeZeroCopy(
				table, tc.logDomain, tc.foldK, slabDst, salt, tc.stdForm, subTwiddles, twiddlePrefix,
			)
			require.True(t, ok, "EncodeBitRevAndBuildTreeZeroCopy should succeed")
			require.NotNil(t, rel)
			require.Len(t, gotCoeffs, size)
			require.Len(t, gotSlab, 2*nbLeaves-1)

			// Compare codeword against CPU reference.
			wantCoeffs := encodeBitRevCPU(table, tc.logDomain, tc.stdForm)
			defer putFrSlice(wantCoeffs)
			require.Equal(t, wantCoeffs, gotCoeffs, "codeword mismatch")

			// Compare full Merkle tree slab (every leaf, every internal node, and root)
			// byte-for-byte against CPU newMerkleTreeFromBitRevCodewords / buildMerkleLevelsFromSlab.
			wantTree := newMerkleTreeFromBitRevCodewords([][]fr.Element{wantCoeffs}, tc.foldK, salt, tc.stdForm)
			require.Len(t, wantTree.slab, len(gotSlab))
			for i := range wantTree.slab {
				require.Equal(t, wantTree.slab[i], Digest(gotSlab[i]), "Merkle slab digest mismatch at index %d", i)
			}
			require.Equal(t, wantTree.root(), Digest(gotSlab[len(gotSlab)-1]), "Merkle root mismatch")

			// Verify release wipes the unified-memory codeword buffer and is idempotent.
			rel()
			for i := range gotCoeffs {
				require.True(t, gotCoeffs[i].IsZero(), "released Metal buffer element %d was not zeroed", i)
			}
			rel()
		})
	}
}

func BenchmarkMetalEncodeAndHash(b *testing.B) {
	require.True(b, metal.Available(), "Metal device should initialize on Apple Silicon")

	for _, tc := range []struct {
		name      string
		logN      int
		logDomain int
		foldK     int
	}{
		{"n17_d20_k4", 17, 20, 4},
		{"n18_d21_k4", 18, 21, 4},
	} {
		b.Run(tc.name, func(b *testing.B) {
			n := 1 << tc.logN
			size := 1 << tc.logDomain
			nbLeaves := size >> tc.foldK

			table := make(polynomial.MultiLin, n)
			for i := range table {
				_, err := table[i].SetRandom()
				require.NoError(b, err)
			}
			salt := make([]byte, SaltSize*nbLeaves)
			_, err := rand.Read(salt)
			require.NoError(b, err)

			subDom := domain(n)
			subTwiddles, err := subDom.Twiddles()
			require.NoError(b, err)

			level := make([][32]byte, nbLeaves)

			// Warm up twiddle cache and GPU buffers.
			cw, rel, ok := metal.EncodeBitRevAndHashZeroCopy(table, tc.logDomain, tc.foldK, level, salt, true, subTwiddles, twiddlePrefix)
			require.True(b, ok)
			require.Len(b, cw, size)
			rel()

			b.ResetTimer()
			for range b.N {
				cw, rel, ok := metal.EncodeBitRevAndHashZeroCopy(table, tc.logDomain, tc.foldK, level, salt, true, subTwiddles, twiddlePrefix)
				if !ok {
					b.Fatal("EncodeBitRevAndHashZeroCopy failed")
				}
				_ = cw
				rel()
			}
		})
	}
}

func BenchmarkMetalEncodeAndBuildTree(b *testing.B) {
	require.True(b, metal.Available(), "Metal device should initialize on Apple Silicon")

	for _, tc := range []struct {
		name      string
		logN      int
		logDomain int
		foldK     int
	}{
		{"n17_d20_k4", 17, 20, 4},
		{"n18_d21_k4", 18, 21, 4},
	} {
		b.Run(tc.name, func(b *testing.B) {
			n := 1 << tc.logN
			size := 1 << tc.logDomain
			nbLeaves := size >> tc.foldK

			table := make(polynomial.MultiLin, n)
			for i := range table {
				_, err := table[i].SetRandom()
				require.NoError(b, err)
			}
			salt := make([]byte, SaltSize*nbLeaves)
			_, err := rand.Read(salt)
			require.NoError(b, err)

			subDom := domain(n)
			subTwiddles, err := subDom.Twiddles()
			require.NoError(b, err)

			slab := make([][32]byte, 2*nbLeaves-1)

			// Warm up twiddle cache and GPU buffers.
			cw, _, rel, ok := metal.EncodeBitRevAndBuildTreeZeroCopy(table, tc.logDomain, tc.foldK, slab, salt, true, subTwiddles, twiddlePrefix)
			require.True(b, ok)
			require.Len(b, cw, size)
			rel()

			b.ResetTimer()
			for range b.N {
				cw, _, rel, ok := metal.EncodeBitRevAndBuildTreeZeroCopy(table, tc.logDomain, tc.foldK, slab, salt, true, subTwiddles, twiddlePrefix)
				if !ok {
					b.Fatal("EncodeBitRevAndBuildTreeZeroCopy failed")
				}
				_ = cw
				rel()
			}
		})
	}
}
