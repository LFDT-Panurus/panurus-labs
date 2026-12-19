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
