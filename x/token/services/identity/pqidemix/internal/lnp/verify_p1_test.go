/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func buildValidP1Instance(t *testing.T) (A [][]Poly, u []Poly, proof []byte) {
	t.Helper()

	var seed [32]byte
	seed[0] = 0x42
	A = make([][]Poly, P1Params.NPrime)
	for i := range P1Params.NPrime {
		A[i] = make([]Poly, P1Params.M1)
		for j := range P1Params.M1 {
			PolyUrandom(&A[i][j], ModP, LogModP, seed, uint64(i*P1Params.M1+j+1)) //nolint:gosec // small non-negative index
			PolyRedC(&A[i][j], &A[i][j], ModP)
		}
	}

	// Small witness w satisfying ||w[:16]||^2 <= 109^2 and ||w[16:21]||^2 <= 91^2.
	w := make([]Poly, P1Params.M1)
	for i := range P1Params.M1 {
		for k := range D {
			w[i][k] = int64(((i + k) % 3) - 1)
		}
	}

	// u = -A * w mod 12289 (so A*w + u = 0).
	u = make([]Poly, P1Params.NPrime)
	var prod Poly
	for i := range P1Params.NPrime {
		var acc Poly
		for j := range P1Params.M1 {
			PolyMulModP(&prod, &A[i][j], &w[j])
			for k := range D {
				acc[k] -= prod[k]
			}
		}
		PolyRedC(&u[i], &acc, ModP)
	}

	var err error
	proof, err = ProveP1(A, u, w, nil)
	require.NoError(t, err)
	require.LessOrEqual(t, len(proof), P1Params.MaxProofLen)

	return A, u, proof
}

func TestVerifyP1ValidAndSoundnessRegressions(t *testing.T) {
	A, u, proof := buildValidP1Instance(t)

	// Honest proof verifies.
	require.NoError(t, VerifyP1(A, u, proof, nil))

	// Wrong context must fail.
	require.Error(t, VerifyP1(A, u, proof, []byte("wrong-ctx")))

	// Wrong target u must fail.
	badU := append([]Poly(nil), u...)
	badU[0][0] = redC(badU[0][0]+1, ModP)
	require.Error(t, VerifyP1(A, badU, proof, nil))

	// Wrong matrix A must fail.
	badA := make([][]Poly, len(A))
	for i := range A {
		badA[i] = append([]Poly(nil), A[i]...)
	}
	badA[0][0][0] = redC(badA[0][0][0]+1, ModP)
	require.Error(t, VerifyP1(badA, u, proof, nil))

	// Trailing byte, truncation, and empty proof must fail (patch 0001).
	require.Error(t, VerifyP1(A, u, nil, nil))
	require.Error(t, VerifyP1(A, u, proof[:len(proof)-1], nil))
	require.Error(t, VerifyP1(A, u, append(append([]byte(nil), proof...), 0x00), nil))

	// Bit flips across fixed header (tB, h, tA1, c) and variable tail (hint, z1, z21, z3, z4)
	// must all fail (patches 0006, 0009).
	for _, off := range []int{0, 100, len(proof) / 4, len(proof) / 2, (3 * len(proof)) / 4, len(proof) - 2} {
		tampered := append([]byte(nil), proof...)
		tampered[off] ^= 0x01
		require.Error(t, VerifyP1(A, u, tampered, nil), "bit flip at offset %d should fail", off)
	}

	// Malformed A/u dimensions must return error without panicking.
	require.Error(t, VerifyP1(A[:1], u, proof, nil))
	require.Error(t, VerifyP1(A, u[:1], proof, nil))
}

func TestPolyIsoRingRoundTrip(t *testing.T) {
	var in, out [512]int16
	for i := range in {
		in[i] = int16(((i * 97) % int(ModP)) - int(ModP)/2)
	}
	var vec [8]Poly
	PolyToIsoRing(&vec, &in)
	PolyFromIsoRing(&out, &vec)
	require.Equal(t, in, out)
}

func FuzzVerifyP1(f *testing.F) {
	A, u, proof := buildValidP1Instance(&testing.T{})

	flipped := append([]byte(nil), proof...)
	flipped[len(flipped)/2] ^= 0x01

	f.Add(proof)
	f.Add([]byte{})
	f.Add(proof[:1])
	f.Add(proof[:len(proof)/2])
	f.Add(proof[:len(proof)-1])
	f.Add(append(append([]byte(nil), proof...), 0x00))
	f.Add(flipped)

	f.Fuzz(func(_ *testing.T, data []byte) {
		_ = VerifyP1(A, u, data, nil)
	})
}
