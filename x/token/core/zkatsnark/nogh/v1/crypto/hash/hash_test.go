/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hash_test

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

var allCommitmentSchemes = []string{
	params.CommitmentPoseidon2,
	params.CommitmentMiMC,
	params.CommitmentSHA256,
	params.CommitmentSHA3,
	params.CommitmentKeccak256,
	params.CommitmentPedersen,
}

var allCurves = []ecc.ID{ecc.BLS12_381, ecc.BN254}

func TestFor_AllHashesAndCurves(t *testing.T) {
	t.Parallel()

	for _, curve := range allCurves {
		t.Run(curve.String(), func(t *testing.T) {
			t.Parallel()

			randBytes := make([]byte, 32)
			randBytes[31] = 42
			saltBytes := make([]byte, 32)
			saltBytes[31] = 99

			seenNC := make(map[string]string, len(allCommitmentSchemes))
			seenVH := make(map[string]string, len(allCommitmentSchemes))
			seenTC := make(map[string]string, len(allCommitmentSchemes))

			for _, hf := range allCommitmentSchemes {
				s, err := snarkhash.For(curve, hf)
				require.NoError(t, err, "hash=%s", hf)

				wantLen := params.CommitmentByteLen(hf)
				nc, err := s.NoteCommitment(100, "USD", randBytes)
				require.NoError(t, err)
				require.Len(t, nc, wantLen)
				if !params.IsPedersen(hf) {
					assert.Negative(t, new(big.Int).SetBytes(nc).Cmp(curve.ScalarField()))
				}

				// Determinism.
				nc2, err := s.NoteCommitment(100, "USD", randBytes)
				require.NoError(t, err)
				assert.Equal(t, nc, nc2)

				vh1, err := s.ValueHashUint64(100, saltBytes)
				require.NoError(t, err)
				vh2, err := s.ValueHash(big.NewInt(100).Bytes(), saltBytes)
				require.NoError(t, err)
				assert.Equal(t, vh1, vh2)

				zvh, err := s.ZeroValueHash()
				require.NoError(t, err)
				zvhExplicit, err := s.ValueHashUint64(0, []byte{0})
				require.NoError(t, err)
				assert.Equal(t, zvh, zvhExplicit)

				tc, err := s.TypeCommitment("USD", randBytes)
				require.NoError(t, err)
				require.Len(t, tc, wantLen)

				// Distinct across hash functions.
				if prev, exists := seenNC[string(nc)]; exists {
					t.Errorf("NoteCommitment collision between %s and %s", prev, hf)
				}
				seenNC[string(nc)] = hf

				if prev, exists := seenVH[string(vh1)]; exists {
					t.Errorf("ValueHash collision between %s and %s", prev, hf)
				}
				seenVH[string(vh1)] = hf

				if prev, exists := seenTC[string(tc)]; exists {
					t.Errorf("TypeCommitment collision between %s and %s", prev, hf)
				}
				seenTC[string(tc)] = hf

				// RandomFieldElement produces canonical 32-byte field elements.
				r, err := s.RandomFieldElement()
				require.NoError(t, err)
				require.Len(t, r, 32)
				assert.Negative(t, new(big.Int).SetBytes(r).Cmp(curve.ScalarField()))
			}

			// Empty hash function defaults to poseidon2.
			defSuite, err := snarkhash.For(curve, "")
			require.NoError(t, err)
			p2Suite, err := poseidon2.ForCurve(curve)
			require.NoError(t, err)

			cmDef, err := defSuite.NoteCommitment(100, "USD", randBytes)
			require.NoError(t, err)
			cmP2, err := p2Suite.NoteCommitment(100, "USD", randBytes)
			require.NoError(t, err)
			assert.Equal(t, cmP2, cmDef)
		})
	}
}

func TestFor_Errors(t *testing.T) {
	t.Parallel()

	_, err := snarkhash.For(ecc.BN254, "md5")
	require.Error(t, err)

	_, err = snarkhash.For(ecc.BW6_761, params.CommitmentMiMC)
	require.Error(t, err)

	_, err = snarkhash.For(ecc.BW6_761, params.CommitmentPoseidon2)
	require.Error(t, err)
}

func TestSHA256Compact_ValueHashRejectsOverflow(t *testing.T) {
	t.Parallel()

	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		t.Run(curve.String(), func(t *testing.T) {
			t.Parallel()

			suite, err := snarkhash.For(curve, params.CommitmentSHA256Compact)
			require.NoError(t, err)

			// 2^64 + 7 must be rejected rather than silently truncated to 7.
			overflow := make([]byte, 32)
			overflow[23] = 1 // bit 64
			overflow[31] = 7
			salt := []byte{1, 2, 3, 4}

			_, err = suite.ValueHash(overflow, salt)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "64 bits")
		})
	}
}
