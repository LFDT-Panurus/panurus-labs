/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package edwards_test

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
)

func TestGenerators_ValidAndDistinct(t *testing.T) {
	t.Parallel()

	for _, id := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		t.Run(id.String(), func(t *testing.T) {
			t.Parallel()
			s, err := edwards.ForCurve(id)
			require.NoError(t, err)

			v, tg, r := s.Generators()
			require.NoError(t, s.CheckPoint(v))
			require.NoError(t, s.CheckPoint(tg))
			require.NoError(t, s.CheckPoint(r))

			assert.NotEqual(t, v, tg)
			assert.NotEqual(t, v, r)
			assert.NotEqual(t, tg, r)
		})
	}
}

func TestCommitments_ValidOnCurveAndHomomorphic(t *testing.T) {
	t.Parallel()

	for _, id := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		t.Run(id.String(), func(t *testing.T) {
			t.Parallel()
			s, err := edwards.ForCurve(id)
			require.NoError(t, err)

			r, err := s.RandomScalar()
			require.NoError(t, err)
			tok := s.FieldElement([]byte("USD"))

			nc := s.NoteCommit(42, tok, r)
			require.Len(t, nc, 64)
			_, _, err = s.CheckPointBytes(nc)
			require.NoError(t, err)

			tc := s.TypeCommit(tok, r)
			require.Len(t, tc, 64)
			_, _, err = s.CheckPointBytes(tc)
			require.NoError(t, err)

			vc := s.ValueCommitUint64(42, r)
			require.Len(t, vc, 64)
			_, _, err = s.CheckPointBytes(vc)
			require.NoError(t, err)

			vc2 := s.ValueCommit(big.NewInt(42).Bytes(), r)
			assert.Equal(t, vc, vc2)

			zvc := s.ZeroValueCommit()
			require.Len(t, zvc, 64)
			assert.Equal(t, s.ValueCommitUint64(0, []byte{0}), zvc)
		})
	}
}

func TestCheckPointBytes_RejectsMalformed(t *testing.T) {
	t.Parallel()

	s, err := edwards.ForCurve(ecc.BLS12_381)
	require.NoError(t, err)

	// Wrong length
	_, _, err = s.CheckPointBytes(make([]byte, 32))
	require.Error(t, err)

	// Off-curve point (1, 1)
	off := make([]byte, 64)
	off[31] = 1
	off[63] = 1
	_, _, err = s.CheckPointBytes(off)
	require.Error(t, err)

	// Non-canonical X (>= modulus)
	nonCanon := make([]byte, 64)
	for i := range 32 {
		nonCanon[i] = 0xff
	}
	nonCanon[63] = 1
	_, _, err = s.CheckPointBytes(nonCanon)
	require.Error(t, err)

	// Unsupported curve
	_, err = edwards.ForCurve(ecc.BW6_761)
	require.Error(t, err)
}
