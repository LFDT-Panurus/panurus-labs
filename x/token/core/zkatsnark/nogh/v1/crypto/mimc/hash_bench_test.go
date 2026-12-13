/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mimc_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/mimc"
)

func BenchmarkMiMCHash2(b *testing.B) {
	var a, c fr.Element
	_, err := a.SetRandom()
	require.NoError(b, err)
	_, err = c.SetRandom()
	require.NoError(b, err)

	var sink fr.Element
	for b.Loop() {
		sink, err = mimc.Hash(a, c)
		require.NoError(b, err)
	}
	_ = sink
}

func BenchmarkMiMCHash3(b *testing.B) {
	var a, c, r fr.Element
	_, err := a.SetRandom()
	require.NoError(b, err)
	_, err = c.SetRandom()
	require.NoError(b, err)
	_, err = r.SetRandom()
	require.NoError(b, err)

	var sink fr.Element
	for b.Loop() {
		sink, err = mimc.Hash(a, c, r)
		require.NoError(b, err)
	}
	_ = sink
}

func BenchmarkTokenTypeBytes(b *testing.B) {
	var sink []byte
	for b.Loop() {
		sink = mimc.TokenTypeBytes("USD")
	}
	_ = sink
}

func BenchmarkMiMCSuite(b *testing.B) {
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		suite, err := mimc.ForCurve(curve)
		require.NoError(b, err)
		randBytes, err := suite.RandomFieldElement()
		require.NoError(b, err)

		b.Run(curve.String()+"/TypeCommitment", func(b *testing.B) {
			var sink []byte
			for b.Loop() {
				sink, err = suite.TypeCommitment("USD", randBytes)
				require.NoError(b, err)
			}
			_ = sink
		})

		b.Run(curve.String()+"/NoteCommitment", func(b *testing.B) {
			var sink []byte
			for b.Loop() {
				sink, err = suite.NoteCommitment(100, "USD", randBytes)
				require.NoError(b, err)
			}
			_ = sink
		})
	}
}
