/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package bn254_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/stretchr/testify/require"

	mimcbn254 "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/mimc/bn254"
)

func BenchmarkMiMCHash2(b *testing.B) {
	var a, c fr.Element
	_, err := a.SetRandom()
	require.NoError(b, err)
	_, err = c.SetRandom()
	require.NoError(b, err)

	var sink fr.Element
	for b.Loop() {
		sink, err = mimcbn254.Hash(a, c)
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
		sink, err = mimcbn254.Hash(a, c, r)
		require.NoError(b, err)
	}
	_ = sink
}
