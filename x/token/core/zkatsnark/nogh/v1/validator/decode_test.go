/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func validSpendBytes(t *testing.T) snarktoken.SpendDescription {
	t.Helper()
	s, err := poseidon2.ForCurve(ecc.BLS12_381)
	require.NoError(t, err)
	cm, err := s.RandomFieldElement()
	require.NoError(t, err)

	return snarktoken.SpendDescription{
		CommitmentIn: cm,
	}
}

func validOutputBytes(t *testing.T) snarktoken.OutputDescription {
	t.Helper()
	s, err := poseidon2.ForCurve(ecc.BLS12_381)
	require.NoError(t, err)
	cm, err := s.RandomFieldElement()
	require.NoError(t, err)

	return snarktoken.OutputDescription{
		CommitmentOut: cm,
	}
}

func TestDecodeSpendDescription_Valid(t *testing.T) {
	d := validSpendBytes(t)
	decoded, err := decodeSpendDescription(0, d, ecc.BLS12_381)
	require.NoError(t, err)

	var expectedCommitment fr.Element
	require.NoError(t, expectedCommitment.SetBytesCanonical(d.CommitmentIn))
	require.Zero(t, decoded.Commitment.Cmp(expectedCommitment.BigInt(new(big.Int))))
}

func TestDecodeSpendDescription_NonCanonicalFields(t *testing.T) {
	nonCanonical := make([]byte, 32)
	for i := range nonCanonical {
		nonCanonical[i] = 0xFF
	}

	d := validSpendBytes(t)
	d.CommitmentIn = nonCanonical
	_, err := decodeSpendDescription(0, d, ecc.BLS12_381)
	require.ErrorIs(t, err, ErrInvalidEncoding)
}

func TestDecodeAllSpends_StopsAtFirstFailure(t *testing.T) {
	good := validSpendBytes(t)
	bad := validSpendBytes(t)
	bad.CommitmentIn = make([]byte, 31)

	_, err := decodeAllSpends([]snarktoken.SpendDescription{good, bad}, ecc.BLS12_381)
	require.Error(t, err)
}

func TestDecodeOutputDescription_Valid(t *testing.T) {
	d := validOutputBytes(t)
	decoded, err := decodeOutputDescription(0, d, ecc.BLS12_381)
	require.NoError(t, err)

	var expectedCommitment fr.Element
	require.NoError(t, expectedCommitment.SetBytesCanonical(d.CommitmentOut))
	require.Zero(t, decoded.Commitment.Cmp(expectedCommitment.BigInt(new(big.Int))))
}

func TestDecodeOutputDescription_NonCanonicalFields(t *testing.T) {
	nonCanonical := make([]byte, 32)
	for i := range nonCanonical {
		nonCanonical[i] = 0xFF
	}

	d := validOutputBytes(t)
	d.CommitmentOut = nonCanonical
	_, err := decodeOutputDescription(0, d, ecc.BLS12_381)
	require.ErrorIs(t, err, ErrInvalidEncoding)
}

func TestDecodeAllOutputs_ValidAndStopsAtFailure(t *testing.T) {
	out1 := validOutputBytes(t)
	out2 := validOutputBytes(t)

	decoded, err := decodeAllOutputs([]snarktoken.OutputDescription{out1, out2}, ecc.BLS12_381)
	require.NoError(t, err)
	require.Len(t, decoded, 2)

	bad := validOutputBytes(t)
	bad.CommitmentOut = make([]byte, 31)
	_, err = decodeAllOutputs([]snarktoken.OutputDescription{out1, bad}, ecc.BLS12_381)
	require.Error(t, err)
}

func TestParseTotalValue_RejectsValuesAbove64Bits(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		t.Run(curve.String(), func(t *testing.T) {
			encode := func(v *big.Int) []byte { return v.FillBytes(make([]byte, 32)) }

			got, err := parseTotalValue(curve, encode(big.NewInt(500)))
			require.NoError(t, err)
			require.Equal(t, uint64(500), got)

			maxU64 := new(big.Int).SetUint64(^uint64(0))
			got, err = parseTotalValue(curve, encode(maxU64))
			require.NoError(t, err)
			require.Equal(t, ^uint64(0), got)

			aliased := new(big.Int).Add(big.NewInt(500), new(big.Int).Lsh(big.NewInt(1), 64))
			_, err = parseTotalValue(curve, encode(aliased))
			require.ErrorIs(t, err, ErrInvalidEncoding)
		})
	}
}
