/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package poseidon2_test

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381fr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	poseidon2bn254 "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2/bn254"
)

func TestHashDeterminismAndSensitivity(t *testing.T) {
	var a, b, c, bPrime bls12381fr.Element
	a.SetUint64(42)
	b.SetUint64(1337)
	c.SetUint64(9999)
	bPrime.SetUint64(1338)

	out1, err := poseidon2.Hash(a, b, c)
	require.NoError(t, err)
	out2, err := poseidon2.Hash(a, b, c)
	require.NoError(t, err)
	require.Equal(t, out1.Bytes(), out2.Bytes())

	out3, err := poseidon2.Hash(a, bPrime, c)
	require.NoError(t, err)
	require.NotEqual(t, out1.Bytes(), out3.Bytes())

	outLen2, err := poseidon2.Hash(a, b)
	require.NoError(t, err)
	require.NotEqual(t, out1.Bytes(), outLen2.Bytes())
}

func TestHashInputCountBoundaries(t *testing.T) {
	_, err := poseidon2.Hash()
	require.ErrorIs(t, err, poseidon2.ErrInvalidInputCount)

	tooMany := make([]bls12381fr.Element, poseidon2.MaxInputs+1)
	_, err = poseidon2.Hash(tooMany...)
	require.ErrorIs(t, err, poseidon2.ErrInvalidInputCount)

	atLimit := make([]bls12381fr.Element, poseidon2.MaxInputs)
	for i := range atLimit {
		atLimit[i].SetUint64(uint64(i + 1))
	}
	_, err = poseidon2.Hash(atLimit...)
	require.NoError(t, err)

	_, err = poseidon2bn254.Hash()
	require.ErrorIs(t, err, poseidon2bn254.ErrInvalidInputCount)
	tooManyBN := make([]bn254fr.Element, poseidon2bn254.MaxInputs+1)
	_, err = poseidon2bn254.Hash(tooManyBN...)
	require.ErrorIs(t, err, poseidon2bn254.ErrInvalidInputCount)
}

type poseidon2TestCircuit struct {
	In  []frontend.Variable
	Out frontend.Variable `gnark:",public"`
}

func (c *poseidon2TestCircuit) Define(api frontend.API) error {
	h, err := gadgets.HashCircuit(api, c.In...)
	if err != nil {
		return err
	}
	api.AssertIsEqual(h, c.Out)

	return nil
}

func TestPoseidon2CrossConsistency_BLS12381_And_BN254(t *testing.T) {
	for _, numInputs := range []int{1, 2, 3, 7} {
		t.Run(fmt.Sprintf("BLS12-381/%d_inputs", numInputs), func(t *testing.T) {
			cs, err := frontend.Compile(
				ecc.BLS12_381.ScalarField(),
				r1cs.NewBuilder,
				&poseidon2TestCircuit{In: make([]frontend.Variable, numInputs)},
			)
			require.NoError(t, err)
			t.Logf("Poseidon2 BLS12-381 (%d inputs): %d R1CS constraints", numInputs, cs.GetNbConstraints())

			for range 10 {
				ins := make([]bls12381fr.Element, numInputs)
				vars := make([]frontend.Variable, numInputs)
				for i := range ins {
					_, err := ins[i].SetRandom()
					require.NoError(t, err)
					vars[i] = ins[i]
				}
				nativeOut, err := poseidon2.Hash(ins...)
				require.NoError(t, err)

				w, err := frontend.NewWitness(&poseidon2TestCircuit{In: vars, Out: nativeOut}, ecc.BLS12_381.ScalarField())
				require.NoError(t, err)
				require.NoError(t, cs.IsSolved(w))
			}
		})

		t.Run(fmt.Sprintf("BN254/%d_inputs", numInputs), func(t *testing.T) {
			cs, err := frontend.Compile(
				ecc.BN254.ScalarField(),
				r1cs.NewBuilder,
				&poseidon2TestCircuit{In: make([]frontend.Variable, numInputs)},
			)
			require.NoError(t, err)
			t.Logf("Poseidon2 BN254 (%d inputs): %d R1CS constraints", numInputs, cs.GetNbConstraints())

			for range 10 {
				ins := make([]bn254fr.Element, numInputs)
				vars := make([]frontend.Variable, numInputs)
				for i := range ins {
					_, err := ins[i].SetRandom()
					require.NoError(t, err)
					vars[i] = ins[i]
				}
				nativeOut, err := poseidon2bn254.Hash(ins...)
				require.NoError(t, err)

				w, err := frontend.NewWitness(&poseidon2TestCircuit{In: vars, Out: nativeOut}, ecc.BN254.ScalarField())
				require.NoError(t, err)
				require.NoError(t, cs.IsSolved(w))
			}
		})
	}
}

type compressSuiteTestCircuit struct {
	Value          frontend.Variable
	TokenType      frontend.Variable
	Randomness     frontend.Variable
	ValueSalt      frontend.Variable
	TypeRandomness frontend.Variable
	NoteCM         frontend.Variable `gnark:",public"`
	ValueHash      frontend.Variable `gnark:",public"`
	TypeCM         frontend.Variable `gnark:",public"`
}

func (c *compressSuiteTestCircuit) Define(api frontend.API) error {
	cm, err := gadgets.NoteCommitmentCircuit(api, c.Value, c.TokenType, c.Randomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(cm, c.NoteCM)

	vh, err := gadgets.ValueHashCircuit(api, c.Value, c.ValueSalt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(vh, c.ValueHash)

	tc, err := gadgets.TypeCommitmentCircuit(api, c.TokenType, c.TypeRandomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.TypeCM)

	return nil
}

func TestSuiteAndDomainSeparation(t *testing.T) {
	maxTokenType := new(big.Int).Lsh(big.NewInt(1), 248)
	domVH := poseidon2.DomainValueHashShift()
	domNC := poseidon2.DomainNoteCommitShift()

	require.Positive(t, domVH.Cmp(maxTokenType), "DomainValueHashShift must exceed 2^248 (disjoint from TokenType)")
	require.Positive(t, domNC.Cmp(maxTokenType), "DomainNoteCommitShift must exceed 2^248 (disjoint from TokenType)")
	require.NotEqual(t, 0, domVH.Cmp(domNC))

	_, err := poseidon2.ForCurve(ecc.BW6_761)
	require.Error(t, err)

	for _, curve := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		s, err := poseidon2.ForCurve(curve)
		require.NoError(t, err)

		salt1, err := s.RandomFieldElement()
		require.NoError(t, err)
		salt2, err := s.RandomFieldElement()
		require.NoError(t, err)
		randBytes, err := s.RandomFieldElement()
		require.NoError(t, err)
		trBytes, err := s.RandomFieldElement()
		require.NoError(t, err)

		vh1, err := s.ValueHashUint64(42, salt1)
		require.NoError(t, err)
		vh1b, err := s.ValueHash(big.NewInt(42).Bytes(), salt1)
		require.NoError(t, err)
		require.Equal(t, vh1, vh1b)

		vh2, err := s.ValueHashUint64(42, salt2)
		require.NoError(t, err)
		require.NotEqual(t, vh1, vh2)

		zeroVH, err := s.ZeroValueHash()
		require.NoError(t, err)
		zeroVH2, err := s.ValueHashUint64(0, make([]byte, 32))
		require.NoError(t, err)
		require.Equal(t, zeroVH, zeroVH2)

		cm, err := s.NoteCommitment(42, "USD", randBytes)
		require.NoError(t, err)
		tc, err := s.TypeCommitment("USD", trBytes)
		require.NoError(t, err)

		// Cross-check native Suite against in-circuit gadgets!
		cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &compressSuiteTestCircuit{})
		require.NoError(t, err)
		w, err := frontend.NewWitness(&compressSuiteTestCircuit{
			Value:          uint64(42),
			TokenType:      new(big.Int).SetBytes(poseidon2.TokenTypeBytes("USD")),
			Randomness:     new(big.Int).SetBytes(randBytes),
			ValueSalt:      new(big.Int).SetBytes(salt1),
			TypeRandomness: new(big.Int).SetBytes(trBytes),
			NoteCM:         new(big.Int).SetBytes(cm),
			ValueHash:      new(big.Int).SetBytes(vh1),
			TypeCM:         new(big.Int).SetBytes(tc),
		}, curve.ScalarField())
		require.NoError(t, err)
		require.NoError(t, cs.IsSolved(w))
	}
}
