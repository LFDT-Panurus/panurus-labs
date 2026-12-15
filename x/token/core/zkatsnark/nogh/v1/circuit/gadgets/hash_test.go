/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets_test

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

type multiHashCircuit struct {
	Value          frontend.Variable
	TokenType      frontend.Variable
	Randomness     frontend.Variable
	Salt           frontend.Variable
	TypeRandomness frontend.Variable

	ExpectedNC frontend.Variable `gnark:",public"`
	ExpectedVH frontend.Variable `gnark:",public"`
	ExpectedTC frontend.Variable `gnark:",public"`

	CommitmentScheme string
}

func (c *multiHashCircuit) Define(api frontend.API) error {
	nc, err := gadgets.NoteCommitmentWithHash(api, c.CommitmentScheme, c.Value, c.TokenType, c.Randomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(nc, c.ExpectedNC)

	vh, err := gadgets.ValueHashWithHash(api, c.CommitmentScheme, c.Value, c.Salt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(vh, c.ExpectedVH)

	tc, err := gadgets.TypeCommitmentWithHash(api, c.CommitmentScheme, c.TokenType, c.TypeRandomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.ExpectedTC)

	return nil
}

func TestHashGadgets_NativeCircuitEquivalence(t *testing.T) {
	t.Parallel()

	hashFunctions := []string{
		params.CommitmentPoseidon2,
		params.CommitmentMiMC,
		params.CommitmentSHA256,
		params.CommitmentSHA3,
		params.CommitmentKeccak256,
	}
	curves := []ecc.ID{ecc.BLS12_381, ecc.BN254}

	for _, curve := range curves {
		for _, hf := range hashFunctions {
			t.Run(curve.String()+"/"+hf, func(t *testing.T) {
				t.Parallel()

				suite, err := snarkhash.For(curve, hf)
				require.NoError(t, err)

				randBytes, err := suite.RandomFieldElement()
				require.NoError(t, err)
				saltBytes, err := suite.RandomFieldElement()
				require.NoError(t, err)
				typeRandBytes, err := suite.RandomFieldElement()
				require.NoError(t, err)

				const val uint64 = 123456789
				const tokenType = "EUR"

				ncBytes, err := suite.NoteCommitment(val, tokenType, randBytes)
				require.NoError(t, err)
				vhBytes, err := suite.ValueHashUint64(val, saltBytes)
				require.NoError(t, err)
				tcBytes, err := suite.TypeCommitment(tokenType, typeRandBytes)
				require.NoError(t, err)

				cs, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, &multiHashCircuit{CommitmentScheme: hf})
				require.NoError(t, err)
				require.Empty(t, cs.GetCommitments().CommitmentIndexes(), "hash gadget %s must use plain PLONK gates only (no api.Commit)", hf)

				assignment := &multiHashCircuit{
					Value:          val,
					TokenType:      new(big.Int).SetBytes(poseidon2.TokenTypeBytes(tokenType)),
					Randomness:     new(big.Int).SetBytes(randBytes),
					Salt:           new(big.Int).SetBytes(saltBytes),
					TypeRandomness: new(big.Int).SetBytes(typeRandBytes),
					ExpectedNC:     new(big.Int).SetBytes(ncBytes),
					ExpectedVH:     new(big.Int).SetBytes(vhBytes),
					ExpectedTC:     new(big.Int).SetBytes(tcBytes),
				}
				w, err := frontend.NewWitness(assignment, curve.ScalarField())
				require.NoError(t, err)
				require.NoError(t, cs.IsSolved(w))

				// Tampered commitment must fail solving.
				bad := *assignment
				bad.ExpectedNC = new(big.Int).Add(new(big.Int).SetBytes(ncBytes), big.NewInt(1))
				badW, err := frontend.NewWitness(&bad, curve.ScalarField())
				require.NoError(t, err)
				require.Error(t, cs.IsSolved(badW))
			})
		}
	}
}

func TestHashGadgets_UnsupportedHash(t *testing.T) {
	t.Parallel()

	_, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &multiHashCircuit{CommitmentScheme: "unknown-hash"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported commitment scheme")

	_, err = frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &multiHashCircuit{CommitmentScheme: params.CommitmentPedersen})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported hash function")
}
