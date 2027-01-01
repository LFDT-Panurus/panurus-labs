/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets_test

import (
	"math"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test"
	"github.com/consensys/gnark/test/unsafekzg"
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
	HashOpts         gadgets.HashOptions
}

func (c *multiHashCircuit) Define(api frontend.API) error {
	var (
		nc, vh, tc frontend.Variable
		err        error
	)
	if c.HashOpts.UseLookups {
		nc, err = gadgets.NoteCommitmentWithOptions(api, c.CommitmentScheme, c.HashOpts, c.Value, c.TokenType, c.Randomness)
	} else {
		nc, err = gadgets.NoteCommitmentWithHash(api, c.CommitmentScheme, c.Value, c.TokenType, c.Randomness)
	}
	if err != nil {
		return err
	}
	api.AssertIsEqual(nc, c.ExpectedNC)

	if c.HashOpts.UseLookups {
		vh, err = gadgets.ValueHashWithOptions(api, c.CommitmentScheme, c.HashOpts, c.Value, c.Salt)
	} else {
		vh, err = gadgets.ValueHashWithHash(api, c.CommitmentScheme, c.Value, c.Salt)
	}
	if err != nil {
		return err
	}
	api.AssertIsEqual(vh, c.ExpectedVH)

	if c.HashOpts.UseLookups {
		tc, err = gadgets.TypeCommitmentWithOptions(api, c.CommitmentScheme, c.HashOpts, c.TokenType, c.TypeRandomness)
	} else {
		tc, err = gadgets.TypeCommitmentWithHash(api, c.CommitmentScheme, c.TokenType, c.TypeRandomness)
	}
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

type singleTypeCommitCircuit struct {
	TokenType      frontend.Variable
	TypeRandomness frontend.Variable
	ExpectedTC     frontend.Variable `gnark:",public"`
	HashOpts       gadgets.HashOptions
}

func (c *singleTypeCommitCircuit) Define(api frontend.API) error {
	tc, err := gadgets.TypeCommitmentWithOptions(api, params.CommitmentSHA256, c.HashOpts, c.TokenType, c.TypeRandomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.ExpectedTC)

	return nil
}

func TestHashGadgets_SHA256LookupEquivalence(t *testing.T) {
	t.Parallel()

	curves := []ecc.ID{ecc.BN254, ecc.BLS12_381}
	for _, curve := range curves {
		t.Run(curve.String(), func(t *testing.T) {
			t.Parallel()

			suite, err := snarkhash.For(curve, params.CommitmentSHA256)
			require.NoError(t, err)

			cs, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, &multiHashCircuit{
				CommitmentScheme: params.CommitmentSHA256,
				HashOpts:         gadgets.HashOptions{UseLookups: true},
			})
			require.NoError(t, err)
			require.NotEmpty(t, cs.GetCommitments().CommitmentIndexes(), "lookup SHA-256 must use api.Commit (logderivlookup)")

			zeroBytes := make([]byte, 32)
			oneBytes := make([]byte, 32)
			oneBytes[31] = 1
			randBytes1, err := suite.RandomFieldElement()
			require.NoError(t, err)
			randBytes2, err := suite.RandomFieldElement()
			require.NoError(t, err)
			randBytes3, err := suite.RandomFieldElement()
			require.NoError(t, err)

			type testCase struct {
				name           string
				val            uint64
				tokenType      string
				randomness     []byte
				salt           []byte
				typeRandomness []byte
			}
			cases := []testCase{
				{
					name:           "zeros",
					val:            0,
					tokenType:      "",
					randomness:     zeroBytes,
					salt:           zeroBytes,
					typeRandomness: zeroBytes,
				},
				{
					name:           "ones",
					val:            1,
					tokenType:      "A",
					randomness:     oneBytes,
					salt:           oneBytes,
					typeRandomness: oneBytes,
				},
				{
					name:           "max_uint64",
					val:            math.MaxUint64,
					tokenType:      "USD",
					randomness:     randBytes1,
					salt:           randBytes2,
					typeRandomness: randBytes3,
				},
				{
					name:           "random",
					val:            123456789,
					tokenType:      "EUR",
					randomness:     randBytes2,
					salt:           randBytes3,
					typeRandomness: randBytes1,
				},
			}

			var plonkTC *singleTypeCommitCircuit
			for _, tc := range cases {
				ncBytes, err := suite.NoteCommitment(tc.val, tc.tokenType, tc.randomness)
				require.NoError(t, err)
				vhBytes, err := suite.ValueHashUint64(tc.val, tc.salt)
				require.NoError(t, err)
				tcBytes, err := suite.TypeCommitment(tc.tokenType, tc.typeRandomness)
				require.NoError(t, err)

				assignment := &multiHashCircuit{
					Value:          tc.val,
					TokenType:      new(big.Int).SetBytes(poseidon2.TokenTypeBytes(tc.tokenType)),
					Randomness:     new(big.Int).SetBytes(tc.randomness),
					Salt:           new(big.Int).SetBytes(tc.salt),
					TypeRandomness: new(big.Int).SetBytes(tc.typeRandomness),
					ExpectedNC:     new(big.Int).SetBytes(ncBytes),
					ExpectedVH:     new(big.Int).SetBytes(vhBytes),
					ExpectedTC:     new(big.Int).SetBytes(tcBytes),
				}
				w, err := frontend.NewWitness(assignment, curve.ScalarField())
				require.NoError(t, err)
				require.NoError(t, cs.IsSolved(w), "case %s failed IsSolved", tc.name)

				// Tampered output must fail solving.
				bad := *assignment
				bad.ExpectedNC = new(big.Int).Add(new(big.Int).SetBytes(ncBytes), big.NewInt(1))
				badW, err := frontend.NewWitness(&bad, curve.ScalarField())
				require.NoError(t, err)
				require.Error(t, cs.IsSolved(badW), "case %s tampered witness must fail", tc.name)

				plonkTC = &singleTypeCommitCircuit{
					TokenType:      assignment.TokenType,
					TypeRandomness: assignment.TypeRandomness,
					ExpectedTC:     assignment.ExpectedTC,
				}
			}

			// Full PLONK Setup + Prove + Verify end-to-end with api.Commit + hints.
			csTC, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, &singleTypeCommitCircuit{
				HashOpts: gadgets.HashOptions{UseLookups: true},
			})
			require.NoError(t, err)
			require.NotEmpty(t, csTC.GetCommitments().CommitmentIndexes())

			srs, srsLagrange, err := unsafekzg.NewSRS(csTC)
			require.NoError(t, err)
			pk, vk, err := plonk.Setup(csTC, srs, srsLagrange)
			require.NoError(t, err)

			fullW, err := frontend.NewWitness(plonkTC, curve.ScalarField())
			require.NoError(t, err)
			pubW, err := fullW.Public()
			require.NoError(t, err)

			proof, err := plonk.Prove(csTC, pk, fullW)
			require.NoError(t, err)
			require.NoError(t, plonk.Verify(proof, vk, pubW))
		})
	}
}

// tenBlockSHA256Circuit mirrors the 10 SHA-256 blocks of ActionCircuit(2, 0, 2, 32, "sha256"):
// 4 NoteCommitments (2 blocks each = 8 blocks) + 1 TypeCommitment (2 blocks) = 10 blocks.
type tenBlockSHA256Circuit struct {
	Values         [4]frontend.Variable
	Randomnesses   [4]frontend.Variable
	TokenType      frontend.Variable
	TypeRandomness frontend.Variable

	ExpectedNCs [4]frontend.Variable `gnark:",public"`
	ExpectedTC  frontend.Variable    `gnark:",public"`

	HashOpts gadgets.HashOptions
}

func (c *tenBlockSHA256Circuit) Define(api frontend.API) error {
	for i := range 4 {
		nc, err := gadgets.NoteCommitmentWithOptions(api, params.CommitmentSHA256, c.HashOpts, c.Values[i], c.TokenType, c.Randomnesses[i])
		if err != nil {
			return err
		}
		api.AssertIsEqual(nc, c.ExpectedNCs[i])
	}
	tc, err := gadgets.TypeCommitmentWithOptions(api, params.CommitmentSHA256, c.HashOpts, c.TokenType, c.TypeRandomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.ExpectedTC)

	return nil
}

func TestHashGadgets_SHA256LookupConstraintCount(t *testing.T) {
	t.Parallel()

	csPlain, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &tenBlockSHA256Circuit{
		HashOpts: gadgets.HashOptions{UseLookups: false},
	})
	require.NoError(t, err)

	csLookup, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &tenBlockSHA256Circuit{
		HashOpts: gadgets.HashOptions{UseLookups: true},
	})
	require.NoError(t, err)

	t.Logf("10-block SHA-256 (BN254 SCS): plain=%d constraints, lookup=%d constraints (reduction=%.1f%%)",
		csPlain.GetNbConstraints(),
		csLookup.GetNbConstraints(),
		100.0*(1.0-float64(csLookup.GetNbConstraints())/float64(csPlain.GetNbConstraints())),
	)
	require.Less(t, csLookup.GetNbConstraints(), csPlain.GetNbConstraints(), "lookup 10-block SHA-256 must use fewer constraints than plain")
}

type sha256CompactValueHashBitsCircuit struct {
	Value frontend.Variable
	Salt  frontend.Variable
	Out   frontend.Variable `gnark:",public"`
}

func (c *sha256CompactValueHashBitsCircuit) Define(api frontend.API) error {
	h, err := gadgets.ValueHashWithOptions(api, params.CommitmentSHA256Compact, gadgets.HashOptions{ValueBits: 16}, c.Value, c.Salt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(h, c.Out)

	return nil
}

func TestHashGadgets_SHA256CompactValueHashEnforcesValueBits(t *testing.T) {
	t.Parallel()

	suite, err := snarkhash.For(ecc.BN254, params.CommitmentSHA256Compact)
	require.NoError(t, err)
	saltBytes := make([]byte, 32)
	saltBytes[31] = 42

	// In-range value (2^16 - 1) must be accepted.
	outOK, err := suite.ValueHashUint64((1<<16)-1, saltBytes)
	require.NoError(t, err)
	require.NoError(t, test.IsSolved(
		&sha256CompactValueHashBitsCircuit{},
		&sha256CompactValueHashBitsCircuit{Value: uint64((1 << 16) - 1), Salt: 42, Out: new(big.Int).SetBytes(outOK)},
		ecc.BN254.ScalarField(),
	))

	// Out-of-range value (2^16) must be rejected when ValueBits=16.
	outBad, err := suite.ValueHashUint64(1<<16, saltBytes)
	require.NoError(t, err)
	require.Error(t, test.IsSolved(
		&sha256CompactValueHashBitsCircuit{},
		&sha256CompactValueHashBitsCircuit{Value: uint64(1 << 16), Salt: 42, Out: new(big.Int).SetBytes(outBad)},
		ecc.BN254.ScalarField(),
	))
}
