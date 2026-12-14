/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit_test

import (
	"crypto/sha256"
	"math/big"
	"sync"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/legacy"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

const migrationTestMaxBits = 16

var (
	migrationCS   constraint.ConstraintSystem
	migrationErr  error
	migrationOnce sync.Once
	testPedGens   [3]*mathlib.G1
)

func bbsGenerators() [3]*mathlib.G1 {
	c := mathlib.Curves[mathlib.BLS12_381_BBS_GURVY]
	var gens [3]*mathlib.G1
	for i, seed := range []string{"circuit-test-G0", "circuit-test-G1", "circuit-test-G2"} {
		gens[i] = c.HashToG1([]byte(seed))
	}

	return gens
}

func affine(t *testing.T, g *mathlib.G1) bls12381.G1Affine {
	t.Helper()
	var pt bls12381.G1Affine
	_, err := pt.SetBytes(g.Bytes())
	require.NoError(t, err)

	return pt
}

func setupMigration(t *testing.T) {
	t.Helper()
	migrationOnce.Do(func() {
		testPedGens = bbsGenerators()
		migrationCS, migrationErr = frontend.Compile(
			ecc.BLS12_381.ScalarField(),
			scs.NewBuilder,
			newMigrationCircuitTemplate(t),
		)
	})
	require.NoError(t, migrationErr)
}

func newMigrationCircuitTemplate(t *testing.T) *circuit.MigrationCircuit {
	t.Helper()
	g1, g2 := affine(t, testPedGens[1]), affine(t, testPedGens[2])

	return &circuit.MigrationCircuit{
		MaxBits: migrationTestMaxBits,
		PedG1X:  g1.X.BigInt(new(big.Int)), PedG1Y: g1.Y.BigInt(new(big.Int)),
		PedG2X: g2.X.BigInt(new(big.Int)), PedG2Y: g2.Y.BigInt(new(big.Int)),
	}
}

func typePed(tokenType string) fr.Element {
	digest := sha256.Sum256([]byte(tokenType))
	var e fr.Element
	e.SetBigInt(new(big.Int).Mod(new(big.Int).SetBytes(digest[:]), fr.Modulus()))

	return e
}

type migrationInputs struct {
	value         *big.Int
	tokenType     string
	randomnessPed fr.Element
	valueSalt     fr.Element
}

func newMigrationInputs(t *testing.T, tokenType string, value uint64) migrationInputs {
	t.Helper()
	var bf, salt fr.Element
	_, err := bf.SetRandom()
	require.NoError(t, err)
	_, err = salt.SetRandom()
	require.NoError(t, err)

	return migrationInputs{value: new(big.Int).SetUint64(value), tokenType: tokenType, randomnessPed: bf, valueSalt: salt}
}

func pedersen(t *testing.T, tokenType string, value *big.Int, bf fr.Element) bls12381.G1Affine {
	t.Helper()
	c := mathlib.Curves[mathlib.BLS12_381_BBS_GURVY]
	tp := typePed(tokenType)
	var v fr.Element
	v.SetBigInt(value)
	com := c.NewG1()
	for i, s := range []fr.Element{tp, v, bf} {
		b := s.Bytes()
		com.Add(testPedGens[i].Mul(c.NewZrFromBytes(b[:])))
	}

	return affine(t, com)
}

func valueHashBig(t *testing.T, value *big.Int, salt fr.Element) fr.Element {
	t.Helper()
	var dom, v, tagged fr.Element
	dom.SetBigInt(poseidon2.DomainValueHashShift())
	v.SetBigInt(value)
	tagged.Add(&v, &dom)

	return poseidon2.Compress(tagged, salt)
}

func assignment(t *testing.T, inp migrationInputs, publicType string) *circuit.MigrationCircuit {
	t.Helper()
	ped := pedersen(t, inp.tokenType, inp.value, inp.randomnessPed)
	g0, g1 := affine(t, testPedGens[0]), affine(t, testPedGens[1])
	tp := typePed(publicType)
	adjX, adjY, err := legacy.AdjustPedersenCommitmentShifted(
		ped.X.BigInt(new(big.Int)), ped.Y.BigInt(new(big.Int)),
		g0.X.BigInt(new(big.Int)), g0.Y.BigInt(new(big.Int)),
		tp.BigInt(new(big.Int)),
		g1.X.BigInt(new(big.Int)), g1.Y.BigInt(new(big.Int)),
		migrationTestMaxBits,
	)
	require.NoError(t, err)
	vh := valueHashBig(t, inp.value, inp.valueSalt)

	a := newMigrationCircuitTemplate(t)
	a.AdjustedCommitmentX = emulated.ValueOf[emulated.BLS12381Fp](adjX)
	a.AdjustedCommitmentY = emulated.ValueOf[emulated.BLS12381Fp](adjY)
	a.ValueHashIn = vh
	a.Value = inp.value
	a.RandomnessPed = inp.randomnessPed.BigInt(new(big.Int))
	a.ValueSalt = inp.valueSalt

	return a
}

func isSolved(t *testing.T, a *circuit.MigrationCircuit) error {
	t.Helper()
	w, err := frontend.NewWitness(a, ecc.BLS12_381.ScalarField())
	require.NoError(t, err)

	return migrationCS.IsSolved(w)
}

func TestMigrationCircuit_ValidWitness(t *testing.T) {
	setupMigration(t)
	for _, v := range []uint64{1, 2, 3, 100, 1<<migrationTestMaxBits - 2, 1<<migrationTestMaxBits - 1} {
		require.NoError(t, isSolved(t, assignment(t, newMigrationInputs(t, "USD", v), "USD")), "value=%d", v)
	}
}

func TestMigrationCircuit_TypeSwap(t *testing.T) {
	setupMigration(t)
	require.Error(t, isSolved(t, assignment(t, newMigrationInputs(t, "USD", 100), "EUR")))
}

func TestMigrationCircuit_Rejections(t *testing.T) {
	setupMigration(t)
	random := func(t *testing.T) fr.Element {
		t.Helper()
		var e fr.Element
		_, err := e.SetRandom()
		require.NoError(t, err)

		return e
	}
	tests := []struct {
		name   string
		mutate func(t *testing.T, a *circuit.MigrationCircuit)
	}{
		{"wrong value", func(_ *testing.T, a *circuit.MigrationCircuit) { a.Value = big.NewInt(101) }},
		{"wrong Pedersen randomness", func(t *testing.T, a *circuit.MigrationCircuit) {
			t.Helper()
			r := random(t)
			a.RandomnessPed = r.BigInt(new(big.Int))
		}},
		{"wrong ValueSalt", func(t *testing.T, a *circuit.MigrationCircuit) {
			t.Helper()
			a.ValueSalt = random(t)
		}},
		{"value hash of another value", func(t *testing.T, a *circuit.MigrationCircuit) {
			t.Helper()
			a.ValueHashIn = valueHashBig(t, big.NewInt(150), random(t))
		}},
		{"Pedersen point of another token", func(t *testing.T, a *circuit.MigrationCircuit) {
			t.Helper()
			other := pedersen(t, "USD", big.NewInt(100), random(t))
			g0, g1 := affine(t, testPedGens[0]), affine(t, testPedGens[1])
			tp := typePed("USD")
			adjX, adjY, err := legacy.AdjustPedersenCommitmentShifted(
				other.X.BigInt(new(big.Int)), other.Y.BigInt(new(big.Int)),
				g0.X.BigInt(new(big.Int)), g0.Y.BigInt(new(big.Int)),
				tp.BigInt(new(big.Int)),
				g1.X.BigInt(new(big.Int)), g1.Y.BigInt(new(big.Int)),
				migrationTestMaxBits,
			)
			require.NoError(t, err)
			a.AdjustedCommitmentX = emulated.ValueOf[emulated.BLS12381Fp](adjX)
			a.AdjustedCommitmentY = emulated.ValueOf[emulated.BLS12381Fp](adjY)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := assignment(t, newMigrationInputs(t, "USD", 100), "USD")
			tc.mutate(t, a)
			require.Error(t, isSolved(t, a))
		})
	}
}

func TestMigrationCircuit_RangeCheck(t *testing.T) {
	setupMigration(t)
	t.Run("zero", func(t *testing.T) {
		require.Error(t, isSolved(t, assignment(t, newMigrationInputs(t, "USD", 0), "USD")))
	})
	t.Run("overflow", func(t *testing.T) {
		inp := newMigrationInputs(t, "USD", 0)
		inp.value = new(big.Int).Lsh(big.NewInt(1), migrationTestMaxBits)
		require.Error(t, isSolved(t, assignment(t, inp, "USD")))
	})
}

func TestMigrationCircuit_EdgeBlindingFactors(t *testing.T) {
	setupMigration(t)
	var zero, one, minusOne fr.Element
	one.SetOne()
	minusOne.Neg(&one)
	for _, tc := range []struct {
		name string
		bf   fr.Element
	}{
		{"zero", zero},
		{"one", one},
		{"r-1", minusOne},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inp := newMigrationInputs(t, "USD", 42)
			inp.randomnessPed = tc.bf
			require.NoError(t, isSolved(t, assignment(t, inp, "USD")))
		})
	}
}

func TestMigrationCircuit_MaxBits64_Domain2p17(t *testing.T) {
	gens := bbsGenerators()
	g1, g2 := affine(t, gens[1]), affine(t, gens[2])
	cs, err := frontend.Compile(
		ecc.BLS12_381.ScalarField(),
		scs.NewBuilder,
		&circuit.MigrationCircuit{
			MaxBits: 64,
			PedG1X:  g1.X.BigInt(new(big.Int)), PedG1Y: g1.Y.BigInt(new(big.Int)),
			PedG2X: g2.X.BigInt(new(big.Int)), PedG2Y: g2.Y.BigInt(new(big.Int)),
		},
	)
	require.NoError(t, err)
	total := uint64(cs.GetNbConstraints() + cs.GetNbPublicVariables()) // #nosec G115 -- counts are non-negative
	dom := ecc.NextPowerOfTwo(total)
	t.Logf("MigrationCircuit(64): constraints=%d public=%d domain=%d",
		cs.GetNbConstraints(), cs.GetNbPublicVariables(), dom)
	require.LessOrEqual(t, dom, uint64(1<<17), "MigrationCircuit(64) must fit within PLONK FFT domain 2^17")
}
