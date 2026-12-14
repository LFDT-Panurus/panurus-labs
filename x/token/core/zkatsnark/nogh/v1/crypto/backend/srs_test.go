/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend_test

import (
	"math/big"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

func TestUniversalSRS_GenerateAndDeserialize(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		t.Run(curve.String(), func(t *testing.T) {
			raw, err := backend.GenerateUniversalSRS(curve, 1<<10)
			require.NoError(t, err)
			require.NotEmpty(t, raw)

			srs, err := backend.NewUniversalSRS(curve, raw)
			require.NoError(t, err)
			require.Equal(t, curve, srs.Curve())
			require.Equal(t, uint64(1<<10), srs.MaxDomainSize())

			// Trailing bytes must be rejected
			_, err = backend.NewUniversalSRS(curve, append(raw, 0x00))
			require.ErrorIs(t, err, backend.ErrTrailingBytes)
		})
	}

	_, err := backend.NewUniversalSRS(ecc.BN254, nil)
	require.Error(t, err)
	_, err = backend.GenerateUniversalSRS(ecc.BW6_761, 1<<10)
	require.Error(t, err)
}

func buildBN254ActionAssignment(t *testing.T, inVals, outVals []uint64, delta uint64) *circuit.ActionCircuit {
	t.Helper()
	suite, err := poseidon2.ForCurve(ecc.BN254)
	require.NoError(t, err)

	trBytes, err := suite.RandomFieldElement()
	require.NoError(t, err)
	tcBytes, err := suite.TypeCommitment("USD", trBytes)
	require.NoError(t, err)

	a := circuit.NewActionCircuit(len(inVals), 0, len(outVals), 64)
	a.TypeCommitment = new(big.Int).SetBytes(tcBytes)
	a.TokenType = new(big.Int).SetBytes(poseidon2.TokenTypeBytes("USD"))
	a.TypeRandomness = new(big.Int).SetBytes(trBytes)
	a.PublicValueDelta = delta
	a.ActionHashHi = uint64(0x11223344)
	a.ActionHashLo = uint64(0x55667788)

	for i, val := range inVals {
		rBytes, err := suite.RandomFieldElement()
		require.NoError(t, err)
		cmBytes, err := suite.NoteCommitment(val, "USD", rBytes)
		require.NoError(t, err)
		a.CommitmentsIn[i] = new(big.Int).SetBytes(cmBytes)
		a.InValues[i] = val
		a.InRandomness[i] = new(big.Int).SetBytes(rBytes)
	}
	for j, val := range outVals {
		rBytes, err := suite.RandomFieldElement()
		require.NoError(t, err)
		cmBytes, err := suite.NoteCommitment(val, "USD", rBytes)
		require.NoError(t, err)
		a.CommitmentsOut[j] = new(big.Int).SetBytes(cmBytes)
		a.OutValues[j] = val
		a.OutRandomness[j] = new(big.Int).SetBytes(rBytes)
	}

	return a
}

func TestSetupWithSRS_PlonkReusesSingleSRSAcrossArities(t *testing.T) {
	raw, err := backend.GenerateUniversalSRS(ecc.BN254, 1<<14)
	require.NoError(t, err)
	srs, err := backend.NewUniversalSRS(ecc.BN254, raw)
	require.NoError(t, err)

	b, err := backend.NewProofSystemBackend("plonk", ecc.BN254)
	require.NoError(t, err)

	cases := []struct {
		name    string
		inVals  []uint64
		outVals []uint64
		delta   uint64
	}{
		{name: "0_1", inVals: nil, outVals: []uint64{42}, delta: 42},
		{name: "1_3", inVals: []uint64{100}, outVals: []uint64{30, 30, 40}, delta: 0},
		{name: "5_3", inVals: []uint64{10, 20, 30, 40, 50}, outVals: []uint64{50, 50, 50}, delta: 0},
	}

	// Run concurrently to exercise Lagrange cache concurrency safety under -race.
	var wg sync.WaitGroup
	for _, tc := range cases {
		wg.Go(func() {
			cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circuit.NewActionCircuit(len(tc.inVals), 0, len(tc.outVals), 64))
			require.NoError(t, err)

			pk, vk, err := backend.SetupWithSRS(b, cs, srs)
			require.NoError(t, err)

			assign := buildBN254ActionAssignment(t, tc.inVals, tc.outVals, tc.delta)
			w, err := frontend.NewWitness(assign, ecc.BN254.ScalarField())
			require.NoError(t, err)

			proof, err := b.Prove(cs, pk, w)
			require.NoError(t, err)

			pw, err := w.Public()
			require.NoError(t, err)
			require.NoError(t, b.Verify(vk, proof, pw))
		})
	}
	wg.Wait()
}

func TestSetupWithSRS_Errors(t *testing.T) {
	// SRS too small for ActionCircuit(5, 0, 3) (needs domain 8192)
	smallRaw, err := backend.GenerateUniversalSRS(ecc.BN254, 1<<10)
	require.NoError(t, err)
	smallSRS, err := backend.NewUniversalSRS(ecc.BN254, smallRaw)
	require.NoError(t, err)

	plonkB, err := backend.NewProofSystemBackend("plonk", ecc.BN254)
	require.NoError(t, err)
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circuit.NewActionCircuit(5, 0, 3, 64))
	require.NoError(t, err)

	_, _, err = backend.SetupWithSRS(plonkB, cs, smallSRS)
	require.Error(t, err)
	require.Contains(t, err.Error(), "too small")

	// Nil SRS for PLONK
	_, _, err = backend.SetupWithSRS(plonkB, cs, nil)
	require.Error(t, err)

	// Curve mismatch
	blsRaw, err := backend.GenerateUniversalSRS(ecc.BLS12_381, 1<<10)
	require.NoError(t, err)
	blsSRS, err := backend.NewUniversalSRS(ecc.BLS12_381, blsRaw)
	require.NoError(t, err)
	_, _, err = backend.SetupWithSRS(plonkB, cs, blsSRS)
	require.Error(t, err)
}

func TestSetupWithSRS_PlonkFRITransparent(t *testing.T) {
	b, err := backend.NewProofSystemBackend("plonkfri", ecc.BN254)
	require.NoError(t, err)

	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circuit.NewActionCircuit(1, 0, 3, 64))
	require.NoError(t, err)

	pk, vk, err := backend.SetupWithSRS(b, cs, nil)
	require.NoError(t, err)

	assign := buildBN254ActionAssignment(t, []uint64{100}, []uint64{20, 30, 50}, 0)
	w, err := frontend.NewWitness(assign, ecc.BN254.ScalarField())
	require.NoError(t, err)

	proof, err := b.Prove(cs, pk, w)
	require.NoError(t, err)

	pw, err := w.Public()
	require.NoError(t, err)
	require.NoError(t, b.Verify(vk, proof, pw))
}
