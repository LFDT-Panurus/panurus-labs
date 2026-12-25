/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit_test

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

func buildValidActionAssignment(
	t *testing.T,
	curve ecc.ID,
	tokenType string,
	inVals []uint64,
	migVals []uint64,
	outVals []uint64,
	publicDelta uint64,
	maxBits int,
) *circuit.ActionCircuit {
	t.Helper()
	suite, err := poseidon2.ForCurve(curve)
	require.NoError(t, err)

	trBytes, err := suite.RandomFieldElement()
	require.NoError(t, err)
	tcBytes, err := suite.TypeCommitment(tokenType, trBytes)
	require.NoError(t, err)

	a := circuit.NewActionCircuit(len(inVals), len(migVals), len(outVals), maxBits)
	a.TypeCommitment = new(big.Int).SetBytes(tcBytes)
	a.PublicValueDelta = publicDelta
	a.ActionHashHi = big.NewInt(111111111)
	a.ActionHashLo = big.NewInt(222222222)
	a.TokenType = new(big.Int).SetBytes(poseidon2.TokenTypeBytes(tokenType))
	a.TypeRandomness = new(big.Int).SetBytes(trBytes)

	for i, v := range inVals {
		rBytes, err := suite.RandomFieldElement()
		require.NoError(t, err)
		cmBytes, err := suite.NoteCommitment(v, tokenType, rBytes)
		require.NoError(t, err)
		a.CommitmentsIn[i] = new(big.Int).SetBytes(cmBytes)
		a.InValues[i] = v
		a.InRandomness[i] = new(big.Int).SetBytes(rBytes)
	}
	for k, v := range migVals {
		sBytes, err := suite.RandomFieldElement()
		require.NoError(t, err)
		vhBytes, err := suite.ValueHashUint64(v, sBytes)
		require.NoError(t, err)
		a.MigValueHashIn[k] = new(big.Int).SetBytes(vhBytes)
		a.MigValues[k] = v
		a.MigSalts[k] = new(big.Int).SetBytes(sBytes)
	}
	for j, v := range outVals {
		rBytes, err := suite.RandomFieldElement()
		require.NoError(t, err)
		cmBytes, err := suite.NoteCommitment(v, tokenType, rBytes)
		require.NoError(t, err)
		a.CommitmentsOut[j] = new(big.Int).SetBytes(cmBytes)
		a.OutValues[j] = v
		a.OutRandomness[j] = new(big.Int).SetBytes(rBytes)
	}

	return a
}

func TestActionCircuit_ValidAndRejections(t *testing.T) {
	const maxBits = 16
	for _, curve := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		t.Run(curve.String(), func(t *testing.T) {
			// Mixed transfer: 1 SNARK input (40) + 1 Migration input (60) -> 2 outputs (70, 30)
			cs, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, circuit.NewActionCircuit(1, 1, 2, maxBits))
			require.NoError(t, err)

			valid := buildValidActionAssignment(t, curve, "USD", []uint64{40}, []uint64{60}, []uint64{70, 30}, 0, maxBits)
			w, err := frontend.NewWitness(valid, curve.ScalarField())
			require.NoError(t, err)
			require.NoError(t, cs.IsSolved(w))

			// Reject conservation violation (publicDelta mismatch)
			badDelta := buildValidActionAssignment(t, curve, "USD", []uint64{40}, []uint64{60}, []uint64{70, 30}, 1, maxBits)
			wBad, err := frontend.NewWitness(badDelta, curve.ScalarField())
			require.NoError(t, err)
			require.Error(t, cs.IsSolved(wBad))

			// Reject zero output value
			badZeroOut := buildValidActionAssignment(t, curve, "USD", []uint64{40}, []uint64{60}, []uint64{100, 0}, 0, maxBits)
			wZero, err := frontend.NewWitness(badZeroOut, curve.ScalarField())
			require.NoError(t, err)
			require.Error(t, cs.IsSolved(wZero))

			// Reject output value >= 2^maxBits
			badOverflow := buildValidActionAssignment(t, curve, "USD", []uint64{1 << maxBits}, []uint64{0}, []uint64{1 << maxBits, 1}, 1, maxBits)
			wOver, err := frontend.NewWitness(badOverflow, curve.ScalarField())
			require.NoError(t, err)
			require.Error(t, cs.IsSolved(wOver))

			// Reject type mismatch on input commitment
			suite, err := poseidon2.ForCurve(curve)
			require.NoError(t, err)
			badType := buildValidActionAssignment(t, curve, "USD", []uint64{40}, []uint64{60}, []uint64{70, 30}, 0, maxBits)
			rOther, err := suite.RandomFieldElement()
			require.NoError(t, err)
			cmOther, err := suite.NoteCommitment(40, "EUR", rOther)
			require.NoError(t, err)
			badType.CommitmentsIn[0] = new(big.Int).SetBytes(cmOther)
			badType.InRandomness[0] = new(big.Int).SetBytes(rOther)
			wType, err := frontend.NewWitness(badType, curve.ScalarField())
			require.NoError(t, err)
			require.Error(t, cs.IsSolved(wType))
		})
	}
}

func TestActionCircuit_VariableAritySCS(t *testing.T) {
	cases := []struct {
		name              string
		snarkIn, mig, out int
	}{
		{"issue_0_0_1", 0, 0, 1},
		{"issue_0_0_5", 0, 0, 5},
		{"mig_issue_0_2_2", 0, 2, 2},
		{"transfer_1_0_2", 1, 0, 2},
		{"transfer_2_0_2", 2, 0, 2},
		{"transfer_8_0_8", 8, 0, 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, circuit.NewActionCircuit(tc.snarkIn, tc.mig, tc.out, 64))
			require.NoError(t, err)
			total := cs.GetNbConstraints() + cs.GetNbPublicVariables()
			require.Positive(t, total)
			t.Logf("%s: constraints=%d public=%d domain=%d",
				tc.name, cs.GetNbConstraints(), cs.GetNbPublicVariables(),
				ecc.NextPowerOfTwo(uint64(total))) // #nosec G115 -- total is checked positive above
		})
	}
}

func TestActionCircuit_EmptyCommitmentSchemeDefaultsToPoseidon2(t *testing.T) {
	c := &circuit.ActionCircuit{
		CommitmentsIn:  make([]frontend.Variable, 1),
		CommitmentsOut: make([]frontend.Variable, 1),
		InValues:       make([]frontend.Variable, 1),
		InRandomness:   make([]frontend.Variable, 1),
		OutValues:      make([]frontend.Variable, 1),
		OutRandomness:  make([]frontend.Variable, 1),
	}
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, c)
	require.NoError(t, err)
	require.Positive(t, cs.GetNbConstraints())
}
