/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
)

// ── HashCircuit ───────────────────────────────────────────────────────────────

// hashCircuit1 is a minimal gnark circuit that calls HashCircuit with 1 input.
type hashCircuit1 struct {
	Input  frontend.Variable `gnark:",public"`
	Output frontend.Variable `gnark:",public"`
}

func (c *hashCircuit1) Define(api frontend.API) error {
	h, err := gadgets.HashCircuit(api, c.Input)
	if err != nil {
		return err
	}
	api.AssertIsEqual(c.Output, h)

	return nil
}

// hashCircuit2 exercises HashCircuit with 2 inputs.
type hashCircuit2 struct {
	A, B   frontend.Variable `gnark:",public"`
	Output frontend.Variable `gnark:",public"`
}

func (c *hashCircuit2) Define(api frontend.API) error {
	h, err := gadgets.HashCircuit(api, c.A, c.B)
	if err != nil {
		return err
	}
	api.AssertIsEqual(c.Output, h)

	return nil
}

// hashCircuit3 exercises HashCircuit with 3 inputs.
type hashCircuit3 struct {
	A, B, C frontend.Variable `gnark:",public"`
	Output  frontend.Variable `gnark:",public"`
}

func (c *hashCircuit3) Define(api frontend.API) error {
	h, err := gadgets.HashCircuit(api, c.A, c.B, c.C)
	if err != nil {
		return err
	}
	api.AssertIsEqual(c.Output, h)

	return nil
}

func TestHashCircuit_OneInput_Compiles(t *testing.T) {
	cs, err := frontend.Compile(
		ecc.BLS12_381.ScalarField(),
		r1cs.NewBuilder,
		&hashCircuit1{},
	)
	require.NoError(t, err)
	require.Positive(t, cs.GetNbConstraints(), "compiled circuit must have constraints")
}

func TestHashCircuit_TwoInputs_Compiles(t *testing.T) {
	cs, err := frontend.Compile(
		ecc.BLS12_381.ScalarField(),
		r1cs.NewBuilder,
		&hashCircuit2{},
	)
	require.NoError(t, err)
	require.Positive(t, cs.GetNbConstraints())
}

func TestHashCircuit_ThreeInputs_Compiles(t *testing.T) {
	cs, err := frontend.Compile(
		ecc.BLS12_381.ScalarField(),
		r1cs.NewBuilder,
		&hashCircuit3{},
	)
	require.NoError(t, err)
	require.Positive(t, cs.GetNbConstraints())
}
