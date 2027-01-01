/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
)

type mulAddCircuit struct {
	A frontend.Variable
	B frontend.Variable
	C frontend.Variable `gnark:",public"`
}

func (c *mulAddCircuit) Define(api frontend.API) error {
	// Pad enough constraints so WHIR has multiple rounds even at MaxFinalVars=6.
	acc := api.Mul(c.A, c.B)
	for range 60 {
		acc = api.Add(acc, c.A)
	}
	api.AssertIsEqual(acc, c.C)

	return nil
}

func TestSetupWithSRS_HonorsDefaultMaxFinalVars(t *testing.T) {
	require.NoError(t, backend.SetHyperPlonkDefaultMaxFinalVars(5))
	defer func() {
		require.NoError(t, backend.SetHyperPlonkDefaultMaxFinalVars(0))
	}()

	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &mulAddCircuit{})
	require.NoError(t, err)

	b, err := backend.NewProofSystemBackend("hyperplonk-johnson", ecc.BN254)
	require.NoError(t, err)

	pk, vk, err := backend.SetupWithSRS(b, cs, nil)
	require.NoError(t, err)

	// SetupWithSRS must produce the exact same VK as Setup (which honors DefaultMaxFinalVars).
	_, vkBytesSetup, err := b.Setup(cs)
	require.NoError(t, err)
	vkFromSetup, err := b.NewVerifyingKey(vkBytesSetup)
	require.NoError(t, err)

	// Prove with pk from SetupWithSRS and verify with vk from Setup.
	a, bv := 3, 7
	cVal := a*bv + 60*a
	w, err := frontend.NewWitness(&mulAddCircuit{A: a, B: bv, C: cVal}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	pub, err := w.Public()
	require.NoError(t, err)

	proof, err := b.Prove(cs, pk, w)
	require.NoError(t, err)
	require.NoError(t, b.Verify(vk, proof, pub))
	require.NoError(t, b.Verify(vkFromSetup, proof, pub))
}

func TestHyperPlonk_LocalVK_EndToEnd(t *testing.T) {
	prev := backend.HyperPlonkLocalVKProofs()
	backend.SetHyperPlonkLocalVKProofs(true)
	defer backend.SetHyperPlonkLocalVKProofs(prev)

	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &mulAddCircuit{})
	require.NoError(t, err)

	b, err := backend.NewProofSystemBackend("hyperplonk-johnson", ecc.BN254)
	require.NoError(t, err)

	pk, vk, err := backend.SetupWithSRS(b, cs, nil)
	require.NoError(t, err)
	require.False(t, backend.HasLocalTree0(vk))

	backend.SetPinnedLocalVK(pk, true)
	a, bv := 5, 11
	cVal := a*bv + 60*a
	w, err := frontend.NewWitness(&mulAddCircuit{A: a, B: bv, C: cVal}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	pub, err := w.Public()
	require.NoError(t, err)

	v13Proof, err := b.Prove(cs, pk, w)
	require.NoError(t, err)

	// Verifying v13 without LocalTree0 attached must fail.
	require.Error(t, b.Verify(vk, v13Proof, pub))

	// Attaching LocalTree0 enables verification.
	require.NoError(t, backend.AttachLocalTree0(pk, vk))
	require.True(t, backend.HasLocalTree0(vk))
	require.NoError(t, b.Verify(vk, v13Proof, pub))
}
