/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

var (
	testPP           *pp.PublicParams
	testProverParams *prepared.Prover
	actionProver     *prover.ActionProver
	proverSetupOnce  sync.Once
)

func setupProvers(t *testing.T) {
	t.Helper()
	proverSetupOnce.Do(func() {
		testPP = pp.DefaultPublicParams()
		var err error
		testPP, err = setup.SetupAll(testPP)
		if err != nil {
			panic(fmt.Sprintf("setup.SetupAll failed: %v", err))
		}

		testProverParams, err = prepared.NewProver(testPP)
		if err != nil {
			panic(fmt.Sprintf("prepared.NewProver failed: %v", err))
		}

		actionProver = prover.NewActionProver(testProverParams)
	})
}

func TestActionProver(t *testing.T) {
	setupProvers(t)

	inNote, err := snarktoken.NewRandomNote(500, "USD", testPP.Curve)
	require.NoError(t, err)
	inCM, err := inNote.Commitment(testPP.Curve)
	require.NoError(t, err)

	outNote, err := snarktoken.NewRandomNote(500, "USD", testPP.Curve)
	require.NoError(t, err)
	outCM, err := outNote.Commitment(testPP.Curve)
	require.NoError(t, err)

	var typeRandomness fr.Element
	_, err = typeRandomness.SetRandom()
	require.NoError(t, err)
	tr := typeRandomness.Bytes()
	tc, err := snarktoken.ComputeTypeCommitment("USD", tr[:], testPP.Curve)
	require.NoError(t, err)

	actionHash := prover.ComputeActionHash(
		snarktoken.ActionTypeTransfer, tc, 0,
		[]prover.ProofResult{{Commitment: inCM}},
		[]prover.ProofResult{{Commitment: outCM, Recipient: []byte("bob")}},
	)
	assign, err := prover.BuildActionWitness(
		testPP.Curve, testPP.MaxBits, "USD", tr[:], tc,
		[]prover.NoteWitness{{Value: 500, RandomnessBytes: inNote.Randomness, CommitmentBytes: inCM}},
		nil,
		[]prover.NoteWitness{{Value: 500, RandomnessBytes: outNote.Randomness, CommitmentBytes: outCM}},
		0, actionHash,
	)
	require.NoError(t, err)

	proof, err := actionProver.Prove(assign)
	require.NoError(t, err)

	w, err := frontend.NewWitness(assign, testPP.Curve.ScalarField())
	require.NoError(t, err)
	pub, err := w.Public()
	require.NoError(t, err)

	vp, err := prepared.NewVerifierFrom(testProverParams.Params)
	require.NoError(t, err)
	vk, err := vp.ActionVerifyingKey(1, 0, 1)
	require.NoError(t, err)

	require.NoError(t, testProverParams.Backend().Verify(vk, proof, pub))
}
