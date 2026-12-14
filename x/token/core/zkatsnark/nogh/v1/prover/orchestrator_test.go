/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover_test

import (
	"context"
	"math"
	"math/big"
	"testing"

	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func TestBuildTransferAction_Valid(t *testing.T) {
	setupProvers(t)

	o := prover.NewOrchestrator(testProverParams)

	note1, err := snarktoken.NewRandomNote(100, "USD", testPP.Curve)
	require.NoError(t, err)
	note2, err := snarktoken.NewRandomNote(50, "USD", testPP.Curve)
	require.NoError(t, err)

	action, outputs, err := o.BuildTransferAction(
		context.Background(),
		[]prover.SpendRequest{{Note: note1}, {Note: note2}},
		[]prover.OutputRequest{
			{Value: 80, TokenType: "USD", Recipient: []byte("bob")},
			{Value: 70, TokenType: "USD", Recipient: []byte("alice-change")},
		},
		"USD",
		testPP,
		map[string][]byte{"k": []byte("v")},
	)
	require.NoError(t, err)
	require.Equal(t, map[string][]byte{"k": []byte("v")}, action.GetMetadata())
	require.Len(t, action.Inputs, 2)
	require.Len(t, action.Outputs, 2)
	require.Len(t, outputs, 2)
	require.NotNil(t, action.BalanceProof)

	verifierParams, err := prepared.NewVerifierFrom(testProverParams.Params)
	require.NoError(t, err)
	vkAction, err := verifierParams.ActionVerifyingKey(len(action.Inputs), 0, len(action.Outputs))
	require.NoError(t, err)

	var inResults, outResults []prover.ProofResult
	for _, input := range action.Inputs {
		inResults = append(inResults, prover.ProofResult{Commitment: input.CommitmentIn})
	}
	for _, output := range action.Outputs {
		outResults = append(outResults, prover.ProofResult{Commitment: output.CommitmentOut, Recipient: output.Recipient})
	}

	actionHash := prover.ComputeActionHash(snarktoken.ActionTypeTransfer, action.TypeCommitment, 0, inResults, outResults)
	hi, lo := prover.SplitActionHash(actionHash)

	pub := circuit.NewActionCircuit(len(action.Inputs), 0, len(action.Outputs), testPP.MaxBits)
	pub.TypeCommitment = new(big.Int).SetBytes(action.TypeCommitment)
	pub.PublicValueDelta = big.NewInt(0)
	pub.ActionHashHi = hi
	pub.ActionHashLo = lo
	for i, input := range action.Inputs {
		pub.CommitmentsIn[i] = new(big.Int).SetBytes(input.CommitmentIn)
	}
	for j, output := range action.Outputs {
		pub.CommitmentsOut[j] = new(big.Int).SetBytes(output.CommitmentOut)
	}
	pw, err := frontend.NewWitness(pub, testPP.Curve.ScalarField(), frontend.PublicOnly())
	require.NoError(t, err)
	require.NoError(t, testProverParams.Backend().Verify(vkAction, action.BalanceProof.Proof, pw))
}

func TestBuildTransferAction_MultiInputOutputVariableArity(t *testing.T) {
	setupProvers(t)
	o := prover.NewOrchestrator(testProverParams)

	ins := make([]prover.SpendRequest, 3)
	for i := range ins {
		n, err := snarktoken.NewRandomNote(uint64((i+1)*10), "USD", testPP.Curve)
		require.NoError(t, err)
		ins[i] = prover.SpendRequest{Note: n}
	}
	outs := []prover.OutputRequest{
		{Value: 5, TokenType: "USD", Recipient: []byte("r1")},
		{Value: 10, TokenType: "USD", Recipient: []byte("r2")},
		{Value: 15, TokenType: "USD", Recipient: []byte("r3")},
		{Value: 12, TokenType: "USD", Recipient: []byte("r4")},
		{Value: 18, TokenType: "USD", Recipient: []byte("r5")},
	}

	action, notes, err := o.BuildTransferAction(context.Background(), ins, outs, "USD", testPP, nil)
	require.NoError(t, err)
	require.Len(t, notes, 5)
	require.NotNil(t, action.BalanceProof)
	require.NotEmpty(t, action.BalanceProof.Proof)
}

func TestBuildIssueAction_Valid(t *testing.T) {
	setupProvers(t)

	o := prover.NewOrchestrator(testProverParams)

	action, outputs, err := o.BuildIssueAction(
		context.Background(),
		[]byte("issuer"),
		[]prover.OutputRequest{
			{Value: 150, TokenType: "USD", Recipient: []byte("alice")},
		},
		"USD",
		testPP,
		map[string][]byte{"k": []byte("v")},
	)
	require.NoError(t, err)
	require.Equal(t, map[string][]byte{"k": []byte("v")}, action.GetMetadata())
	require.Len(t, action.Outputs, 1)
	require.Len(t, outputs, 1)

	verifierParams, err := prepared.NewVerifierFrom(testProverParams.Params)
	require.NoError(t, err)
	outResults := []prover.ProofResult{{
		Commitment: action.Outputs[0].CommitmentOut,
		Recipient:  action.Outputs[0].Recipient,
	}}
	actionHash := prover.ComputeActionHash(snarktoken.ActionTypeIssue, action.TypeCommitment, 150, nil, outResults)
	hi, lo := prover.SplitActionHash(actionHash)
	pub := circuit.NewActionCircuit(0, 0, 1, testPP.MaxBits)
	pub.CommitmentsOut[0] = new(big.Int).SetBytes(action.Outputs[0].CommitmentOut)
	pub.TypeCommitment = new(big.Int).SetBytes(action.TypeCommitment)
	pub.PublicValueDelta = big.NewInt(150)
	pub.ActionHashHi = hi
	pub.ActionHashLo = lo
	pw, err := frontend.NewWitness(pub, testPP.Curve.ScalarField(), frontend.PublicOnly())
	require.NoError(t, err)
	vkAction, err := verifierParams.ActionVerifyingKey(0, 0, 1)
	require.NoError(t, err)
	require.NoError(t, testProverParams.Backend().Verify(vkAction, action.BalanceProof.Proof, pw))
}

func TestBuildIssueAction_Overflow(t *testing.T) {
	o := prover.NewOrchestrator(nil)
	p := pp.DefaultPublicParams()
	_, _, err := o.BuildIssueAction(
		context.Background(),
		[]byte("issuer"),
		[]prover.OutputRequest{
			{Value: math.MaxUint64, TokenType: "USD", Recipient: []byte("alice")},
			{Value: 1, TokenType: "USD", Recipient: []byte("bob")},
		},
		"USD",
		p,
		nil,
	)
	require.EqualError(t, err, "orchestrator: total output value overflows uint64")
}
