/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func setupVariableArityTestEnv(t *testing.T, proofSystem string, curve ecc.ID) (*pp.PublicParams, *prover.Orchestrator, *prepared.Verifier) {
	t.Helper()
	p := pp.DefaultPublicParams()
	p.ProofSystem = proofSystem
	p.Curve = curve
	p.MaxBits = 16
	_, err := setup.SetupAll(p)
	require.NoError(t, err)

	base, err := prepared.NewParams(p)
	require.NoError(t, err)
	pr, err := prepared.NewProverFrom(base)
	require.NoError(t, err)
	vr, err := prepared.NewVerifierFrom(base)
	require.NoError(t, err)

	orch := prover.NewOrchestrator(pr)

	return p, orch, vr
}

func decodedFromTransfer(action *snarktoken.TransferAction) ([]decodedSpend, []decodedOutput) {
	ins := make([]decodedSpend, len(action.Inputs))
	for i, d := range action.Inputs {
		ins[i] = decodedSpend{
			CommitmentBytes: d.CommitmentIn,
			Commitment:      new(big.Int).SetBytes(d.CommitmentIn),
		}
	}
	outs := make([]decodedOutput, len(action.Outputs))
	for j, d := range action.Outputs {
		outs[j] = decodedOutput{
			CommitmentBytes: d.CommitmentOut,
			Commitment:      new(big.Int).SetBytes(d.CommitmentOut),
			RecipientBytes:  d.Recipient,
		}
	}

	return ins, outs
}

func decodedFromIssue(action *snarktoken.IssueAction) []decodedOutput {
	outs := make([]decodedOutput, len(action.Outputs))
	for j, d := range action.Outputs {
		outs[j] = decodedOutput{
			CommitmentBytes: d.CommitmentOut,
			Commitment:      new(big.Int).SetBytes(d.CommitmentOut),
			RecipientBytes:  d.Recipient,
		}
	}

	return outs
}

func TestVariableArity_PlonkEndToEnd(t *testing.T) {
	p, orch, vr := setupVariableArityTestEnv(t, setup.ProofSystemPlonk, ecc.BN254)
	ctx := context.Background()

	// 1. Issue with 1 output: ActionCircuit(0, 0, 1)
	issue1, _, err := orch.BuildIssueAction(ctx, []byte("issuer"), []prover.OutputRequest{
		{Value: 100, TokenType: "USD", Recipient: []byte("alice")},
	}, "USD", p, nil)
	require.NoError(t, err)
	require.NoError(t, verifyActionProof(vr, snarktoken.ActionTypeIssue, new(big.Int).SetBytes(issue1.TypeCommitment), issue1.TypeCommitment, nil, nil, decodedFromIssue(issue1), issue1.BalanceProof, 100))

	// 2. Issue with 5 outputs: ActionCircuit(0, 0, 5)
	issue5, notes5, err := orch.BuildIssueAction(ctx, []byte("issuer"), []prover.OutputRequest{
		{Value: 10, TokenType: "USD", Recipient: []byte("a")},
		{Value: 20, TokenType: "USD", Recipient: []byte("b")},
		{Value: 30, TokenType: "USD", Recipient: []byte("c")},
		{Value: 40, TokenType: "USD", Recipient: []byte("d")},
		{Value: 50, TokenType: "USD", Recipient: []byte("e")},
	}, "USD", p, nil)
	require.NoError(t, err)
	require.NoError(t, verifyActionProof(vr, snarktoken.ActionTypeIssue, new(big.Int).SetBytes(issue5.TypeCommitment), issue5.TypeCommitment, nil, nil, decodedFromIssue(issue5), issue5.BalanceProof, 150))

	// 3. Transfer with 4 inputs and 3 outputs: ActionCircuit(4, 0, 3)
	tx, _, err := orch.BuildTransferAction(
		ctx,
		[]prover.SpendRequest{{Note: notes5[0]}, {Note: notes5[1]}, {Note: notes5[2]}, {Note: notes5[3]}},
		[]prover.OutputRequest{
			{Value: 25, TokenType: "USD", Recipient: []byte("r1")},
			{Value: 35, TokenType: "USD", Recipient: []byte("r2")},
			{Value: 40, TokenType: "USD", Recipient: []byte("r3")},
		},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)

	dIn, dOut := decodedFromTransfer(tx)
	tcInt := new(big.Int).SetBytes(tx.TypeCommitment)
	require.NoError(t, verifyActionProof(vr, snarktoken.ActionTypeTransfer, tcInt, tx.TypeCommitment, dIn, nil, dOut, tx.BalanceProof, 0))

	// 4. Reject tampered ActionType / Recipient
	require.ErrorIs(t, verifyActionProof(vr, snarktoken.ActionTypeIssueMigration, tcInt, tx.TypeCommitment, dIn, nil, dOut, tx.BalanceProof, 0), ErrInvalidBalanceProof)
	badOut := append([]decodedOutput(nil), dOut...)
	badOut[0].RecipientBytes = []byte("mallory")
	require.ErrorIs(t, verifyActionProof(vr, snarktoken.ActionTypeTransfer, tcInt, tx.TypeCommitment, dIn, nil, badOut, tx.BalanceProof, 0), ErrInvalidBalanceProof)
}

func TestVariableArity_PlonkFRIEndToEnd(t *testing.T) {
	p, orch, vr := setupVariableArityTestEnv(t, setup.ProofSystemPlonkFRI, ecc.BN254)
	ctx := context.Background()

	ins := make([]prover.SpendRequest, 3)
	for i := range ins {
		n, err := snarktoken.NewRandomNote(uint64((i+1)*10), "USD", p.Curve)
		require.NoError(t, err)
		ins[i] = prover.SpendRequest{Note: n}
	}
	tx, _, err := orch.BuildTransferAction(
		ctx,
		ins,
		[]prover.OutputRequest{
			{Value: 25, TokenType: "USD", Recipient: []byte("bob")},
			{Value: 35, TokenType: "USD", Recipient: []byte("alice")},
		},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)

	dIn, dOut := decodedFromTransfer(tx)
	require.NoError(t, verifyActionProof(vr, snarktoken.ActionTypeTransfer, new(big.Int).SetBytes(tx.TypeCommitment), tx.TypeCommitment, dIn, nil, dOut, tx.BalanceProof, 0))
}
