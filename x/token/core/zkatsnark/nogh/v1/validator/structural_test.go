/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"testing"

	"github.com/stretchr/testify/require"

	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func validSpendDescription() snarktoken.SpendDescription {
	return snarktoken.SpendDescription{
		CommitmentIn: make([]byte, 32),
	}
}

func validOutputDescription() snarktoken.OutputDescription {
	return snarktoken.OutputDescription{
		CommitmentOut: make([]byte, 32),
	}
}

func validBalanceProof() *snarktoken.BalanceProof {
	return &snarktoken.BalanceProof{
		Proof: make([]byte, 292),
	}
}

func TestValidateSpendDescriptionShape(t *testing.T) {
	require.NoError(t, validateSpendDescriptionShape(0, validSpendDescription(), fieldElementLen))

	d := validSpendDescription()
	d.CommitmentIn = make([]byte, 31)
	require.ErrorIs(t, validateSpendDescriptionShape(0, d, fieldElementLen), ErrMalformedAction)
}

func TestValidateOutputDescriptionShape(t *testing.T) {
	require.NoError(t, validateOutputDescriptionShape(0, validOutputDescription(), fieldElementLen))

	d := validOutputDescription()
	d.CommitmentOut = make([]byte, 31)
	require.ErrorIs(t, validateOutputDescriptionShape(0, d, fieldElementLen), ErrMalformedAction)
}

func TestValidateBalanceProofShape(t *testing.T) {
	require.NoError(t, validateBalanceProofShape(validBalanceProof()))
	require.ErrorIs(t, validateBalanceProofShape(nil), ErrMalformedAction)

	badProof := validBalanceProof()
	badProof.Proof = nil
	require.ErrorIs(t, validateBalanceProofShape(badProof), ErrMalformedAction)
}

func TestValidateTransferActionShape(t *testing.T) {
	require.ErrorIs(t, validateTransferActionShape(&snarktoken.TransferAction{TypeCommitment: make([]byte, 32)}), ErrMalformedAction)

	a := &snarktoken.TransferAction{
		TypeCommitment: make([]byte, 32),
		Inputs:         []snarktoken.SpendDescription{validSpendDescription()},
		Outputs:        []snarktoken.OutputDescription{validOutputDescription()},
		BalanceProof:   validBalanceProof(),
	}
	require.NoError(t, validateTransferActionShape(a))

	a.TypeCommitment = make([]byte, 16)
	require.ErrorIs(t, validateTransferActionShape(a), ErrMalformedAction)
}

func TestValidateIssueActionShape(t *testing.T) {
	a := &snarktoken.IssueAction{
		TokenType:      "USD",
		TypeCommitment: make([]byte, 32),
		TotalValue:     make([]byte, 32),
		Outputs:        []snarktoken.OutputDescription{validOutputDescription()},
		BalanceProof:   validBalanceProof(),
	}
	require.NoError(t, validateIssueActionShape(a))

	noTotal := *a
	noTotal.TotalValue = nil
	require.ErrorIs(t, validateIssueActionShape(&noTotal), ErrMalformedAction)

	noBP := *a
	noBP.BalanceProof = nil
	require.ErrorIs(t, validateIssueActionShape(&noBP), ErrMalformedAction)
}
