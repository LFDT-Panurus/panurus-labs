/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package token_test

import (
	"strings"
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/proto"
	"github.com/stretchr/testify/require"

	snarkactions "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/protos-go/v1/actions"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	protosv1 "github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1"
	"github.com/LFDT-Panurus/panurus/token/services/tokens/core/comm"
	putils "github.com/LFDT-Panurus/panurus/token/services/utils"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
)

func TestActionMetadata(t *testing.T) {
	t.Parallel()

	md := map[string][]byte{"k": []byte("v")}
	ta := &token.TransferAction{Outputs: []token.OutputDescription{{}}, Metadata: md}
	ia := &token.IssueAction{Outputs: []token.OutputDescription{{}}, Metadata: md}
	require.Equal(t, md, ta.GetMetadata())
	require.Equal(t, md, ia.GetMetadata())

	raw, err := ta.Serialize()
	require.NoError(t, err)
	ta2 := &token.TransferAction{}
	require.NoError(t, ta2.Deserialize(raw))
	require.Equal(t, md, ta2.GetMetadata())

	raw, err = ia.Serialize()
	require.NoError(t, err)
	ia2 := &token.IssueAction{}
	require.NoError(t, ia2.Deserialize(raw))
	require.Equal(t, md, ia2.GetMetadata())
}

func TestActionLimits(t *testing.T) {
	t.Parallel()

	limits := putils.ResourceLimits{MaxInputs: 1, MaxOutputs: 1, MaxMetadataEntries: 1, MaxMetadataKeyBytes: 2, MaxMetadataValueBytes: 2}
	validTC := make([]byte, 32)
	validProof := make([]byte, 292)
	out := token.OutputDescription{
		CommitmentOut:   make([]byte, 32),
		ValueCommitOutX: make([]byte, 32),
		ValueCommitOutY: make([]byte, 32),
		TypeCommitment:  validTC,
		OutputProof:     validProof,
		Recipient:       []byte("alice"),
	}
	in := token.SpendDescription{
		CommitmentIn:   make([]byte, 32),
		ValueCommitInX: make([]byte, 32),
		ValueCommitInY: make([]byte, 32),
		TypeCommitment: validTC,
		SpendProof:     validProof,
	}

	tests := []struct {
		name   string
		in     []token.SpendDescription
		outs   []token.OutputDescription
		md     map[string][]byte
		target error
	}{
		{"ok", []token.SpendDescription{in}, []token.OutputDescription{out}, map[string][]byte{"k": []byte("v")}, nil},
		{"too many inputs", []token.SpendDescription{in, in}, []token.OutputDescription{out}, nil, token.ErrTooManyInputs},
		{"too many outputs", []token.SpendDescription{in}, []token.OutputDescription{out, out}, nil, token.ErrTooManyOutputs},
		{"too many entries", []token.SpendDescription{in}, []token.OutputDescription{out}, map[string][]byte{"a": nil, "b": nil}, token.ErrTooManyMetadataEntries},
		{"key too large", []token.SpendDescription{in}, []token.OutputDescription{out}, map[string][]byte{"abc": nil}, token.ErrMetadataKeyTooLarge},
		{"value too large", []token.SpendDescription{in}, []token.OutputDescription{out}, map[string][]byte{"a": []byte(strings.Repeat("x", 3))}, token.ErrMetadataValueTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ta := &token.TransferAction{
				TypeCommitment:   validTC,
				BindingSignature: make([]byte, 96),
				InputIDs:         make([]*token2.ID, len(tc.in)),
				InputTokens:      make([][]byte, len(tc.in)),
				Inputs:           tc.in,
				Outputs:          tc.outs,
				Metadata:         tc.md,
			}
			ta.SetLimits(limits)
			check(t, tc.target, ta.Validate())
			raw, err := ta.Serialize()
			require.NoError(t, err)
			ta2 := &token.TransferAction{}
			ta2.SetLimits(limits)
			check(t, tc.target, ta2.Deserialize(raw))

			if len(tc.in) > 1 {
				return // issue actions have no inputs
			}
			ia := &token.IssueAction{
				Issuer:           []byte("issuer"),
				TokenType:        "USD",
				TypeCommitment:   validTC,
				TotalValue:       make([]byte, 32),
				BindingSignature: make([]byte, 96),
				Outputs:          tc.outs,
				Metadata:         tc.md,
			}
			ia.SetLimits(limits)
			check(t, tc.target, ia.Validate())
			raw, err = ia.Serialize()
			require.NoError(t, err)
			ia2 := &token.IssueAction{}
			ia2.SetLimits(limits)
			check(t, tc.target, ia2.Deserialize(raw))
		})
	}
}

func check(t *testing.T, target, err error) {
	t.Helper()
	if target == nil {
		require.NoError(t, err)

		return
	}
	require.ErrorIs(t, err, target)
}

func TestTransferDeserializeEnforcesMaxInputsOnInputIDsAndTokens(t *testing.T) {
	t.Parallel()
	limits := putils.ResourceLimits{MaxInputs: 2, MaxOutputs: 2}

	t.Run("too_many_input_ids", func(t *testing.T) {
		raw, err := proto.Marshal(&snarkactions.TransferAction{
			InputIds: []*protosv1.TokenID{{TxId: "t1"}, {TxId: "t2"}, {TxId: "t3"}},
		})
		require.NoError(t, err)
		ta := &token.TransferAction{}
		ta.SetLimits(limits)
		require.ErrorIs(t, ta.Deserialize(raw), token.ErrTooManyInputs)
	})

	t.Run("too_many_input_tokens", func(t *testing.T) {
		raw, err := proto.Marshal(&snarkactions.TransferAction{
			InputTokens: [][]byte{[]byte("a"), []byte("b"), []byte("c")},
		})
		require.NoError(t, err)
		ta := &token.TransferAction{}
		ta.SetLimits(limits)
		require.ErrorIs(t, ta.Deserialize(raw), token.ErrTooManyInputs)
	})
}

func TestIssueActionValidate_MigrationFieldsAndTypeRandomnessLength(t *testing.T) {
	t.Parallel()
	dlogRaw, err := comm.WrapTokenWithType([]byte{1, 2, 3})
	require.NoError(t, err)
	f32 := make([]byte, 32)
	f32[31] = 1
	baseAction := func() *token.IssueAction {
		return &token.IssueAction{
			Issuer:         []byte("issuer"),
			TokenType:      "USD",
			TypeCommitment: f32,
			Outputs: []token.OutputDescription{{
				CommitmentOut:   f32,
				ValueCommitOutX: f32,
				ValueCommitOutY: f32,
				TypeCommitment:  f32,
				OutputProof:     []byte{1},
				Recipient:       []byte("bob"),
			}},
			BindingSignature: make([]byte, 96),
			TotalValue:       make([]byte, 32),
			Inputs: []*token.IssueActionInput{{
				ID:    token2.ID{TxId: "tx1", Index: 0},
				Token: dlogRaw,
				Migration: &token.MigrationDescription{
					ValueCommitInX: f32,
					ValueCommitInY: f32,
					MigrationProof: []byte{1},
				},
			}},
			TypeRandomness: f32,
		}
	}

	require.NoError(t, baseAction().Validate())

	badTR := baseAction()
	badTR.TypeRandomness = []byte{0x01}
	require.Error(t, badTR.Validate())

	badX := baseAction()
	badX.Inputs[0].Migration.ValueCommitInX = nil
	require.ErrorIs(t, badX.Validate(), token.ErrInvalidUpgradeInput)

	badY := baseAction()
	badY.Inputs[0].Migration.ValueCommitInY = []byte{1, 2}
	require.ErrorIs(t, badY.Validate(), token.ErrInvalidUpgradeInput)

	badProof := baseAction()
	badProof.Inputs[0].Migration.MigrationProof = nil
	require.ErrorIs(t, badProof.Validate(), token.ErrInvalidUpgradeInput)
}
