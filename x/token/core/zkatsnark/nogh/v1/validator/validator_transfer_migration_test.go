/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package validator_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils/dlogpp"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/validator"
	dlogtoken "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/token"
)

func cloneTransfer(t *testing.T, a *snarktoken.TransferAction) *snarktoken.TransferAction {
	t.Helper()
	raw, err := a.Serialize()
	require.NoError(t, err)
	out := &snarktoken.TransferAction{}
	require.NoError(t, out.Deserialize(raw))

	return out
}

// TestTransferInPlaceDLogUpgrade_EndToEnd verifies that legacy ZKAT-DLOG
// outputs are spent directly in a zkatsnark transfer (upgraded in place),
// passing the auditor, standalone ValidateTransfer, and the full validator
// pipeline.
func TestTransferInPlaceDLogUpgrade_EndToEnd(t *testing.T) {
	cfg := dlogUpgradeConfiguration(t)
	f, err := testutils.NewDLogInPlaceFixture(cfg, []uint64{10, 22})
	require.NoError(t, err)

	require.True(t, f.Action.HasDLogSpends())
	require.Equal(t, string(testutils.UpgradeTokenType), f.Action.TokenType)
	require.Len(t, f.Action.TypeRandomness, 32)
	for _, in := range f.Action.Inputs {
		require.NotNil(t, in.Migration)
		require.Empty(t, in.CommitmentIn)
		require.Empty(t, in.SpendProof)
	}
	require.NoError(t, f.Action.Validate())

	tr, md, err := f.Request()
	require.NoError(t, err)
	require.NoError(t, f.AuditorService.AuditorCheck(t.Context(), tr, md, "tx"))
	require.NoError(t, f.Validator.ValidateTransfer(f.Action))
	require.NoError(t, f.SignAndVerify("tx"))
}

// TestTransferInPlaceDLogUpgrade_Rejections verifies that tampered in-place
// ZKAT-DLOG transfers are rejected at the expected layer.
func TestTransferInPlaceDLogUpgrade_Rejections(t *testing.T) {
	cfg := dlogUpgradeConfiguration(t)
	f, err := testutils.NewDLogInPlaceFixture(cfg, []uint64{10, 22})
	require.NoError(t, err)
	honest := cloneTransfer(t, f.Action)

	t.Run("stripped TokenType", func(t *testing.T) {
		a := cloneTransfer(t, honest)
		a.TokenType = ""
		require.ErrorIs(t, f.Validator.ValidateTransfer(a), validator.ErrMalformedAction)
	})

	t.Run("stripped TypeRandomness", func(t *testing.T) {
		a := cloneTransfer(t, honest)
		a.TypeRandomness = nil
		require.ErrorIs(t, f.Validator.ValidateTransfer(a), validator.ErrMalformedAction)
	})

	t.Run("wrong TokenType", func(t *testing.T) {
		a := cloneTransfer(t, honest)
		a.TokenType = "OTHER"
		require.ErrorIs(t, f.Validator.ValidateTransfer(a), validator.ErrTypeMismatch)
	})

	t.Run("wrong TypeRandomness", func(t *testing.T) {
		a := cloneTransfer(t, honest)
		a.TypeRandomness[31] ^= 0x01
		require.ErrorIs(t, f.Validator.ValidateTransfer(a), validator.ErrTypeMismatch)
	})

	t.Run("corrupted migration proof", func(t *testing.T) {
		a := cloneTransfer(t, honest)
		a.Inputs[0].Migration.MigrationProof[0] ^= 0xff
		require.ErrorIs(t, f.Validator.ValidateTransfer(a), validator.ErrInvalidProof)
	})

	t.Run("altered ledger commitment in InputTokens", func(t *testing.T) {
		a := cloneTransfer(t, honest)
		tok := &dlogtoken.Token{}
		require.NoError(t, tok.Deserialize(a.InputTokens[0], cfg.LegacyDLog.Curve))
		tok.Data = tok.Data.Copy()
		tok.Data.Add(cfg.LegacyDLog.PedersenGenerators[1])
		raw, err := tok.Serialize()
		require.NoError(t, err)
		a.InputTokens[0] = raw
		require.ErrorIs(t, f.Validator.ValidateTransfer(a), validator.ErrInvalidProof)
	})

	t.Run("ledger token differs from action InputTokens", func(t *testing.T) {
		f2, err := testutils.NewDLogInPlaceFixture(cfg, []uint64{10})
		require.NoError(t, err)
		other, err := dlogpp.Mint(cfg.LegacyDLog, f2.Owner.ID, string(testutils.UpgradeTokenType), 10)
		require.NoError(t, err)
		f2.Ledger.Store(f2.IDs[0], other.Raw)
		require.ErrorIs(t, f2.SignAndVerify("tx"), validator.ErrCommitmentMismatch)
	})

	t.Run("migration not configured", func(t *testing.T) {
		p := *cfg.PP
		p.PKMigration, p.VKMigration = nil, nil
		p.LegacyDLogPublicParams = nil
		ver, err := prepared.NewVerifier(&p)
		require.NoError(t, err)
		val, err := validator.NewValidator(ver, nil, testutils.ResourceLimitsFor(p.ProofSystem))
		require.NoError(t, err)
		require.ErrorIs(t, val.ValidateTransfer(honest), validator.ErrMigrationNotConfigured)
	})
}
