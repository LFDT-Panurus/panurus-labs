/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package testutils

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	putils "github.com/LFDT-Panurus/panurus/token/services/utils"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/token"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
)

// idemixTestdataPath points at the idemix MSP material shared with
// zkatdlog/nogh/v1 (generic idemix fixtures, nothing zkatdlog-specific).
const idemixTestdataPath = "testdata"

var testCurves = []ecc.ID{ecc.BN254, ecc.BLS12_381}

func TestNewEnv(t *testing.T) {
	configurations, err := NewSetupConfigurations(idemixTestdataPath, testCurves, idemixnym.IdentityType)
	require.NoError(t, err)

	for _, curveID := range testCurves {
		configuration, err := configurations.GetSetupConfiguration(curveID)
		require.NoError(t, err)

		env, err := NewEnv(configuration)
		require.NoError(t, err, "failed to build env for curve [%s]", curveID)
		require.NotNil(t, env)

		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithIssueTxID, env.TRWithIssueRaw)
		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithRedeemTxID, env.TRWithRedeemRaw)
		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithTransferTxID, env.TRWithTransferRaw)
		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithSwapTxID, env.TRWithSwapRaw)
		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithPublicMetadataIssueTxID, env.TRWithPublicMetadataIssueRaw)
		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithPublicMetadataTransferTxID, env.TRWithPublicMetadataTransferRaw)
		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithMultiAuditorTransferTxID, env.TRWithMultiAuditorTransferRaw)

		// Negative fixtures: validation over the real validator stack must fail.
		_, _, err = env.Engine.VerifyTokenRequestFromRaw(t.Context(), env.Ledger.GetState, driver.TokenRequestAnchor(env.TRWithUnclaimedMetadataTransferTxID), env.TRWithUnclaimedMetadataTransferRaw)
		require.Error(t, err, "unclaimed-metadata transfer must fail re-validation for curve [%s]", curveID)

		_, _, err = env.Engine.VerifyTokenRequestFromRaw(t.Context(), env.Ledger.GetState, driver.TokenRequestAnchor(env.TRWithExtraSignatureTransferTxID), env.TRWithExtraSignatureTransferRaw)
		require.Error(t, err, "extra-signature transfer must fail re-validation for curve [%s]", curveID)
	}
}

func assertPositiveFixture(t *testing.T, engine *validator.Validator, l *ledger, txID string, raw []byte) {
	t.Helper()
	_, _, err := engine.VerifyTokenRequestFromRaw(t.Context(), l.GetState, driver.TokenRequestAnchor(txID), raw)
	assert.NoError(t, err)
}

func TestNewOpenPolicyEnv(t *testing.T) {
	configurations, err := NewOpenIssuerPolicySetupConfigurations(SetupParams{
		IdemixTestdataPath: idemixTestdataPath,
		CurveIDs:           testCurves,
		OwnerIdentityType:  idemixnym.IdentityType,
	})
	require.NoError(t, err)

	for _, curveID := range testCurves {
		configuration, err := configurations.GetSetupConfiguration(curveID)
		require.NoError(t, err)

		env, err := NewOpenPolicyEnv(configuration)
		require.NoError(t, err, "failed to build open-policy env for curve [%s]", curveID)
		require.NotNil(t, env)

		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithOpenPolicyIssueTxID, env.TRWithOpenPolicyIssueRaw)
		assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithOpenPolicyRedeemTxID, env.TRWithOpenPolicyRedeemRaw)
	}
}

func TestSaveTransferToFile(t *testing.T) {
	metadata := &driver.TokenRequestMetadata{
		Actions: []*driver.ActionMetadataEntry{
			{
				ActionID: 1,
				IssueMetadata: &driver.IssueMetadata{
					Issuer: driver.AuditableIdentity{
						Identity:  []byte{1, 2, 3, 4, 5},
						AuditInfo: []byte{6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
					},
					Inputs:       []*driver.IssueInputMetadata{},
					Outputs:      []*driver.IssueOutputMetadata{},
					ExtraSigners: []driver.AuditableIdentity{},
				},
			},
		},
		Application: nil,
	}
	inputs := map[string]*token.Token{
		token.ID{TxId: "a_transaction_id", Index: 1}.String(): {
			Owner:    []byte("an_owner"),
			Type:     "a_type",
			Quantity: "a_quantity",
		},
	}
	e := &Env{
		TRWithTransferTxID:     "tx123",
		TRWithTransferRaw:      []byte{1, 2, 3, 4, 5},
		TRWithTransferMetadata: metadata,
		TRWithTransferInputs:   inputs,
	}
	path := filepath.Join(t.TempDir(), "transfer.json")
	err := e.SaveTransferToFile(path)
	require.NoError(t, err)

	b, err := os.ReadFile(path)
	require.NoError(t, err)

	var payload TestCase
	err = json.Unmarshal(b, &payload)
	require.NoError(t, err)
	require.Equal(t, e.TRWithTransferTxID, payload.TxID)

	decoded, err := base64.StdEncoding.DecodeString(payload.ReqRaw)
	require.NoError(t, err)
	require.Equal(t, e.TRWithTransferRaw, decoded)

	metadataBytes, err := base64.StdEncoding.DecodeString(payload.Metadata)
	require.NoError(t, err)
	decodedMetadata := &driver.TokenRequestMetadata{}
	require.NoError(t, decodedMetadata.FromBytes(metadataBytes))
	require.Equal(t, metadata, decodedMetadata)

	require.Equal(t, inputs, payload.Inputs.Inputs)
}

// TestNewEnv_PQIdemixOwners runs the issue, transfer, redeem and swap fixtures with pqidemix
// owners through the real validator: owner signatures are pqidemix signatures.
func TestNewEnv_PQIdemixOwners(t *testing.T) {
	configurations, err := NewSetupConfigurations(idemixTestdataPath, []ecc.ID{ecc.BN254}, pqidemix.IdentityType)
	require.NoError(t, err)
	configuration, err := configurations.GetSetupConfiguration(ecc.BN254)
	require.NoError(t, err)
	require.NotEmpty(t, configuration.PP.PQIdemixIssuerPublicKeys)

	env, err := NewEnv(configuration)
	require.NoError(t, err)

	assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithIssueTxID, env.TRWithIssueRaw)
	assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithRedeemTxID, env.TRWithRedeemRaw)
	assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithTransferTxID, env.TRWithTransferRaw)
	assertPositiveFixture(t, env.Engine, env.Ledger, env.TRWithSwapTxID, env.TRWithSwapRaw)

	_, _, err = env.Engine.VerifyTokenRequestFromRaw(t.Context(), env.Ledger.GetState, driver.TokenRequestAnchor(env.TRWithExtraSignatureTransferTxID), env.TRWithExtraSignatureTransferRaw)
	require.Error(t, err)
}

// TestPQIdemixSignatureSizeVsLimits pins why pqidemix deployments must raise the resource limits:
// a pqidemix signature does not fit the default limit, but fits the raised one.
func TestPQIdemixSignatureSizeVsLimits(t *testing.T) {
	owner, _, err := LoadPQIdemixOwnerIdentity(t.Context())
	require.NoError(t, err)
	sig, err := owner.Signer.Sign([]byte("message"))
	require.NoError(t, err)

	require.Greater(t, len(sig), putils.DefaultResourceLimits().MaxSignatureBytes)
	require.LessOrEqual(t, len(sig), PQIdemixMaxSignatureBytes)
	require.LessOrEqual(t, 4*len(sig), PQIdemixMaxRequestBytes)
}

func TestNewTransferEnv(t *testing.T) {
	configurations, err := NewSetupConfigurations(idemixTestdataPath, []ecc.ID{ecc.BN254}, idemixnym.IdentityType)
	require.NoError(t, err)
	configuration, err := configurations.GetSetupConfiguration(ecc.BN254)
	require.NoError(t, err)

	_, err = NewTransferEnv(configuration, 0, 1)
	require.Error(t, err)
	_, err = NewTransferEnv(configuration, 1, 0)
	require.Error(t, err)

	env, err := NewTransferEnv(configuration, 2, 3)
	require.NoError(t, err)
	require.NotNil(t, env)

	actions, _, err := env.Engine.VerifyTokenRequestFromRaw(
		t.Context(),
		env.Ledger.GetState,
		driver.TokenRequestAnchor(env.TRWithTransferTxID),
		env.TRWithTransferRaw,
	)
	require.NoError(t, err)
	require.Len(t, actions, 1)

	ta, ok := actions[0].(*snarktoken.TransferAction)
	require.True(t, ok)
	require.Len(t, ta.Inputs, 2)
	require.Len(t, ta.InputIDs, 2)
	require.Len(t, ta.InputTokens, 2)
	require.Len(t, ta.Outputs, 3)

	var auditorSigs, actionSigs int
	for _, sig := range env.TRWithTransfer.Signatures {
		if sig.Auditor != nil {
			auditorSigs++
		}
		if sig.Action != nil {
			actionSigs++
		}
	}
	assert.Equal(t, 1, auditorSigs)
	assert.Equal(t, 2, actionSigs)
}

func TestResourceLimitsFor(t *testing.T) {
	defaults := putils.DefaultResourceLimits()
	cases := []struct {
		proofSystem string
		raised      bool
	}{
		{"", false},
		{"groth16", false},
		{"plonk", false},
		{"plonkfri", true},
		{"hyperplonk", true},
		{"hyperplonk-johnson", true},
		{"hyperplonk-capacity", true},
	}
	for _, tc := range cases {
		t.Run(tc.proofSystem, func(t *testing.T) {
			got := ResourceLimitsFor(tc.proofSystem)
			if tc.raised {
				assert.Equal(t, 16<<20, got.MaxRequestBytes)
				assert.Equal(t, 16<<20, got.MaxActionBytes)
				assert.Equal(t, 4<<20, got.MaxProofBytes)
			} else {
				assert.Equal(t, defaults, got)
			}
		})
	}
}
