/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ca_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
)

func TestNewIssuerKeyAndReadWrite(t *testing.T) {
	isk, ipk, err := ca.NewIssuerKey()
	require.NoError(t, err)
	assert.Len(t, isk, anoncreds.PrivKeyLen)
	assert.Len(t, ipk, anoncreds.PubKeyLen)

	dir := t.TempDir()
	require.NoError(t, ca.WriteIssuerKeys(dir, isk, ipk))

	gotSK, gotPK, err := ca.ReadIssuerKeys(dir)
	require.NoError(t, err)
	assert.Equal(t, isk, gotSK)
	assert.Equal(t, ipk, gotPK)

	// Swapped (ipk, isk) must be rejected by WriteIssuerKeys.
	require.Error(t, ca.WriteIssuerKeys(t.TempDir(), ipk, isk))

	// Writing with nil sk only writes the public key.
	pubOnlyDir := t.TempDir()
	require.NoError(t, ca.WriteIssuerKeys(pubOnlyDir, nil, ipk))
	_, _, err = ca.ReadIssuerKeys(pubOnlyDir)
	require.Error(t, err)
	rawPK, err := os.ReadFile(filepath.Join(pubOnlyDir, ca.ExtraPathElement, ca.ConfigFileIssuerPublicKey))
	require.NoError(t, err)
	assert.Equal(t, ipk, rawPK)
}

func TestIssueSignerConfigAndFiles(t *testing.T) {
	isk, ipk, err := ca.NewIssuerKey()
	require.NoError(t, err)

	signer, err := ca.IssueSignerConfig(isk, ipk, "org1", "member", "alice", "rh-001")
	require.NoError(t, err)
	require.NotNil(t, signer)
	assert.Equal(t, ca.Profile128, signer.ProfileID)
	assert.Equal(t, ca.AlgMLDSA65, signer.EphemAlgID)
	assert.Equal(t, "org1", signer.OU)
	assert.Equal(t, "member", signer.Role)
	assert.Equal(t, "alice", signer.EnrollmentID)
	assert.Equal(t, "rh-001", signer.RevocationHandle)
	assert.NotEmpty(t, signer.Cred)
	assert.Greater(t, len(signer.Sk), anoncreds.AttrLen)

	dir := t.TempDir()
	require.NoError(t, ca.WriteIssuerKeys(dir, nil, ipk))
	require.NoError(t, ca.WriteSignerConfig(dir, signer, true))

	remote := *signer
	remote.Sk = nil
	require.NoError(t, ca.WriteSignerConfig(dir, &remote, false))

	conf, err := ca.NewConfig(dir)
	require.NoError(t, err)
	require.NotNil(t, conf.Signer)
	assert.Equal(t, ca.ProtocolVersionV1, conf.Version)
	assert.Equal(t, ca.Profile128, conf.ProfileID)
	assert.Equal(t, ca.AlgMLDSA65, conf.EphemAlgID)
	assert.Equal(t, ipk, conf.IPK)
	assert.Equal(t, signer, conf.Signer)
}

func TestIssueSignerConfigWithAlg(t *testing.T) {
	isk, ipk, err := ca.NewIssuerKey()
	require.NoError(t, err)

	signer, err := ca.IssueSignerConfigWithAlg(isk, ipk, ca.Profile128, ca.AlgMLDSA44, "org2", "admin", "bob", "rh-002")
	require.NoError(t, err)
	require.NotNil(t, signer)
	assert.Equal(t, ca.Profile128, signer.ProfileID)
	assert.Equal(t, ca.AlgMLDSA44, signer.EphemAlgID)
	assert.NotEmpty(t, signer.Cred)
	assert.Greater(t, len(signer.Sk), anoncreds.AttrLen)

	// Invalid profile ID and algorithm ID must fail.
	_, err = ca.IssueSignerConfigWithAlg(isk, ipk, 0x99, ca.AlgMLDSA65, "org2", "admin", "bob", "rh-002")
	require.Error(t, err)

	_, err = ca.IssueSignerConfigWithAlg(isk, ipk, ca.Profile128, 0x99, "org2", "admin", "bob", "rh-002")
	require.Error(t, err)

	// Invalid issuer key lengths must fail.
	_, err = ca.IssueSignerConfigWithAlg([]byte("short"), ipk, ca.Profile128, ca.AlgMLDSA65, "org2", "admin", "bob", "rh-002")
	require.Error(t, err)
}
