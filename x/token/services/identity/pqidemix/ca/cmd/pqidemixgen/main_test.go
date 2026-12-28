/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
)

func TestPQIdemixGenEndToEndAndOverwriteGuard(t *testing.T) {
	caDir := t.TempDir()
	userDir := t.TempDir()

	// ca-keygen creates 0o600 key files.
	require.NoError(t, run([]string{"ca-keygen", "-out", caDir}))
	skInfo, err := os.Stat(filepath.Join(caDir, ca.ExtraPathElement, ca.ConfigFileIssuerSecretKey))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), skInfo.Mode().Perm())

	// Second ca-keygen without -force must refuse to overwrite.
	require.Error(t, run([]string{"ca-keygen", "-out", caDir}))

	// With -force it succeeds.
	require.NoError(t, run([]string{"ca-keygen", "-out", caDir, "-force"}))

	// signerconfig generates both SignerConfigFull and SignerConfig (mldsa65).
	require.NoError(t, run([]string{
		"signerconfig", "-ca", caDir, "-out", userDir,
		"-eid", "alice", "-ou", "org1", "-role", "member", "-alg", "mldsa65",
	}))
	scInfo, err := os.Stat(filepath.Join(userDir, ca.ConfigDirUser, ca.ConfigFileSignerFull))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), scInfo.Mode().Perm())

	// Overwrite refusal without -force, allowed with -force.
	require.Error(t, run([]string{
		"signerconfig", "-ca", caDir, "-out", userDir,
		"-eid", "alice", "-ou", "org1",
	}))
	require.NoError(t, run([]string{
		"signerconfig", "-ca", caDir, "-out", userDir,
		"-eid", "alice", "-ou", "org1", "-alg", "mldsa44", "-force",
	}))

	// Generated config loads cleanly in pqidemix.NewConfig.
	conf, err := pqidemix.NewConfig(userDir)
	require.NoError(t, err)
	require.NotNil(t, conf.Signer)
	assert.Equal(t, "alice", conf.Signer.EnrollmentID)
	assert.Equal(t, "org1", conf.Signer.OU)
	assert.Equal(t, ca.AlgMLDSA44, conf.EphemAlgID)

	// Invalid commands and flags fail cleanly.
	require.Error(t, run(nil))
	require.Error(t, run([]string{"unknown"}))
	require.Error(t, run([]string{"ca-keygen"}))
	require.Error(t, run([]string{"signerconfig", "-ca", caDir, "-out", t.TempDir(), "-eid", "a", "-ou", "b", "-alg", "bad"}))
}
