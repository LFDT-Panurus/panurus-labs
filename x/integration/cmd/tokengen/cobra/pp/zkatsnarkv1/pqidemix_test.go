/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnarkv1

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPQIdemixIssuerDir writes a pqidemix issuer key pair to a new directory and returns the directory and the public key.
func newPQIdemixIssuerDir(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	sk, pk, err := ca.NewIssuerKey()
	require.NoError(t, err)
	require.NoError(t, ca.WriteIssuerKeys(dir, sk, pk))

	return dir, pk
}

func TestGen_PQIdemix(t *testing.T) {
	dir1, pk1 := newPQIdemixIssuerDir(t)
	dir2, pk2 := newPQIdemixIssuerDir(t)

	t.Run("keys are stored in order", func(t *testing.T) {
		args := fastArgs(t.TempDir())
		args.PQIdemixMSPDirs = []string{dir1, dir2}
		var raw []byte
		var err error
		captureStdout(t, func() { raw, err = Gen(args) })
		require.NoError(t, err)

		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		require.Len(t, p.PQIdemixIssuerPublicKeys, 2)
		assert.Equal(t, pk1, p.PQIdemixIssuerPublicKeys[0].PublicKey)
		assert.Equal(t, pk2, p.PQIdemixIssuerPublicKeys[1].PublicKey)
		require.Len(t, p.IdemixIssuerPublicKeys, 1)
	})

	t.Run("no pqidemix dir leaves the keys empty", func(t *testing.T) {
		var raw []byte
		var err error
		captureStdout(t, func() { raw, err = Gen(fastArgs(t.TempDir())) })
		require.NoError(t, err)
		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Empty(t, p.PQIdemixIssuerPublicKeys)
	})

	t.Run("public key directly in the directory", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, pqidemix.ConfigFileIssuerPublicKey), pk1, 0o600))
		keys, err := loadPQIdemixIssuerPublicKeys([]string{dir})
		require.NoError(t, err)
		require.Len(t, keys, 1)
		assert.Equal(t, pk1, keys[0].PublicKey)
	})

	t.Run("missing directory", func(t *testing.T) {
		args := fastArgs(t.TempDir())
		args.PQIdemixMSPDirs = []string{filepath.Join(t.TempDir(), "missing")}
		_, err := Gen(args)
		require.Error(t, err)
	})

	t.Run("empty key", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, pqidemix.ExtraPathElement), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, pqidemix.ExtraPathElement, pqidemix.ConfigFileIssuerPublicKey), nil, 0o600))
		_, err := loadPQIdemixIssuerPublicKeys([]string{dir})
		require.Error(t, err)
	})
}

func TestCmd_PQIdemixFlag(t *testing.T) {
	f := Cmd().Flags().Lookup("pqidemix")
	require.NotNil(t, f)
}

func TestUpdate_PreservesPQIdemixKeys(t *testing.T) {
	dir, pk := newPQIdemixIssuerDir(t)
	args := fastArgs(t.TempDir())
	args.PQIdemixMSPDirs = []string{dir}
	captureStdout(t, func() {
		_, err := Gen(args)
		require.NoError(t, err)
	})

	out := t.TempDir()
	require.NoError(t, Update(&UpdateArgs{
		InputFile: filepath.Join(args.OutputDir, "zkatsnarkv1_pp.json"),
		OutputDir: out,
		Auditors:  []string{auditorDir},
	}))
	raw, err := os.ReadFile(filepath.Join(out, "zkatsnarkv1_pp.json"))
	require.NoError(t, err)
	p, err := pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Len(t, p.PQIdemixIssuerPublicKeys, 1)
	assert.Equal(t, pk, p.PQIdemixIssuerPublicKeys[0].PublicKey)
	assert.Len(t, p.Auditors(), 1)
}
