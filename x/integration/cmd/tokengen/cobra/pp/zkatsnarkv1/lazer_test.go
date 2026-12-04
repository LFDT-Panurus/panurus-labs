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
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/lazer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newLazerIssuerDir writes a lazer issuer key pair to a new directory and returns the directory and the public key.
func newLazerIssuerDir(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	sk, pk := lazer.NewIssuerKey()
	require.NoError(t, lazer.WriteIssuerKeys(dir, sk, pk))

	return dir, pk
}

func TestGen_Lazer(t *testing.T) {
	dir1, pk1 := newLazerIssuerDir(t)
	dir2, pk2 := newLazerIssuerDir(t)

	t.Run("keys are stored in order", func(t *testing.T) {
		args := fastArgs(t.TempDir())
		args.LazerMSPDirs = []string{dir1, dir2}
		var raw []byte
		var err error
		captureStdout(t, func() { raw, err = Gen(args) })
		require.NoError(t, err)

		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		require.Len(t, p.LazerIssuerPublicKeys, 2)
		assert.Equal(t, pk1, p.LazerIssuerPublicKeys[0].PublicKey)
		assert.Equal(t, pk2, p.LazerIssuerPublicKeys[1].PublicKey)
		require.Len(t, p.IdemixIssuerPublicKeys, 1)
	})

	t.Run("no lazer dir leaves the keys empty", func(t *testing.T) {
		var raw []byte
		var err error
		captureStdout(t, func() { raw, err = Gen(fastArgs(t.TempDir())) })
		require.NoError(t, err)
		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Empty(t, p.LazerIssuerPublicKeys)
	})

	t.Run("public key directly in the directory", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, lazer.ConfigFileIssuerPublicKey), pk1, 0o600))
		keys, err := loadLazerIssuerPublicKeys([]string{dir})
		require.NoError(t, err)
		require.Len(t, keys, 1)
		assert.Equal(t, pk1, keys[0].PublicKey)
	})

	t.Run("missing directory", func(t *testing.T) {
		args := fastArgs(t.TempDir())
		args.LazerMSPDirs = []string{filepath.Join(t.TempDir(), "missing")}
		_, err := Gen(args)
		require.Error(t, err)
	})

	t.Run("empty key", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, lazer.ExtraPathElement), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, lazer.ExtraPathElement, lazer.ConfigFileIssuerPublicKey), nil, 0o600))
		_, err := loadLazerIssuerPublicKeys([]string{dir})
		require.Error(t, err)
	})
}

func TestCmd_LazerFlag(t *testing.T) {
	f := Cmd().Flags().Lookup("lazer")
	require.NotNil(t, f)
	assert.Equal(t, "l", f.Shorthand)
}

func TestUpdate_PreservesLazerKeys(t *testing.T) {
	dir, pk := newLazerIssuerDir(t)
	args := fastArgs(t.TempDir())
	args.LazerMSPDirs = []string{dir}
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
	require.Len(t, p.LazerIssuerPublicKeys, 1)
	assert.Equal(t, pk, p.LazerIssuerPublicKeys[0].PublicKey)
	assert.Len(t, p.Auditors(), 1)
}
