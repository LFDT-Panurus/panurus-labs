/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnarkv1

import (
	"os"
	"path/filepath"
	"testing"

	zkatsnark "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus/cmd/tokengen/cobra/pp/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDriverIdentifier(t *testing.T) {
	assert.Equal(t, string(zkatsnark.NewPPMFactory().Name), DriverIdentifier)
}

// TestCmd tests the Cmd function.
func TestCmd(t *testing.T) {
	t.Run("trailing_args", func(t *testing.T) {
		cmd := Cmd()
		require.NotNil(t, cmd)
		assert.Equal(t, DriverIdentifier, cmd.Use)
		cmd.SetArgs([]string{"extra"})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "trailing args detected")
	})

	t.Run("invalid_proof_system", func(t *testing.T) {
		cmd := Cmd()
		cmd.SetArgs([]string{"--pqidemix", pqidemixDir, "--proof-system", "foo", "--output", t.TempDir()})
		err := cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported proof system")
	})

	t.Run("success", func(t *testing.T) {
		cmd := Cmd()
		out := t.TempDir()
		cmd.SetArgs([]string{
			"--pqidemix", pqidemixDir, "--issuers", issuerDir, "--auditors", auditorDir,
			"--proof-system", "plonk", "--curve", "bn254", "--bits", "8", "--output", out,
		})
		require.NoError(t, cmd.Execute())
		raw, err := os.ReadFile(filepath.Join(out, "zkatsnarkv1_pp.json"))
		require.NoError(t, err)
		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Equal(t, "plonk", p.ProofSystem)
		assert.Equal(t, uint64(8), p.PrecisionValue)
	})

	t.Run("success_binius64", func(t *testing.T) {
		cmd := Cmd()
		out := t.TempDir()
		cmd.SetArgs([]string{
			"--pqidemix", pqidemixDir, "--issuers", issuerDir, "--auditors", auditorDir,
			"--proof-system", "binius64", "--commitment-scheme", "sha256-binius",
			"--whir-log-inv-rate", "2", "--bits", "64", "--output", out,
		})
		require.NoError(t, cmd.Execute())
		raw, err := os.ReadFile(filepath.Join(out, "zkatsnarkv1_pp.json"))
		require.NoError(t, err)
		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Equal(t, "binius64", p.ProofSystem)
		assert.Equal(t, "sha256-binius", p.CommitmentScheme)
		assert.Equal(t, ecc.BLS12_381, p.Curve)
		assert.Equal(t, 2, p.WHIRLogInvRate)
		assert.Equal(t, 64, p.MaxBits)
		assert.Empty(t, p.PlonkSRS)
		assert.Len(t, p.PQIdemixIssuerPublicKeys, 1)
	})
}

// TestGen tests the Gen function.
func TestGen(t *testing.T) {
	issuerID, err := common.GetX509Identity(issuerDir)
	require.NoError(t, err)
	auditorID, err := common.GetX509Identity(auditorDir)
	require.NoError(t, err)

	for _, ps := range []string{"plonk", "plonkfri", "hyperplonk"} {
		t.Run("success_"+ps, func(t *testing.T) {
			out := t.TempDir()
			args := fastArgs(out)
			args.ProofSystem = ps
			args.Issuers = []string{issuerDir}
			args.Auditors = []string{auditorDir}
			var raw []byte
			stdout := captureStdout(t, func() {
				raw, err = Gen(args)
			})
			require.NoError(t, err)
			assert.NotContains(t, stdout, "open-policy")
			assert.Contains(t, stdout, ps)

			fileRaw, err := os.ReadFile(filepath.Join(out, "zkatsnarkv1_pp.json"))
			require.NoError(t, err)
			assert.Equal(t, raw, fileRaw)
			p, err := pp.DeserializePublicParams(raw)
			require.NoError(t, err)
			assert.Equal(t, ps, p.ProofSystem)
			assert.Equal(t, ecc.BN254, p.Curve)
			assert.Equal(t, 8, p.MaxBits)
			assert.Equal(t, uint64(8), p.PrecisionValue)
			assert.Equal(t, []driver.Identity{issuerID}, p.Issuers())
			assert.Equal(t, []driver.Identity{auditorID}, p.Auditors())
			require.Len(t, p.PQIdemixIssuerPublicKeys, 1)
			assert.Equal(t, pqidemixPK, p.PQIdemixIssuerPublicKeys[0].PublicKey)
			if ps == "plonk" {
				assert.NotEmpty(t, p.PlonkSRS)
			} else {
				assert.Empty(t, p.PlonkSRS)
			}
		})
	}

	t.Run("success_multi_pqidemix_version_extras_precision", func(t *testing.T) {
		out := t.TempDir()
		args := fastArgs(out)
		args.CommitmentScheme = "mimc"
		args.PQIdemixMSPDirs = []string{pqidemixDir, pqidemixDir}
		args.Version = 2
		args.Precision = 6
		args.Extras = []string{"f1=" + filepath.Join(extrasDir, "f1.txt")}
		raw, err := Gen(args)
		require.NoError(t, err)
		assert.FileExists(t, filepath.Join(out, "zkatsnarkv2_pp.json"))
		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Equal(t, driver.TokenDriverVersion(2), p.SchemeVersion)
		assert.Equal(t, "mimc", p.CommitmentScheme)
		assert.Equal(t, uint64(6), p.PrecisionValue)
		require.Len(t, p.PQIdemixIssuerPublicKeys, 2)
		for _, k := range p.PQIdemixIssuerPublicKeys {
			assert.Equal(t, pqidemixPK, k.PublicKey)
		}
		f1, err := os.ReadFile(filepath.Join(extrasDir, "f1.txt"))
		require.NoError(t, err)
		assert.Equal(t, f1, p.Extras()["f1"])
	})

	t.Run("success_pedersen_commitment_scheme", func(t *testing.T) {
		out := t.TempDir()
		args := fastArgs(out)
		args.CommitmentScheme = "pedersen"
		raw, err := Gen(args)
		require.NoError(t, err)
		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Equal(t, "pedersen", p.CommitmentScheme)
	})

	t.Run("success_binius64", func(t *testing.T) {
		out := t.TempDir()
		args := fastArgs(out)
		args.ProofSystem = "binius64"
		args.CommitmentScheme = "sha256-binius"
		args.Curve = "bls12_381"
		args.MaxBits = 64
		args.WHIRLogInvRate = 2
		args.Issuers = []string{issuerDir}
		args.Auditors = []string{auditorDir}
		var raw []byte
		stdout := captureStdout(t, func() {
			raw, err = Gen(args)
		})
		require.NoError(t, err)
		assert.Contains(t, stdout, "binius64")
		assert.Contains(t, stdout, "transparent setup")
		p, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Equal(t, "binius64", p.ProofSystem)
		assert.Equal(t, "sha256-binius", p.CommitmentScheme)
		assert.Equal(t, ecc.BLS12_381, p.Curve)
		assert.Equal(t, 64, p.MaxBits)
		assert.Equal(t, 2, p.WHIRLogInvRate)
		assert.Empty(t, p.PlonkSRS)
	})

	t.Run("open_policy_warning", func(t *testing.T) {
		var err error
		stdout := captureStdout(t, func() {
			_, err = Gen(fastArgs(t.TempDir()))
		})
		require.NoError(t, err)
		assert.Contains(t, stdout, "WARNING: open-policy mode")
	})

	negatives := []struct {
		name   string
		mutate func(*GeneratorArgs)
		msg    string
	}{
		{"nil_pqidemix", func(a *GeneratorArgs) { a.PQIdemixMSPDirs = nil }, "at least one pqidemix issuer dir"},
		{"missing_pqidemix", func(a *GeneratorArgs) { a.PQIdemixMSPDirs = []string{"/nonexistent"} }, "failed to read pqidemix issuer public key"},
		{"bad_issuer", func(a *GeneratorArgs) { a.Issuers = []string{"/nonexistent"} }, "failed to load issuer identities"},
		{"bad_auditor", func(a *GeneratorArgs) { a.Auditors = []string{"/nonexistent"} }, "failed to load auditor identities"},
		{"bad_extras", func(a *GeneratorArgs) { a.Extras = []string{"noequals"} }, "failed loading extras"},
		{"invalid_curve", func(a *GeneratorArgs) { a.Curve = "foo" }, "invalid curve"},
		{"unsupported_curve", func(a *GeneratorArgs) { a.Curve = "bls12_377" }, "unsupported curve"},
		{"invalid_proof_system", func(a *GeneratorArgs) { a.ProofSystem = "foo" }, "unsupported proof system"},
		{"invalid_commitment_scheme", func(a *GeneratorArgs) { a.CommitmentScheme = "md5" }, "unsupported commitment scheme"},
		{"plonkfri_bls12_381", func(a *GeneratorArgs) { a.ProofSystem = "plonkfri"; a.Curve = "bls12_381" }, "supports only Curve"},
		{"hyperplonk_bls12_381", func(a *GeneratorArgs) { a.ProofSystem = "hyperplonk"; a.Curve = "bls12_381" }, "supports only Curve"},
		{"binius64_wrong_commitment", func(a *GeneratorArgs) {
			a.ProofSystem = "binius64"
			a.CommitmentScheme = "poseidon2"
		}, "sha256-binius"},
		{"binius64_invalid_rate", func(a *GeneratorArgs) {
			a.ProofSystem = "binius64"
			a.CommitmentScheme = "sha256-binius"
			a.WHIRLogInvRate = 4
		}, "WHIRLogInvRate"},
		{"zero_bits", func(a *GeneratorArgs) { a.MaxBits = 0 }, "invalid bits"},
		{"too_many_bits", func(a *GeneratorArgs) { a.MaxBits = 65 }, "invalid bits"},
		{"precision_exceeds_bits", func(a *GeneratorArgs) { a.Precision = 9 }, "must not exceed MaxBits"},
		{"bad_output", func(a *GeneratorArgs) { a.OutputDir = "/nonexistent/dir" }, "failed writing public parameters"},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			args := fastArgs(t.TempDir())
			tc.mutate(args)
			var err error
			captureStdout(t, func() { _, err = Gen(args) })
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.msg)
		})
	}

	t.Run("nil_args", func(t *testing.T) {
		_, err := Gen(nil)
		require.Error(t, err)
	})
}
