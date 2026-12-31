/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package setup_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/driver"
)

func testPQIdemixKeys() []*pp.PQIdemixIssuerPublicKey {
	return []*pp.PQIdemixIssuerPublicKey{{PublicKey: []byte("pqipk")}}
}

func TestGeneratePublicParams(t *testing.T) {
	for _, ps := range []string{setup.ProofSystemPlonk, setup.ProofSystemPlonkFRI, setup.ProofSystemHyperPlonk} {
		t.Run("success_"+ps, func(t *testing.T) {
			p, err := setup.GeneratePublicParams(setup.GenerateOptions{
				Version:                  2,
				ProofSystem:              ps,
				Curve:                    ecc.BN254,
				MaxBits:                  8,
				Precision:                4,
				PQIdemixIssuerPublicKeys: testPQIdemixKeys(),
				Issuers:                  []driver.Identity{driver.Identity("issuer")},
				Auditors:                 []driver.Identity{driver.Identity("auditor")},
				Extras:                   driver.Extras{"k": []byte("v")},
			})
			require.NoError(t, err)
			assert.Equal(t, ps, p.ProofSystem)
			assert.Equal(t, ecc.BN254, p.Curve)
			assert.Equal(t, 8, p.MaxBits)
			assert.Equal(t, uint64(4), p.PrecisionValue)
			assert.Equal(t, driver.TokenDriverVersion(2), p.SchemeVersion)
			assert.Equal(t, []driver.Identity{driver.Identity("issuer")}, p.Issuers())
			assert.Equal(t, []driver.Identity{driver.Identity("auditor")}, p.Auditors())
			assert.Equal(t, []byte("v"), p.Extras()["k"])
			if ps == setup.ProofSystemPlonk {
				assert.NotEmpty(t, p.PlonkSRS)
			} else {
				assert.Empty(t, p.PlonkSRS)
			}

			raw, err := p.Serialize()
			require.NoError(t, err)
			p2, err := pp.DeserializePublicParams(raw)
			require.NoError(t, err)
			assert.Equal(t, p.PlonkSRS, p2.PlonkSRS)
		})
	}

	t.Run("precision_defaults_to_maxbits", func(t *testing.T) {
		p, err := setup.GeneratePublicParams(setup.GenerateOptions{
			ProofSystem:              setup.ProofSystemPlonk,
			Curve:                    ecc.BN254,
			MaxBits:                  8,
			PQIdemixIssuerPublicKeys: testPQIdemixKeys(),
		})
		require.NoError(t, err)
		assert.Equal(t, uint64(8), p.PrecisionValue)
		assert.Equal(t, driver.TokenDriverVersion(1), p.SchemeVersion)
		assert.NotNil(t, p.Extras())
		assert.Empty(t, p.Issuers())
		require.Error(t, p.ValidateForDeployment())
	})

	t.Run("commitment_scheme_selection", func(t *testing.T) {
		p, err := setup.GeneratePublicParams(setup.GenerateOptions{
			ProofSystem:              setup.ProofSystemPlonk,
			Curve:                    ecc.BN254,
			CommitmentScheme:         "MiMC",
			MaxBits:                  8,
			PQIdemixIssuerPublicKeys: testPQIdemixKeys(),
		})
		require.NoError(t, err)
		assert.Equal(t, setup.CommitmentMiMC, p.CommitmentScheme)

		raw, err := p.Serialize()
		require.NoError(t, err)
		p2, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		assert.Equal(t, setup.CommitmentMiMC, p2.CommitmentScheme)
	})

	negatives := []struct {
		name string
		opts setup.GenerateOptions
		msg  string
	}{
		{"no_pqidemix_key", setup.GenerateOptions{Curve: ecc.BN254, MaxBits: 8}, "at least one pqidemix issuer public key"},
		{"nil_pqidemix_key", setup.GenerateOptions{Curve: ecc.BN254, MaxBits: 8, PQIdemixIssuerPublicKeys: []*pp.PQIdemixIssuerPublicKey{nil}}, "is nil"},
		{"empty_pqidemix_key", setup.GenerateOptions{Curve: ecc.BN254, MaxBits: 8, PQIdemixIssuerPublicKeys: []*pp.PQIdemixIssuerPublicKey{{}}}, "empty public key"},
		{"unknown_proof_system", setup.GenerateOptions{ProofSystem: "stark", Curve: ecc.BN254, MaxBits: 8, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "unsupported proof system"},
		{"unknown_commitment_scheme", setup.GenerateOptions{CommitmentScheme: "md5", Curve: ecc.BN254, MaxBits: 8, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "unsupported commitment scheme"},
		{"groth16_unsupported", setup.GenerateOptions{ProofSystem: "groth16", Curve: ecc.BN254, MaxBits: 8, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "unsupported proof system"},
		{"plonkfri_bls12_381", setup.GenerateOptions{ProofSystem: setup.ProofSystemPlonkFRI, Curve: ecc.BLS12_381, MaxBits: 8, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "supports only Curve"},
		{"hyperplonk_bls12_381", setup.GenerateOptions{ProofSystem: setup.ProofSystemHyperPlonk, Curve: ecc.BLS12_381, MaxBits: 8, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "supports only Curve"},
		{"hyperplonk_johnson_bls12_381", setup.GenerateOptions{ProofSystem: setup.ProofSystemHyperPlonkJohnson, Curve: ecc.BLS12_381, MaxBits: 8, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "supports only Curve"},
		{"unsupported_curve", setup.GenerateOptions{Curve: ecc.BW6_761, MaxBits: 8, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "unsupported Curve"},
		{"maxbits_too_large", setup.GenerateOptions{Curve: ecc.BN254, MaxBits: params.MaxAllowedBits + 1, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "at most"},
		{"maxbits_negative", setup.GenerateOptions{Curve: ecc.BN254, MaxBits: -1, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "must be positive"},
		{"precision_exceeds_maxbits", setup.GenerateOptions{Curve: ecc.BN254, MaxBits: 8, Precision: 9, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "must not exceed MaxBits"},
		{"precision_exceeds_default_maxbits", setup.GenerateOptions{Curve: ecc.BN254, Precision: 65, PQIdemixIssuerPublicKeys: testPQIdemixKeys()}, "must not exceed MaxBits"},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			_, err := setup.GeneratePublicParams(tc.opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.msg)
		})
	}
}

func TestParseProofSystem(t *testing.T) {
	for in, want := range map[string]string{
		"PLONK":                 "plonk",
		" PlonkFRI ":            "plonkfri",
		"HyperPlonk":            "hyperplonk",
		" HyperPlonk-Johnson ":  "hyperplonk-johnson",
		" HyperPlonk-Capacity ": "hyperplonk-capacity",
	} {
		got, err := setup.ParseProofSystem(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	for _, in := range []string{"", "stark", "groth", "groth16"} {
		_, err := setup.ParseProofSystem(in)
		require.Error(t, err, in)
	}
}

func TestParseCurve(t *testing.T) {
	for in, want := range map[string]ecc.ID{"bn254": ecc.BN254, "BN254": ecc.BN254, "bls12_381": ecc.BLS12_381, "BLS12_381": ecc.BLS12_381} {
		got, err := setup.ParseCurve(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	_, err := setup.ParseCurve("foo")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid curve")
	_, err = setup.ParseCurve("bls12_377")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported curve")
}

func TestParseCommitmentScheme(t *testing.T) {
	for in, want := range map[string]string{
		"poseidon2": setup.CommitmentPoseidon2,
		"POSEIDON2": setup.CommitmentPoseidon2,
		" mimc ":    setup.CommitmentMiMC,
		"SHA256":    setup.CommitmentSHA256,
		"sha3":      setup.CommitmentSHA3,
		"Keccak256": setup.CommitmentKeccak256,
		"pedersen":  setup.CommitmentPedersen,
		"PEDERSEN":  setup.CommitmentPedersen,
	} {
		got, err := setup.ParseCommitmentScheme(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	for _, in := range []string{"", "md5", "blake2b", "poseidon"} {
		_, err := setup.ParseCommitmentScheme(in)
		require.Error(t, err, in)
	}
}
