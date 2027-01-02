/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnarkv1

import (
	"os"
	"path/filepath"
	"testing"

	zkatsnarkcrypto "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/zkatsnarkv1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateBinius64PublicParams(t *testing.T) {
	root := t.TempDir()
	idemixDir := filepath.Join(root, "idemix")
	require.NoError(t, os.MkdirAll(idemixDir, 0o750))

	sk, pk, err := ca.NewIssuerKey()
	require.NoError(t, err)
	require.NoError(t, ca.WriteIssuerKeys(zkatsnarkcrypto.PQIdemixCADir(idemixDir), sk, pk))

	gen := NewZkatsnarkPublicParamsGenerator(1, nil)

	t.Run("default_rate", func(t *testing.T) {
		tms := &topology.TMS{BackendParams: map[string]any{}}
		zkatsnarkcrypto.WithProofSystem(tms, setup.ProofSystemBinius64)
		zkatsnarkcrypto.WithCommitmentScheme(tms, setup.CommitmentSHA256Binius)

		raw, err := gen.Generate(tms, &topology.Wallets{}, idemixDir, "64")
		require.NoError(t, err)

		params, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		require.NoError(t, params.Validate())
		assert.Equal(t, setup.ProofSystemBinius64, params.ProofSystem)
		assert.Equal(t, setup.CommitmentSHA256Binius, params.CommitmentScheme)
		assert.Equal(t, 0, params.WHIRLogInvRate)
		assert.Equal(t, 64, params.MaxBits)
		assert.Equal(t, uint64(64), params.PrecisionValue)
		assert.Empty(t, params.PlonkSRS)
		require.Len(t, params.PQIdemixIssuerPublicKeys, 1)
	})

	t.Run("explicit_rate", func(t *testing.T) {
		tms := &topology.TMS{BackendParams: map[string]any{}}
		zkatsnarkcrypto.WithProofSystem(tms, setup.ProofSystemBinius64)
		zkatsnarkcrypto.WithCommitmentScheme(tms, setup.CommitmentSHA256Binius)
		zkatsnarkcrypto.WithWHIRLogInvRate(tms, 2)

		raw, err := gen.Generate(tms, &topology.Wallets{}, idemixDir, "64")
		require.NoError(t, err)

		params, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		require.NoError(t, params.Validate())
		assert.Equal(t, setup.ProofSystemBinius64, params.ProofSystem)
		assert.Equal(t, setup.CommitmentSHA256Binius, params.CommitmentScheme)
		assert.Equal(t, 2, params.WHIRLogInvRate)
	})

	t.Run("mismatched_commitment_scheme_rejected", func(t *testing.T) {
		tms := &topology.TMS{BackendParams: map[string]any{}}
		zkatsnarkcrypto.WithProofSystem(tms, setup.ProofSystemBinius64)
		zkatsnarkcrypto.WithCommitmentScheme(tms, setup.CommitmentPoseidon2)

		_, err := gen.Generate(tms, &topology.Wallets{}, idemixDir, "64")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "sha256-binius")
	})
}
