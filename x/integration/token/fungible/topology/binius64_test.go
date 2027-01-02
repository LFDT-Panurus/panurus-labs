/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package topology

import (
	"testing"

	zkatsnarkv1 "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/zkatsnarkv1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token"
	ttopology "github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	"github.com/LFDT-Panurus/panurus/integration/token/common"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/chaguar"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc"
	"github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithBinius64(t *testing.T) {
	t.Run("default_rate", func(t *testing.T) {
		tokenTopology := token.NewTopology()
		tms := &ttopology.TMS{BackendParams: map[string]any{}}

		WithBinius64(0)(tokenTopology, tms)

		assert.Equal(t, setup.ProofSystemBinius64, zkatsnarkv1.ProofSystem(tms))
		assert.Equal(t, setup.CommitmentSHA256Binius, zkatsnarkv1.CommitmentScheme(tms))
		assert.Equal(t, 0, zkatsnarkv1.WHIRLogInvRate(tms))
		require.NotNil(t, tokenTopology.ValidationLimits)
		assert.Equal(t, PQIdemixMaxSignatureBytes, tokenTopology.ValidationLimits.MaxSignatureBytes)
		assert.Equal(t, TransparentProofMaxProofBytes, tokenTopology.ValidationLimits.MaxProofBytes)
		assert.Equal(t, TransparentProofMaxActionBytes, tokenTopology.ValidationLimits.MaxActionBytes)
		assert.Equal(t, TransparentProofMaxRequestBytes, tokenTopology.ValidationLimits.MaxRequestBytes)
	})

	t.Run("explicit_rate_in_topology", func(t *testing.T) {
		gomega.RegisterTestingT(t)
		opts := common.Opts{
			Backend:         chaguar.PlatformName,
			CommType:        fsc.LibP2P,
			ReplicationOpts: noReplication{},
			DefaultTMSOpts: common.TMSOpts{
				TokenSDKDriver:      zkatsnarkv1.DriverIdentifier,
				PublicParamsGenArgs: []string{"64"},
				Aries:               true,
			},
		}

		var tokenTopology *token.Topology
		for _, topo := range Topology(opts, WithBinius64(2)) {
			if tt, ok := topo.(*token.Topology); ok {
				tokenTopology = tt
			}
		}
		require.NotNil(t, tokenTopology)
		require.Len(t, tokenTopology.TMSs, 1)
		tms := tokenTopology.TMSs[0]
		assert.Equal(t, setup.ProofSystemBinius64, zkatsnarkv1.ProofSystem(tms))
		assert.Equal(t, setup.CommitmentSHA256Binius, zkatsnarkv1.CommitmentScheme(tms))
		assert.Equal(t, 2, zkatsnarkv1.WHIRLogInvRate(tms))
		require.NotNil(t, tokenTopology.ValidationLimits)
		assert.Equal(t, TransparentProofMaxProofBytes, tokenTopology.ValidationLimits.MaxProofBytes)
		assert.Equal(t, TransparentProofMaxActionBytes, tokenTopology.ValidationLimits.MaxActionBytes)
		assert.Equal(t, TransparentProofMaxRequestBytes, tokenTopology.ValidationLimits.MaxRequestBytes)
	})
}
