/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prepared_test

import (
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
)

func TestPrepared_PlonkVariableArityCaching(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.ProofSystem = setup.ProofSystemPlonk
	p.Curve = ecc.BN254
	p.MaxBits = 16

	p, err := setup.SetupAll(p)
	require.NoError(t, err)
	require.NotEmpty(t, p.PlonkSRS)

	// Missing PlonkSRS must fail NewParams
	noSRS := *p
	noSRS.PlonkSRS = nil
	_, err = prepared.NewParams(&noSRS)
	require.ErrorIs(t, err, setup.ErrMissingKey)

	base, err := prepared.NewParams(p)
	require.NoError(t, err)
	require.NotNil(t, base.PlonkSRS())

	proverParams, err := prepared.NewProverFrom(base)
	require.NoError(t, err)
	verifierParams, err := prepared.NewVerifierFrom(base)
	require.NoError(t, err)

	// Concurrent lookups for the same arity return identical cached pointers
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			cs1, pk1, err := proverParams.ActionCircuitAndKey(3, 0, 2)
			require.NoError(t, err)
			cs2, pk2, err := proverParams.ActionCircuitAndKey(3, 0, 2)
			require.NoError(t, err)
			require.Same(t, pk1, pk2)
			require.Equal(t, cs1.GetNbConstraints(), cs2.GetNbConstraints())

			vk1, err := verifierParams.ActionVerifyingKey(3, 0, 2)
			require.NoError(t, err)
			vk2, err := verifierParams.ActionVerifyingKey(3, 0, 2)
			require.NoError(t, err)
			require.Same(t, vk1, vk2)
		})
	}
	wg.Wait()

	// Invalid arity (0, 0, 0) fails
	_, _, err = proverParams.ActionCircuitAndKey(0, 0, 0)
	require.Error(t, err)
	_, err = verifierParams.ActionVerifyingKey(0, 0, 0)
	require.Error(t, err)
}
