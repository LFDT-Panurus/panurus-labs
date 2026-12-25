/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prepared_test

import (
	"sync"
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
)

var (
	setupOnce sync.Once
	sharedPP  *pp.PublicParams
	setupErr  error
)

func setupSharedPP(t *testing.T) *pp.PublicParams {
	t.Helper()
	setupOnce.Do(func() {
		p := pp.DefaultPublicParams()
		var err error
		p, err = setup.SetupAll(p)
		if err != nil {
			setupErr = errors.Wrapf(err, "shared setup.SetupAll")

			return
		}
		sharedPP = p
	})
	if setupErr != nil {
		t.Fatalf("shared setup failed: %v", setupErr)
	}

	return sharedPP
}

func TestNewParams(t *testing.T) {
	p := setupSharedPP(t)

	base, err := prepared.NewParams(p)
	require.NoError(t, err)
	require.NotNil(t, base)
	require.Same(t, p, base.PP())
	require.NotNil(t, base.Backend())
	require.NotNil(t, base.PlonkSRS())
	require.Nil(t, base.MigrationCS(), "migration circuit is only compiled via WithMigration")
}

func TestNewParams_UnsupportedProofSystem(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.ProofSystem = "spartan"

	_, err := prepared.NewParams(p)
	require.Error(t, err)
}

func TestNewVerifier(t *testing.T) {
	p := setupSharedPP(t)

	v, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	require.Nil(t, v.VKMigration(), "default public params carry no migration key")
}

func TestVerifier_HasActionVerifyingKey_ConcurrentRace(t *testing.T) {
	p := setupSharedPP(t)

	v, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	require.False(t, v.HasActionVerifyingKey(1, 0, 1))

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 64 {
				_ = v.HasActionVerifyingKey(1, 0, 1)
			}
		}()
	}

	var (
		gotVK  any
		gotErr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		gotVK, gotErr = v.ActionVerifyingKey(1, 0, 1)
	}()

	close(start)
	wg.Wait()
	require.NoError(t, gotErr)
	require.NotNil(t, gotVK)
	require.True(t, v.HasActionVerifyingKey(1, 0, 1))
}

func TestNewVerifierFrom_SharesParams(t *testing.T) {
	p := setupSharedPP(t)

	base, err := prepared.NewParams(p)
	require.NoError(t, err)

	v, err := prepared.NewVerifierFrom(base)
	require.NoError(t, err)
	require.Same(t, base, v.Params)
}

func TestVerifier_WithMigration_MissingKeyIsError(t *testing.T) {
	p := setupSharedPP(t)

	v, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	require.Nil(t, v.VKMigration())

	_, err = v.WithMigration()
	require.Error(t, err)
	require.ErrorIs(t, err, setup.ErrMissingKey)
}

func TestNewProver(t *testing.T) {
	p := setupSharedPP(t)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)
	require.Nil(t, pr.PKMigration(), "default public params carry no migration key")
}

func TestNewProverFrom_SharesParams(t *testing.T) {
	p := setupSharedPP(t)

	base, err := prepared.NewParams(p)
	require.NoError(t, err)

	pr, err := prepared.NewProverFrom(base)
	require.NoError(t, err)
	require.Same(t, base, pr.Params)
}

func TestProver_WithMigration_MissingKeyIsError(t *testing.T) {
	p := setupSharedPP(t)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)

	_, err = pr.WithMigration()
	require.Error(t, err)
	require.ErrorIs(t, err, setup.ErrMissingKey)
}
