/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
)

func TestAnyVerifierAndMatcher_EmptyFailsClosed(t *testing.T) {
	var v anyVerifier
	require.Error(t, v.Verify([]byte("msg"), []byte("sig")))

	var m anyMatcher
	require.Error(t, m.Match(context.Background(), []byte("id")))
}

func TestDriverConstructors_NilGuards(t *testing.T) {
	_, err := NewDeserializer(&pp.PublicParams{
		PQIdemixIssuerPublicKeys: []*pp.PQIdemixIssuerPublicKey{nil},
	})
	require.Error(t, err)

	vd := &ValidatorDriver{}
	_, err = vd.NewValidator((*pp.PublicParams)(nil), utils.DefaultResourceLimits())
	require.Error(t, err)

	pf := &PPMFactory{}
	_, err = pf.NewPublicParametersManager((*pp.PublicParams)(nil))
	require.Error(t, err)
}
