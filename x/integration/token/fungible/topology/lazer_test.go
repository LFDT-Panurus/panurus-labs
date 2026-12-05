/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package topology

import (
	"testing"

	zkatsnarkv1 "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/zkatsnarkv1"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token"
	ttopology "github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	"github.com/stretchr/testify/require"
)

func TestWithLazerOwners(t *testing.T) {
	tokenTopology := token.NewTopology()
	tms := &ttopology.TMS{BackendParams: map[string]any{}}
	require.False(t, zkatsnarkv1.IsLazerOwners(tms))
	require.Nil(t, tokenTopology.ValidationLimits)

	WithLazerOwners()(tokenTopology, tms)

	require.True(t, zkatsnarkv1.IsLazerOwners(tms))
	require.NotNil(t, tokenTopology.ValidationLimits)
	require.Equal(t, LazerMaxSignatureBytes, tokenTopology.ValidationLimits.MaxSignatureBytes)
	require.Equal(t, LazerMaxRequestBytes, tokenTopology.ValidationLimits.MaxRequestBytes)
	// a lazer signature is about 53 KiB
	require.Greater(t, LazerMaxSignatureBytes, 53<<10)
}
