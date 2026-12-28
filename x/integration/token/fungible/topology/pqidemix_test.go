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

func TestWithPQIdemixOwners(t *testing.T) {
	tokenTopology := token.NewTopology()
	tms := &ttopology.TMS{BackendParams: map[string]any{}}
	require.False(t, zkatsnarkv1.IsPQIdemixOwners(tms))
	require.Nil(t, tokenTopology.ValidationLimits)

	WithPQIdemixOwners()(tokenTopology, tms)

	require.True(t, zkatsnarkv1.IsPQIdemixOwners(tms))
	require.NotNil(t, tokenTopology.ValidationLimits)
	require.Equal(t, PQIdemixMaxSignatureBytes, tokenTopology.ValidationLimits.MaxSignatureBytes)
	require.Equal(t, PQIdemixMaxRequestBytes, tokenTopology.ValidationLimits.MaxRequestBytes)
	// a pqidemix signature is about 43 KiB
	require.Greater(t, PQIdemixMaxSignatureBytes, 43<<10)
}
