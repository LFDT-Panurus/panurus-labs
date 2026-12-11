/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	zkatsnarkdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils/dlogpp"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	dlogtoken "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
)

// TestNewTokensServices_DLogRouting checks that, with embedded ZKAT-DLOG
// public parameters, the ZKAT-DLOG formats are routed to the upgrade service
// only, and that without them the upgrade service refuses them.
func TestNewTokensServices_DLogRouting(t *testing.T) {
	// 64-bit legacy ZKAT-DLOG with MaxBits=64 -> spendable in place.
	pInPlace := pp.DefaultPublicParams()
	legacy, err := dlogpp.Embed(pInPlace, dlogpp.DefaultCurve)
	require.NoError(t, err)
	pInPlace.PKMigration, pInPlace.VKMigration = []byte("pk"), []byte("vk") // routing only, no proving
	formats, err := dlogtoken.CommTokenFormats(legacy)
	require.NoError(t, err)

	// 64-bit legacy ZKAT-DLOG with MaxBits=32 -> burn-and-re-issue through issuer.
	pUpgrade := *pInPlace
	pUpgrade.MaxBits = 32

	for _, tc := range []struct {
		name      string
		p         *pp.PublicParams
		inPlace   bool
		upgrading bool
	}{
		{"in-place (legacy precision <= MaxBits)", pInPlace, true, false},
		{"burn-and-re-issue (legacy precision > MaxBits)", &pUpgrade, false, true},
		{"without ZKAT-DLOG public parameters", pp.DefaultPublicParams(), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ppm, err := common.NewPublicParamsManagerFromParams(tc.p)
			require.NoError(t, err)
			tokensService, upgradeService, err := zkatsnarkdriver.NewTokensServices(logging.MustGetLogger(), ppm, nil, nil)
			require.NoError(t, err)
			if !tc.upgrading {
				require.Nil(t, upgradeService.PublicParamsHistory, "no ZKAT-DLOG format is eligible for issuer upgrade")
			}
			for _, format := range formats {
				require.Equal(t, tc.inPlace, slices.Contains(tokensService.SupportedTokenFormats(), format), "format [%s]", format)
				if tc.upgrading {
					_, _, err := upgradeService.PublicParamsHistory.ByFormat(t.Context(), format)
					require.NoError(t, err, "format [%s]", format)
				}
			}
		})
	}
}
