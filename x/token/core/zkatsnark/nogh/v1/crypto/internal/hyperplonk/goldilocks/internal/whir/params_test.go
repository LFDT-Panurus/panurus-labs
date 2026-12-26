/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGoldilocksWHIRParamsSoundness128(t *testing.T) {
	regimes := []Regime{UniqueDecoding, Johnson, Capacity}
	for _, regime := range regimes {
		for logRate := 1; logRate <= 3; logRate++ {
			for mu := 12; mu <= 18; mu++ {
				for _, maxFinal := range []int{0, 6} {
					p, err := NewParamsWithOptions(mu+2, logRate, 4, 128, regime, maxFinal, 0)
					require.NoError(t, err, "regime=%s rate=%d mu=%d maxFinal=%d", regime, logRate, mu, maxFinal)
					require.NoError(t, p.Check())
					if maxFinal == 6 {
						assert.LessOrEqual(t, p.FinalVars, 6)
					}
				}
			}
		}
	}
}

func TestGoldilocksMinRows4xScaled(t *testing.T) {
	tests := []struct {
		regime  Regime
		logRate int
		wantMu  int
	}{
		{UniqueDecoding, 1, 13},
		{UniqueDecoding, 2, 13},
		{UniqueDecoding, 3, 13},
		{Johnson, 1, 13},
		{Johnson, 2, 12},
		{Johnson, 3, 12},
	}
	for _, tc := range tests {
		mu, rows, err := MinRows(tc.regime, tc.logRate)
		require.NoError(t, err, "regime=%s rate=%d", tc.regime, tc.logRate)
		assert.Equal(t, tc.wantMu, mu, "regime=%s rate=%d", tc.regime, tc.logRate)
		assert.Equal(t, 1<<tc.wantMu, rows)
	}
}
