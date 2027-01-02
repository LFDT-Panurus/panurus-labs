/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/stretchr/testify/require"
)

func TestDrainProverPools(t *testing.T) {
	ps := &proverScratch{buf: make([]fr.Element, minRetainScratchLen)}
	putProverScratch(ps)

	largeScratchMu.Lock()
	before := len(largeScratches)
	largeScratchMu.Unlock()
	require.GreaterOrEqual(t, before, 1)

	DrainProverPools()

	largeScratchMu.Lock()
	after := len(largeScratches)
	largeScratchMu.Unlock()
	require.Equal(t, 0, after)
}
