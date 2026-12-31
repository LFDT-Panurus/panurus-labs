/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prepared

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
)

func TestIsPinnedLocalVKArity(t *testing.T) {
	pinned := [][3]int{
		{1, 0, 1}, {1, 0, 2}, {2, 0, 1}, {2, 0, 2},
		{0, 0, 1}, {0, 0, 2}, {3, 0, 2}, {2, 0, 3},
	}
	for _, a := range pinned {
		require.True(t, IsPinnedLocalVKArity(a[0], a[1], a[2]), "expected pinned: %v", a)
	}
	unpinned := [][3]int{
		{1, 1, 1}, {4, 0, 4}, {5, 0, 1}, {0, 0, 5}, {3, 0, 3},
	}
	for _, a := range unpinned {
		require.False(t, IsPinnedLocalVKArity(a[0], a[1], a[2]), "expected unpinned: %v", a)
	}
}

func TestVerifier_ActionCache_BoundedAndPinned(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.Curve = ecc.BN254
	p.ProofSystem = "hyperplonk-johnson"
	p.CommitmentScheme = "poseidon2"

	v, err := NewVerifier(p)
	require.NoError(t, err)

	// Shrink non-pinned cap to 2 to exercise FIFO eviction cheaply.
	v.actionCache.maxNonPinned = 2

	// Pinned arity (1,0,1) attaches LocalTree0 and is never evicted.
	vkPinned, err := v.ActionVerifyingKey(1, 0, 1)
	require.NoError(t, err)
	require.True(t, backend.HasLocalTree0(vkPinned))

	// Non-pinned arities do NOT attach LocalTree0.
	vkA, err := v.ActionVerifyingKey(1, 0, 3)
	require.NoError(t, err)
	require.False(t, backend.HasLocalTree0(vkA))

	_, err = v.ActionVerifyingKey(1, 0, 4)
	require.NoError(t, err)
	require.True(t, v.HasActionVerifyingKey(1, 0, 3))
	require.True(t, v.HasActionVerifyingKey(1, 0, 4))

	// Third non-pinned arity evicts oldest non-pinned (1,0,3), keeping pinned (1,0,1).
	_, err = v.ActionVerifyingKey(1, 0, 5)
	require.NoError(t, err)
	require.True(t, v.HasActionVerifyingKey(1, 0, 1), "pinned arity must never be evicted")
	require.False(t, v.HasActionVerifyingKey(1, 0, 3), "oldest non-pinned arity must be evicted")
	require.True(t, v.HasActionVerifyingKey(1, 0, 4))
	require.True(t, v.HasActionVerifyingKey(1, 0, 5))

	// Invalid/failing arities must NOT remain cached or poison nonPinnedOrder.
	_, err = v.ActionVerifyingKey(0, 0, 0)
	require.Error(t, err)
	require.False(t, v.HasActionVerifyingKey(0, 0, 0))
	require.True(t, v.HasActionVerifyingKey(1, 0, 1))
}
