/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
)

type linearChainCircuit struct {
	X frontend.Variable `gnark:",public"`
	Y frontend.Variable `gnark:",public"`
	A frontend.Variable
}

func (c *linearChainCircuit) Define(api frontend.API) error {
	// Live chain feeding a quadratic gate + boolean constraint.
	acc := c.A
	for range 64 {
		acc = api.Add(acc, c.X)
	}
	sq := api.Mul(acc, acc)
	api.AssertIsEqual(sq, c.Y)
	api.AssertIsBoolean(c.X)

	// Multi-term linear sum over 3 distinct variables forces gnark's SCS builder
	// to emit a bpKindAdd intermediate wire; because it is not referenced by
	// SlotVar or any non-Add gate, buildPrunedSolverLevels prunes it.
	_ = api.Add(c.A, c.X, c.Y)

	return nil
}

func TestBuildPrunedSolverLevelsMatchesUnpruned(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &linearChainCircuit{})
	require.NoError(t, err)
	spr := ccs.(*bn254cs.SparseR1CS)

	// Build a PairedGate index directly so SlotVar omits eliminated intermediates.
	idx, err := piop.NewIndex(spr, 64)
	require.NoError(t, err)
	if !idx.PairedGate {
		// Force PairedGate flag on a synthetic copy with SlotVar subset to test
		// pruning even on tiny circuits where NewIndex stays unpacked.
		idx.PairedGate = true
		idx.NbOrigWires = len(spr.Public) + len(spr.Secret) + spr.NbInternalVariables
		idx.SlotVar = []int32{0, 1, 2}
	}

	pruned := buildPrunedSolverLevels(spr, idx)
	require.NotNil(t, pruned)

	origCount := 0
	for _, lv := range spr.Levels {
		origCount += len(lv)
	}
	prunedCount := 0
	for _, lv := range pruned {
		prunedCount += len(lv)
	}
	require.Less(t, prunedCount, origCount)

	// Valid witness: X=1, A=2 => acc = 2 + 64 = 66, Y = 4356.
	full := fr.Vector{fr.NewElement(1), fr.NewElement(4356), fr.NewElement(2)}
	vOrig, _, _, _, relOrig, err := fastSolveSparseR1CSWithValues(spr, idx, nil, full, idx.SCSUsed())
	require.NoError(t, err)
	defer relOrig(true)

	vPruned, _, _, _, relPruned, err := fastSolveSparseR1CSWithValues(spr, idx, pruned, full, idx.SCSUsed())
	require.NoError(t, err)
	defer relPruned(true)

	for _, slot := range idx.SlotVar {
		if slot >= 0 {
			require.True(t, vOrig[slot].Equal(&vPruned[slot]), "live wire %d mismatch", slot)
		}
	}

	// Invalid boolean witness (X=2) must still be rejected by pruned levels.
	bad := fr.Vector{fr.NewElement(2), fr.NewElement(4356), fr.NewElement(2)}
	_, _, _, _, _, err = fastSolveSparseR1CSWithValues(spr, idx, pruned, bad, idx.SCSUsed())
	require.Error(t, err)
}
