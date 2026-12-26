/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package scs

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type conservationTestCircuit struct {
	InLo   [2]frontend.Variable
	InHi   [2]frontend.Variable
	OutLo  [2]frontend.Variable
	OutHi  [2]frontend.Variable
	CarryS frontend.Variable // biased carry c + 2 in [0, 4]
	PubSum frontend.Variable `gnark:",public"`
}

func (c *conservationTestCircuit) Define(api frontend.API) error {
	// Range-check 32-bit limbs
	for i := range 2 {
		_ = api.ToBinary(c.InLo[i], 32)
		_ = api.ToBinary(c.InHi[i], 32)
		_ = api.ToBinary(c.OutLo[i], 32)
		_ = api.ToBinary(c.OutHi[i], 32)
		// Non-zero output guard: v_lo + v_hi != 0 (handles v = p cleanly!)
		api.AssertIsDifferent(api.Add(c.OutLo[i], c.OutHi[i]), 0)
	}
	_ = api.ToBinary(c.CarryS, 3)

	const twoPow32 = uint64(1) << 32
	inLo := api.Add(c.InLo[0], c.InLo[1])
	outLo := api.Add(c.OutLo[0], c.OutLo[1])
	inHi := api.Add(c.InHi[0], c.InHi[1])
	outHi := api.Add(c.OutHi[0], c.OutHi[1])

	// Biased carry conservation (nOut = 2):
	api.AssertIsEqual(api.Add(inLo, 2*twoPow32), api.Add(outLo, api.Mul(c.CarryS, twoPow32)))
	api.AssertIsEqual(api.Add(inHi, c.CarryS), api.Add(outHi, 2))
	api.AssertIsEqual(c.PubSum, api.Add(outLo, outHi))

	return nil
}

func TestGoldilocksSCSConservationEdgeCases(t *testing.T) {
	spr, err := Compile(&conservationTestCircuit{})
	require.NoError(t, err)
	assert.Equal(t, 1, spr.GetNbPublicVariables())
	assert.Equal(t, 9, spr.GetNbSecretVariables())

	makeWit := func(in0, in1, out0, out1 uint64) *VectorWitness {
		inLoSum := (in0 & 0xffffffff) + (in1 & 0xffffffff)
		outLoSum := (out0 & 0xffffffff) + (out1 & 0xffffffff)
		// c_shifted = ((inLoSum + 2*2^32) - outLoSum) >> 32
		cShifted := ((inLoSum + (uint64(2) << 32)) - outLoSum) >> 32
		pubSum := (out0 & 0xffffffff) + (out1 & 0xffffffff) + (out0 >> 32) + (out1 >> 32)
		vals := []uint64{
			pubSum,
			in0 & 0xffffffff, in1 & 0xffffffff,
			in0 >> 32, in1 >> 32,
			out0 & 0xffffffff, out1 & 0xffffffff,
			out0 >> 32, out1 >> 32,
			cShifted,
		}
		vec := make(Vector, len(vals))
		for i, v := range vals {
			vec[i].SetUint64(v)
		}
		w, err := NewWitness(1, 9, vec)
		require.NoError(t, err)

		return w
	}

	// Case 1: Negative carry! in = (2^32, 0), out = (2^31, 2^31) => c = -1, c_shifted = 1.
	wNegCarry := makeWit(uint64(1)<<32, 0, uint64(1)<<31, uint64(1)<<31)
	require.NoError(t, spr.IsSolved(wNegCarry))

	// Case 2: Valid output v = p = 0xffffffff00000001 (would falsely fail v_lo + 2^32*v_hi != 0!).
	const pVal = uint64(0xffffffff00000001)
	wValP := makeWit(pVal, 10, pVal, 10)
	require.NoError(t, spr.IsSolved(wValP))

	// Case 3: Maximum 64-bit value 2^64 - 1.
	wMax64 := makeWit(^uint64(0), 1, ^uint64(0), 1)
	require.NoError(t, spr.IsSolved(wMax64))

	// Case 4: Zero output must be REJECTED.
	wZeroOut := makeWit(10, 0, 10, 0)
	require.Error(t, spr.IsSolved(wZeroOut))

	// Case 5: Inflation attempt (out0 + out1 != in0 + in1) must be REJECTED.
	wInflate := makeWit(10, 10, 15, 6)
	require.Error(t, spr.IsSolved(wInflate))
}

type canonical64Circuit struct {
	X frontend.Variable `gnark:",public"`
}

func (c *canonical64Circuit) Define(api frontend.API) error {
	_ = api.ToBinary(c.X, 64)

	return nil
}

func TestGoldilocksSCSToBinary64CanonicalAndContradiction(t *testing.T) {
	spr, err := Compile(&canonical64Circuit{})
	require.NoError(t, err)

	for _, v := range []uint64{0, 1, 0xffffffff, 0xffffffff00000000} {
		var e fr.Element
		e.SetUint64(v)
		w, err := NewWitness(1, 0, Vector{e})
		require.NoError(t, err)
		require.NoError(t, spr.IsSolved(w), "canonical value 0x%x must solve", v)
	}

	// Verify constant contradiction circuit is preserved and rejected.
	badCS, err := Compile(&constContradictionCircuit{})
	require.NoError(t, err)
	w, err := NewWitness(1, 0, Vector{fr.One()})
	require.NoError(t, err)
	require.ErrorIs(t, badCS.IsSolved(w), ErrUnsatisfied)
}

type constContradictionCircuit struct {
	X frontend.Variable `gnark:",public"`
}

func (c *constContradictionCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(1, 2)

	return nil
}

func TestVectorWitnessRoundTripAndNonCanonical(t *testing.T) {
	var e0, e1 fr.Element
	e0.SetUint64(42)
	e1.SetUint64(0xffffffff00000000)
	w, err := NewWitness(1, 1, Vector{e0, e1})
	require.NoError(t, err)

	raw, err := w.MarshalBinary()
	require.NoError(t, err)
	var dec VectorWitness
	require.NoError(t, dec.UnmarshalBinary(raw))
	assert.Equal(t, 1, dec.NbPublic())
	assert.Equal(t, 1, dec.NbSecret())

	// Corrupt second element to p (non-canonical) -> must fail.
	raw[8+8] = 0xff
	raw[8+9] = 0xff
	raw[8+10] = 0xff
	raw[8+11] = 0xff
	raw[8+12] = 0x00
	raw[8+13] = 0x00
	raw[8+14] = 0x00
	raw[8+15] = 0x01
	require.Error(t, dec.UnmarshalBinary(raw))

	w.Wipe()
	assert.True(t, w.vec[0].IsZero())
	assert.True(t, w.vec[1].IsZero())
}
