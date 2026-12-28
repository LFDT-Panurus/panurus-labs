/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit

import (
	"math/bits"

	"github.com/consensys/gnark/frontend"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
)

// GoldilocksSHA256ActionCircuit is the Goldilocks-field SHA-256 counterpart of
// ActionCircuit for both "sha256-compact" (Compact=true, 1-block) and full
// "sha256" (Compact=false, 2-block). Every commitment is bound as the full
// 256-bit SHA-256 digest (8 × 32-bit big-endian words, zero modular reduction).
type GoldilocksSHA256ActionCircuit struct {
	// Public inputs
	CommitmentsIn    [][8]frontend.Variable `gnark:",public"`
	CommitmentsOut   [][8]frontend.Variable `gnark:",public"`
	TypeCommitment   [8]frontend.Variable   `gnark:",public"`
	PublicValueDelta [2]frontend.Variable   `gnark:",public"`
	ActionHash       [5]frontend.Variable   `gnark:",public"`

	// Private witness
	ValuesInLo     []frontend.Variable
	ValuesInHi     []frontend.Variable
	RandomnessIn   [][8]frontend.Variable // 8 BE u32 words of rand32 (compact uses [3:8])
	ValuesOutLo    []frontend.Variable
	ValuesOutHi    []frontend.Variable
	RandomnessOut  [][8]frontend.Variable
	CarryShifted   frontend.Variable
	TokenType      [8]frontend.Variable // 8 BE u32 words of tokenType32
	TypeRandomness [8]frontend.Variable

	MaxBits      int                     `gnark:"-"`
	Compact      bool                    `gnark:"-"`
	NativeLookup *nativelookup.Collector `gnark:"-"`
}

// NewGoldilocksSHA256ActionCircuit allocates a GoldilocksSHA256ActionCircuit
// template for (inArity, outArity, maxBits, compact).
func NewGoldilocksSHA256ActionCircuit(inArity, outArity, maxBits int, compact bool) *GoldilocksSHA256ActionCircuit {
	return &GoldilocksSHA256ActionCircuit{
		CommitmentsIn:  make([][8]frontend.Variable, inArity),
		CommitmentsOut: make([][8]frontend.Variable, outArity),
		ValuesInLo:     make([]frontend.Variable, inArity),
		ValuesInHi:     make([]frontend.Variable, inArity),
		RandomnessIn:   make([][8]frontend.Variable, inArity),
		ValuesOutLo:    make([]frontend.Variable, outArity),
		ValuesOutHi:    make([]frontend.Variable, outArity),
		RandomnessOut:  make([][8]frontend.Variable, outArity),
		MaxBits:        maxBits,
		Compact:        compact,
	}
}

// Define implements frontend.Circuit for GoldilocksSHA256ActionCircuit.
func (c *GoldilocksSHA256ActionCircuit) Define(api frontend.API) error {
	maxBits := c.MaxBits
	if maxBits <= 0 || maxBits > 64 {
		api.AssertIsEqual(0, 1)

		return nil
	}
	loBits := min(32, maxBits)
	hiBits := max(0, maxBits-32)

	rangeCheckValue := func(lo, hi frontend.Variable) {
		_ = api.ToBinary(lo, loBits)
		if hiBits == 0 {
			api.AssertIsEqual(hi, 0)
		} else {
			_ = api.ToBinary(hi, hiBits)
		}
	}

	// Range-check public value delta as two canonical 32-bit limbs (uint64),
	// matching ActionCircuit where TotalValue may exceed 2^MaxBits across
	// multiple outputs while individual note values stay bounded by 2^MaxBits.
	_ = api.ToBinary(c.PublicValueDelta[0], 32)
	_ = api.ToBinary(c.PublicValueDelta[1], 32)

	// When NativeLookup is active and MaxBits == 64, u32ToBytesBE inside each
	// SHA-256 note commitment already enforces lo, hi < 2^32 via spread8.
	skipNoteRangeCheck := c.NativeLookup != nil && maxBits == 64

	sumInLo := c.PublicValueDelta[0]
	sumInHi := c.PublicValueDelta[1]

	noteCommit := func(lo, hi frontend.Variable, rand8 [8]frontend.Variable) [8]frontend.Variable {
		if c.NativeLookup != nil {
			if c.Compact {
				return gadgets.GoldilocksSHA256CompactNoteCommitmentLookupCircuit(api, c.NativeLookup, lo, hi, c.TokenType[:], rand8[3:8])
			}

			return gadgets.GoldilocksSHA256NoteCommitmentLookupCircuit(api, c.NativeLookup, lo, hi, c.TokenType[:], rand8[:])
		}
		if c.Compact {
			return gadgets.GoldilocksSHA256CompactNoteCommitmentCircuit(api, lo, hi, c.TokenType[:], rand8[3:8])
		}

		return gadgets.GoldilocksSHA256NoteCommitmentCircuit(api, lo, hi, c.TokenType[:], rand8[:])
	}

	// 1. Input note openings & range checks.
	for i := range c.CommitmentsIn {
		if !skipNoteRangeCheck {
			rangeCheckValue(c.ValuesInLo[i], c.ValuesInHi[i])
		}
		cm := noteCommit(c.ValuesInLo[i], c.ValuesInHi[i], c.RandomnessIn[i])
		for k := range 8 {
			api.AssertIsEqual(cm[k], c.CommitmentsIn[i][k])
		}
		sumInLo = api.Add(sumInLo, c.ValuesInLo[i])
		sumInHi = api.Add(sumInHi, c.ValuesInHi[i])
	}

	// 2. Output note openings, range checks & exact non-zero guard (v_lo + v_hi != 0).
	var sumOutLo frontend.Variable = 0
	var sumOutHi frontend.Variable = 0
	for j := range c.CommitmentsOut {
		if !skipNoteRangeCheck {
			rangeCheckValue(c.ValuesOutLo[j], c.ValuesOutHi[j])
		}
		api.AssertIsDifferent(api.Add(c.ValuesOutLo[j], c.ValuesOutHi[j]), 0)
		cm := noteCommit(c.ValuesOutLo[j], c.ValuesOutHi[j], c.RandomnessOut[j])
		for k := range 8 {
			api.AssertIsEqual(cm[k], c.CommitmentsOut[j][k])
		}
		sumOutLo = api.Add(sumOutLo, c.ValuesOutLo[j])
		sumOutHi = api.Add(sumOutHi, c.ValuesOutHi[j])
	}

	// 3. Exact 64-bit value conservation with biased non-negative carry.
	nOut := uint64(len(c.CommitmentsOut))
	maxCarry := uint(len(c.CommitmentsIn) + 1 + len(c.CommitmentsOut))
	carryBits := max(1, bits.Len(maxCarry))
	_ = api.ToBinary(c.CarryShifted, carryBits)

	const twoPow32 = uint64(1) << 32
	api.AssertIsEqual(
		api.Add(sumInLo, nOut*twoPow32),
		api.Add(sumOutLo, api.Mul(c.CarryShifted, twoPow32)),
	)
	api.AssertIsEqual(
		api.Add(sumInHi, c.CarryShifted),
		api.Add(sumOutHi, nOut),
	)

	// 4. Shared TokenType commitment.
	var tc [8]frontend.Variable
	if c.NativeLookup != nil {
		if c.Compact {
			tc = gadgets.GoldilocksSHA256CompactTypeCommitmentLookupCircuit(api, c.NativeLookup, c.TokenType[:], c.TypeRandomness[3:8])
		} else {
			tc = gadgets.GoldilocksSHA256TypeCommitmentLookupCircuit(api, c.NativeLookup, c.TokenType[:], c.TypeRandomness[:])
		}
	} else if c.Compact {
		tc = gadgets.GoldilocksSHA256CompactTypeCommitmentCircuit(api, c.TokenType[:], c.TypeRandomness[3:8])
	} else {
		tc = gadgets.GoldilocksSHA256TypeCommitmentCircuit(api, c.TokenType[:], c.TypeRandomness[:])
	}
	for k := range 8 {
		api.AssertIsEqual(tc[k], c.TypeCommitment[k])
	}

	return nil
}
