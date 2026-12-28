/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit

import (
	"math/bits"

	"github.com/consensys/gnark/frontend"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
)

// GoldilocksActionCircuit is the optional Goldilocks-field (p = 2^64 - 2^32 + 1)
// counterpart of ActionCircuit with:
//   - Canonical 2×32-bit range-checked value limbs (supports MaxBits <= 64)
//   - Output non-zero guard v_lo + v_hi != 0 (exact in Z; handles v = p cleanly)
//   - Biased non-negative carry c_shifted = c + nOut in [0, nIn + nOut]
//   - 4-element (256-bit) Goldilocks Poseidon2 note & type commitments
//   - 5-limb (all 256 bits, zero bias) ActionHash public-input transcript binding
type GoldilocksActionCircuit struct {
	// Public inputs
	CommitmentsIn    [][4]frontend.Variable `gnark:",public"`
	CommitmentsOut   [][4]frontend.Variable `gnark:",public"`
	TypeCommitment   [4]frontend.Variable   `gnark:",public"`
	PublicValueDelta [2]frontend.Variable   `gnark:",public"` // [lo32, hi32]
	ActionHash       [5]frontend.Variable   `gnark:",public"` // 4*62b + 8b = 256b

	// Private witness
	ValuesInLo     []frontend.Variable
	ValuesInHi     []frontend.Variable
	RandomnessIn   [][4]frontend.Variable
	ValuesOutLo    []frontend.Variable
	ValuesOutHi    []frontend.Variable
	RandomnessOut  [][4]frontend.Variable
	CarryShifted   frontend.Variable // c + len(Outputs) in [0, len(Inputs) + len(Outputs)]
	TokenType      [4]frontend.Variable
	TypeRandomness [4]frontend.Variable

	MaxBits int `gnark:"-"`
}

// NewGoldilocksActionCircuit allocates a GoldilocksActionCircuit template for
// the given (inArity, outArity, maxBits) shape.
func NewGoldilocksActionCircuit(inArity, outArity, maxBits int) *GoldilocksActionCircuit {
	return &GoldilocksActionCircuit{
		CommitmentsIn:  make([][4]frontend.Variable, inArity),
		CommitmentsOut: make([][4]frontend.Variable, outArity),
		ValuesInLo:     make([]frontend.Variable, inArity),
		ValuesInHi:     make([]frontend.Variable, inArity),
		RandomnessIn:   make([][4]frontend.Variable, inArity),
		ValuesOutLo:    make([]frontend.Variable, outArity),
		ValuesOutHi:    make([]frontend.Variable, outArity),
		RandomnessOut:  make([][4]frontend.Variable, outArity),
		MaxBits:        maxBits,
	}
}

// Define implements frontend.Circuit for GoldilocksActionCircuit.
func (c *GoldilocksActionCircuit) Define(api frontend.API) error {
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

	sumInLo := c.PublicValueDelta[0]
	sumInHi := c.PublicValueDelta[1]

	// 1. Input note openings & range checks.
	for i := range c.CommitmentsIn {
		rangeCheckValue(c.ValuesInLo[i], c.ValuesInHi[i])
		var state [12]frontend.Variable
		state[0] = gadgets.GoldilocksDomainNoteCommit
		state[1] = c.ValuesInLo[i]
		state[2] = c.ValuesInHi[i]
		copy(state[3:7], c.TokenType[:])
		copy(state[7:11], c.RandomnessIn[i][:])
		state[11] = 0
		cm := gadgets.GoldilocksCompress12Circuit(api, state)
		for k := range 4 {
			api.AssertIsEqual(cm[k], c.CommitmentsIn[i][k])
		}
		sumInLo = api.Add(sumInLo, c.ValuesInLo[i])
		sumInHi = api.Add(sumInHi, c.ValuesInHi[i])
	}

	// 2. Output note openings, range checks & non-zero guard (v_lo + v_hi != 0).
	var sumOutLo frontend.Variable = 0
	var sumOutHi frontend.Variable = 0
	for j := range c.CommitmentsOut {
		rangeCheckValue(c.ValuesOutLo[j], c.ValuesOutHi[j])
		// Exact non-zero guard over Z (0 <= v_lo + v_hi <= 2^33 - 2 < p).
		api.AssertIsDifferent(api.Add(c.ValuesOutLo[j], c.ValuesOutHi[j]), 0)

		var state [12]frontend.Variable
		state[0] = gadgets.GoldilocksDomainNoteCommit
		state[1] = c.ValuesOutLo[j]
		state[2] = c.ValuesOutHi[j]
		copy(state[3:7], c.TokenType[:])
		copy(state[7:11], c.RandomnessOut[j][:])
		state[11] = 0
		cm := gadgets.GoldilocksCompress12Circuit(api, state)
		for k := range 4 {
			api.AssertIsEqual(cm[k], c.CommitmentsOut[j][k])
		}
		sumOutLo = api.Add(sumOutLo, c.ValuesOutLo[j])
		sumOutHi = api.Add(sumOutHi, c.ValuesOutHi[j])
	}

	// 3. Exact 64-bit value conservation with biased non-negative carry:
	//    c_shifted = c + nOut in [0, nIn + 1 + nOut].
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
	var tcState [12]frontend.Variable
	tcState[0] = gadgets.GoldilocksDomainTypeCommit
	tcState[1] = 0
	tcState[2] = 0
	copy(tcState[3:7], c.TokenType[:])
	copy(tcState[7:11], c.TypeRandomness[:])
	tcState[11] = 0
	tc := gadgets.GoldilocksCompress12Circuit(api, tcState)
	for k := range 4 {
		api.AssertIsEqual(tc[k], c.TypeCommitment[k])
	}

	return nil
}
