/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package testcircuits is a small suite of circuits with valid and invalid
// assignments, used only by the tests of the vendored hyperplonk packages.
// It replaces gnark's internal/backend/circuits suite, which cannot be
// imported from outside the gnark module. Each circuit exercises a different
// part of the PIOP: public inputs, copy constraints, constants, hints and
// boolean decompositions.
package testcircuits

import (
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// TestCircuit is a circuit with assignments that must satisfy it and
// assignments that must not.
type TestCircuit struct {
	Circuit            frontend.Circuit
	ValidAssignments   []frontend.Circuit
	InvalidAssignments []frontend.Circuit
	HintFunctions      []solver.Hint
	Curves             []ecc.ID
}

// Circuits returns the suite, keyed by name. A new map is built on each call,
// so callers cannot affect each other.
func Circuits() map[string]TestCircuit {
	return map[string]TestCircuit{
		"mul_chain": {
			Circuit:            &mulChain{},
			ValidAssignments:   []frontend.Circuit{&mulChain{X: 3, Y: 2, Out: 18}},
			InvalidAssignments: []frontend.Circuit{&mulChain{X: 3, Y: 2, Out: 19}},
		},
		"affine": {
			Circuit:            &affine{},
			ValidAssignments:   []frontend.Circuit{&affine{A: 5, B: 7, Out: 5*5 + 3*7 + 11}},
			InvalidAssignments: []frontend.Circuit{&affine{A: 5, B: 7, Out: 0}},
		},
		"copies": {
			Circuit:            &copies{},
			ValidAssignments:   []frontend.Circuit{&copies{X: 4, Y: 4, Z: 16}},
			InvalidAssignments: []frontend.Circuit{&copies{X: 4, Y: 5, Z: 16}},
		},
		"inverse": {
			Circuit:            &inverse{},
			ValidAssignments:   []frontend.Circuit{&inverse{X: 6, Y: 3, Q: 2}},
			InvalidAssignments: []frontend.Circuit{&inverse{X: 6, Y: 3, Q: 3}},
		},
		"range_8": {
			Circuit:            &rangeCheck{},
			ValidAssignments:   []frontend.Circuit{&rangeCheck{V: 200, Pub: 200}},
			InvalidAssignments: []frontend.Circuit{&rangeCheck{V: 300, Pub: 300}},
		},
		"is_zero_select": {
			Circuit: &isZeroSelect{},
			ValidAssignments: []frontend.Circuit{
				&isZeroSelect{X: 0, A: 9, B: 4, Out: 9},
				&isZeroSelect{X: 7, A: 9, B: 4, Out: 4},
			},
			InvalidAssignments: []frontend.Circuit{&isZeroSelect{X: 0, A: 9, B: 4, Out: 4}},
		},
	}
}

// mulChain is x²·y = out with out public.
type mulChain struct {
	X, Y frontend.Variable
	Out  frontend.Variable `gnark:",public"`
}

// Define implements frontend.Circuit.
func (c *mulChain) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(api.Mul(c.X, c.X), c.Y), c.Out)

	return nil
}

// affine is a² + 3b + 11 = out, with a constant term and a linear term.
type affine struct {
	A, B frontend.Variable
	Out  frontend.Variable `gnark:",public"`
}

// Define implements frontend.Circuit.
func (c *affine) Define(api frontend.API) error {
	api.AssertIsEqual(api.Add(api.Mul(c.A, c.A), api.Mul(3, c.B), 11), c.Out)

	return nil
}

// copies uses each input in several gates, so the permutation argument has
// non-trivial cycles.
type copies struct {
	X, Y frontend.Variable
	Z    frontend.Variable `gnark:",public"`
}

// Define implements frontend.Circuit.
func (c *copies) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	api.AssertIsEqual(api.Mul(c.X, c.Y), c.Z)
	api.AssertIsEqual(api.Mul(c.X, 4), api.Add(c.Y, c.Y, c.X, c.Y))

	return nil
}

// inverse checks q = x / y; the division is solved by a hint.
type inverse struct {
	X, Y frontend.Variable
	Q    frontend.Variable `gnark:",public"`
}

// Define implements frontend.Circuit.
func (c *inverse) Define(api frontend.API) error {
	api.AssertIsEqual(api.Div(c.X, c.Y), c.Q)

	return nil
}

// rangeCheck decomposes v into 8 bits (boolean constraints, hint-solved).
type rangeCheck struct {
	V   frontend.Variable
	Pub frontend.Variable `gnark:",public"`
}

// Define implements frontend.Circuit.
func (c *rangeCheck) Define(api frontend.API) error {
	bits := api.ToBinary(c.V, 8)
	api.AssertIsEqual(api.FromBinary(bits...), c.Pub)

	return nil
}

// isZeroSelect returns a if x = 0 and b otherwise.
type isZeroSelect struct {
	X, A, B frontend.Variable
	Out     frontend.Variable `gnark:",public"`
}

// Define implements frontend.Circuit.
func (c *isZeroSelect) Define(api frontend.API) error {
	api.AssertIsEqual(api.Select(api.IsZero(c.X), c.A, c.B), c.Out)

	return nil
}
