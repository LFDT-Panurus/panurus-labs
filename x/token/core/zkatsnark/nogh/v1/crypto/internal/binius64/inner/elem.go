// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package inner implements the Binius64+1 inner IOP verifier (IMUL=0, BMUL=0), including
// AND-check univariate skip, shift reduction, direct native public-part evaluation,
// field-only Frobenius/Karatsuba ring-switching contraction, and WiringInfo evaluation.
package inner

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
)

// WireKind matches spartan-frontend's WireKind discriminant ordering:
// Constant < InOut < Derived < Precommit < Private.
type WireKind uint8

const (
	WireConstant  WireKind = 0
	WireInOut     WireKind = 1
	WireDerived   WireKind = 2
	WirePrecommit WireKind = 3
	WirePrivate   WireKind = 4
)

// IsPublic reports whether a wire's value is determined solely by public inputs/challenges.
func (k WireKind) IsPublic() bool {
	return k <= WireDerived
}

// Wire identifies a symbolic wire in C_0^out.
type Wire struct {
	Kind WireKind
	ID   uint32
}

// SymElem represents either a compile-time B128 constant or a symbolic wire.
type SymElem struct {
	IsWire bool
	Val    field.B128
	Wire   Wire
}

// ConstElem returns a constant SymElem.
func ConstElem(v field.B128) SymElem {
	return SymElem{IsWire: false, Val: v}
}

// WireElem returns a wire SymElem.
func WireElem(w Wire) SymElem {
	return SymElem{IsWire: true, Wire: w}
}

// TransparentEval evaluates a transparent multilinear at a native B128 query point.
type TransparentEval func(point []field.B128) (field.B128, error)

// Channel is the IOP verifier channel consumed by inner.Verify, implemented by both
// spartan's IronSpartanBuilderChannel (setup) and ZKWrappedVerifierChannel (runtime verify).
type Channel interface {
	// Symbolic arithmetic matching CircuitElem constant-folding rules.
	Add(a, b SymElem) SymElem
	Mul(a, b SymElem) SymElem
	Square(a SymElem) SymElem

	// Transcript & oracle operations.
	RecvOracle(nElems int, isZK bool) (int, error)
	RecvOne() (SymElem, error)
	RecvMany(n int) ([]SymElem, error)
	RecvPublicClaim() (SymElem, error)
	Sample() SymElem
	SampleMany(n int) []SymElem
	AssertZero(v SymElem) error
	VerifyOracleRelation(oracleID int, transparent TransparentEval, claim SymElem) error

	// PublicValue resolves a public-only SymElem to its concrete B128 value (used after
	// inner.Verify for native PublicEvalClaim and WiringEvalClaim checks).
	PublicValue(v SymElem) (field.B128, error)
}

// Sub is identical to Add in characteristic 2.
func Sub(ch Channel, a, b SymElem) SymElem {
	return ch.Add(a, b)
}

// ExtrapolateLine computes x0 + (x1 - x0) * z, matching binius_math::line::extrapolate_line.
func ExtrapolateLine(ch Channel, x0, x1, z SymElem) SymElem {
	diff := ch.Add(x1, x0)

	return ch.Add(x0, ch.Mul(diff, z))
}

// EqOneVar computes the characteristic-2 equality indicator 1 + a + b,
// matching binius_math::multilinear::eq::eq_one_var.
func EqOneVar(ch Channel, a, b SymElem) SymElem {
	return ch.Add(ch.Add(ConstElem(field.One), a), b)
}
