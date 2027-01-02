// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package cs

import (
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// Apply applies the shift operation to a 64-bit word, matching binius_core::Shift::apply.
func (s Shift) Apply(w uint64) uint64 {
	amt := uint(s.Amount)
	if amt == 0 {
		return w
	}
	switch s.Variant {
	case ShiftSll:
		return w << amt
	case ShiftSlr:
		return w >> amt
	case ShiftSar:
		return uint64(int64(w) >> amt) //nolint:gosec // intentional arithmetic right shift
	case ShiftRotr:
		return bits.RotateLeft64(w, -int(amt))
	case ShiftSll32:
		lo := uint32(w) << (amt & 31) //nolint:gosec // intentional low-32-bit lane shift
		hi := uint32(w>>32) << (amt & 31)

		return uint64(lo) | (uint64(hi) << 32)
	case ShiftSrl32:
		lo := uint32(w) >> (amt & 31) //nolint:gosec // intentional low-32-bit lane shift
		hi := uint32(w>>32) >> (amt & 31)

		return uint64(lo) | (uint64(hi) << 32)
	case ShiftSra32:
		lo := uint32(int32(w) >> (amt & 31))     //nolint:gosec // intentional 32-bit arithmetic right shift
		hi := uint32(int32(w>>32) >> (amt & 31)) //nolint:gosec // intentional 32-bit arithmetic right shift

		return uint64(lo) | (uint64(hi) << 32)
	case ShiftRotr32:
		lo := bits.RotateLeft32(uint32(w), -int(amt&31)) //nolint:gosec // intentional low-32-bit lane rotate
		hi := bits.RotateLeft32(uint32(w>>32), -int(amt&31))

		return uint64(lo) | (uint64(hi) << 32)
	default:
		return w
	}
}

// EvalOperand evaluates an XOR-sum of doubly-shifted words against (constants, inout, private).
func EvalOperand(op Operand, constants, inout, private []uint64) uint64 {
	var acc uint64
	for _, term := range op {
		var w uint64
		switch term.ValueIndex.Segment() {
		case SegmentConstant:
			w = constants[term.ValueIndex.Index()]
		case SegmentInOut:
			w = inout[term.ValueIndex.Index()]
		case SegmentPrivate:
			w = private[term.ValueIndex.Index()]
		}
		w = term.Inner.Apply(w)
		w = term.Outer.Apply(w)
		acc ^= w
	}

	return acc
}

// CheckWitness verifies that (inout, private) satisfies every ZeroConstraint and AndConstraint.
func (cs *ConstraintSystem) CheckWitness(inout, private []uint64) error {
	if len(inout) != cs.NInOut {
		return errors.Errorf("binius64/cs: expected %d inout words, got %d", cs.NInOut, len(inout))
	}
	if len(private) != cs.NPrivate {
		return errors.Errorf("binius64/cs: expected %d private words, got %d", cs.NPrivate, len(private))
	}
	for i, z := range cs.ZeroConstraints {
		if v := EvalOperand(z.Val, cs.Constants, inout, private); v != 0 {
			return errors.Errorf("binius64/cs: zero constraint %d unsatisfied (val=0x%x)", i, v)
		}
	}
	for i, a := range cs.AndConstraints {
		va := EvalOperand(a.A, cs.Constants, inout, private)
		vb := EvalOperand(a.B, cs.Constants, inout, private)
		vc := EvalOperand(a.C, cs.Constants, inout, private)
		if (va & vb) != vc {
			return errors.Errorf("binius64/cs: and constraint %d unsatisfied (0x%x & 0x%x != 0x%x)", i, va, vb, vc)
		}
	}

	return nil
}
