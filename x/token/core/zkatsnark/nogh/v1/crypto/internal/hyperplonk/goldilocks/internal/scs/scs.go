/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package scs

import (
	"math/big"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	csolver "github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// ErrCommitmentsUnsupported is returned if a circuit attempts to use BSB22
// api.Commit on Goldilocks (banned: 64-bit base-field challenge breaks 128-bit soundness).
var ErrCommitmentsUnsupported = errors.New("goldilocks/scs: BSB22 api.Commit (UseLookups) is unsupported on Goldilocks")

// ErrUnsatisfied is returned when a witness fails to satisfy a SparseR1C gate.
var ErrUnsatisfied = errors.New("goldilocks/scs: constraint not satisfied")

// SparseR1C is a single 3-wire PLONKish gate over Goldilocks:
//
//	QL*w[XA] + QR*w[XB] + QM*w[XA]*w[XB] + QO*w[XC] + QC == 0.
type SparseR1C struct {
	XA, XB, XC         int
	QL, QR, QM, QO, QC fr.Element
}

type opKind uint8

const (
	opConst opKind = iota + 1
	opLinear
	opMul
	opInv
	opIsZero
	opBits
	opHint
)

type linearTerm struct {
	VID  int
	Coef fr.Element
}

// SolverOp is one topologically-ordered witness-evaluation instruction recorded
// at compile time, enabling a single-pass flat witness solver with zero
// CallData indirection or solved[] bitmap overhead.
type SolverOp struct {
	Kind    opKind
	Dst     int
	Dsts    []int        // opBits, opHint
	A, B    int          // opMul, opInv, opIsZero, opBits (A = src)
	Cst     fr.Element   // opConst, opLinear
	Terms   []linearTerm // opLinear
	HintID  csolver.HintID
	HintFn  csolver.Hint
	HintIns []linExpr // opHint
}

// SparseR1CS is the compiled Goldilocks PLONKish constraint system.
type SparseR1CS struct {
	constraint.ConstraintSystemU64W1 // embedded for unused legacy methods

	NbPublic    int
	NbSecret    int
	NbInternal  int
	Constraints []SparseR1C
	SolverOps   []SolverOp
}

// Compile compiles circuit over the Goldilocks scalar field using gnark's
// exported frontend.CompileGeneric[constraint.U64W1] with zero gnark fork.
func Compile(circuit frontend.Circuit, opts ...frontend.CompileOption) (*SparseR1CS, error) {
	cs, err := frontend.CompileGeneric[constraint.U64W1](fr.Modulus(), NewBuilder, circuit, opts...)
	if err != nil {
		return nil, errors.Wrap(err, "goldilocks/scs: compile failed")
	}
	spr, ok := cs.(*SparseR1CS)
	if !ok {
		return nil, errors.Errorf("goldilocks/scs: unexpected constraint system type %T", cs)
	}

	return spr, nil
}

// NbWires returns the total number of wires (public + secret + internal).
func (s *SparseR1CS) NbWires() int {
	return s.NbPublic + s.NbSecret + s.NbInternal
}

// GetNbPublicVariables returns the number of public inputs.
func (s *SparseR1CS) GetNbPublicVariables() int { return s.NbPublic }

// GetNbSecretVariables returns the number of secret inputs.
func (s *SparseR1CS) GetNbSecretVariables() int { return s.NbSecret }

// GetNbInternalVariables returns the number of internal wires.
func (s *SparseR1CS) GetNbInternalVariables() int { return s.NbInternal }

// GetNbVariables returns (internal, secret, public).
func (s *SparseR1CS) GetNbVariables() (int, int, int) {
	return s.NbInternal, s.NbSecret, s.NbPublic
}

// GetNbConstraints returns the number of SparseR1C gates.
func (s *SparseR1CS) GetNbConstraints() int { return len(s.Constraints) }

// Field returns the Goldilocks prime modulus.
func (s *SparseR1CS) Field() *big.Int { return fr.Modulus() }

// FieldBitLen returns 64.
func (s *SparseR1CS) FieldBitLen() int { return 64 }

// AddCommitment rejects BSB22 commitments (banned for 128-bit soundness on 64-bit Goldilocks).
func (s *SparseR1CS) AddCommitment(constraint.Commitment) error {
	return ErrCommitmentsUnsupported
}

// GetCommitments returns nil (BSB22 commitments are unsupported).
//
//nolint:ireturn // implements constraint.ConstraintSystemGeneric
func (s *SparseR1CS) GetCommitments() constraint.Commitments { return nil }

// HintOverride maps a solver.HintID to a custom hint implementation (used by
// NativeLookups to override NativeLookupHintPlaceholder).
type HintOverride map[csolver.HintID]csolver.Hint

// SolveValues evaluates all internal wires into dst (len(dst) == s.NbWires())
// given fullWitness (public || secret) and optional hint overrides, then
// verifies every SparseR1C gate equation.
func (s *SparseR1CS) SolveValues(dst []fr.Element, fullWitness []fr.Element, overrides HintOverride) error {
	if len(fullWitness) != s.NbPublic+s.NbSecret {
		return errors.Errorf("goldilocks/scs: witness length %d != %d (pub=%d + sec=%d)",
			len(fullWitness), s.NbPublic+s.NbSecret, s.NbPublic, s.NbSecret)
	}
	if len(dst) < s.NbWires() {
		return errors.Errorf("goldilocks/scs: dst length %d < %d", len(dst), s.NbWires())
	}
	copy(dst, fullWitness)

	mod := fr.Modulus()
	var inPool, outPool []big.Int
	var ins, outs []*big.Int
	defer func() {
		for i := range inPool {
			inPool[i].SetUint64(0)
		}
		for i := range outPool {
			outPool[i].SetUint64(0)
		}
	}()
	for idx := range s.SolverOps {
		op := &s.SolverOps[idx]
		switch op.Kind {
		case opConst:
			dst[op.Dst] = op.Cst
		case opLinear:
			acc := op.Cst
			var prod fr.Element
			for _, tm := range op.Terms {
				prod.Mul(&tm.Coef, &dst[tm.VID])
				acc.Add(&acc, &prod)
			}
			dst[op.Dst] = acc
		case opMul:
			dst[op.Dst].Mul(&dst[op.A], &dst[op.B])
		case opInv:
			if dst[op.A].IsZero() {
				return errors.Errorf("goldilocks/scs: division by zero at op %d (wire %d)", idx, op.A)
			}
			dst[op.Dst].Inverse(&dst[op.A])
		case opIsZero:
			if dst[op.A].IsZero() {
				dst[op.Dst].SetOne()
			} else {
				dst[op.Dst].SetZero()
			}
		case opBits:
			u := dst[op.A].Uint64()
			for b, d := range op.Dsts {
				if (u>>uint(b))&1 != 0 {
					dst[d].SetOne()
				} else {
					dst[d].SetZero()
				}
			}
		case opHint:
			fn := op.HintFn
			if overrides != nil {
				if ov, ok := overrides[op.HintID]; ok {
					fn = ov
				}
			}
			if fn == nil {
				return errors.Errorf("goldilocks/scs: missing hint function for id %d", op.HintID)
			}
			nIn := len(op.HintIns)
			if cap(inPool) < nIn {
				inPool = make([]big.Int, nIn)
				ins = make([]*big.Int, nIn)
				for i := range nIn {
					ins[i] = &inPool[i]
				}
			} else {
				inPool = inPool[:nIn]
				ins = ins[:nIn]
			}
			for i, le := range op.HintIns {
				v := le.eval(dst)
				ins[i].SetUint64(v.Uint64())
			}
			nOut := len(op.Dsts)
			if cap(outPool) < nOut {
				outPool = make([]big.Int, nOut)
				outs = make([]*big.Int, nOut)
				for i := range nOut {
					outs[i] = &outPool[i]
				}
			} else {
				outPool = outPool[:nOut]
				outs = outs[:nOut]
				for i := range nOut {
					outs[i].SetUint64(0)
				}
			}
			if err := fn(mod, ins, outs); err != nil {
				return errors.Wrapf(err, "goldilocks/scs: hint %d failed", op.HintID)
			}
			for i, d := range op.Dsts {
				if outs[i].IsUint64() {
					dst[d].SetUint64(outs[i].Uint64())
				} else {
					dst[d].SetBigInt(outs[i])
				}
			}
		default:
			return errors.Errorf("goldilocks/scs: unknown solver op %d", op.Kind)
		}
	}

	return s.CheckValues(dst)
}

// CheckValues verifies every SparseR1C gate against a full wire assignment.
func (s *SparseR1CS) CheckValues(values []fr.Element) error {
	if len(values) < s.NbWires() {
		return errors.Errorf("goldilocks/scs: values length %d < %d", len(values), s.NbWires())
	}
	var sum, term, a, b, c fr.Element
	for i := range s.Constraints {
		g := &s.Constraints[i]
		if g.XA >= 0 {
			a = values[g.XA]
		} else {
			a.SetZero()
		}
		if g.XB >= 0 {
			b = values[g.XB]
		} else {
			b.SetZero()
		}
		if g.XC >= 0 {
			c = values[g.XC]
		} else {
			c.SetZero()
		}
		sum = g.QC
		if !g.QL.IsZero() {
			term.Mul(&g.QL, &a)
			sum.Add(&sum, &term)
		}
		if !g.QR.IsZero() {
			term.Mul(&g.QR, &b)
			sum.Add(&sum, &term)
		}
		if !g.QM.IsZero() {
			term.Mul(&g.QM, &a)
			term.Mul(&term, &b)
			sum.Add(&sum, &term)
		}
		if !g.QO.IsZero() {
			term.Mul(&g.QO, &c)
			sum.Add(&sum, &term)
		}
		if !sum.IsZero() {
			return errors.Wrapf(ErrUnsatisfied, "gate %d failed", i)
		}
	}

	return nil
}

// Solve implements constraint.ConstraintSystemGeneric.Solve.
func (s *SparseR1CS) Solve(w witness.Witness, opts ...csolver.Option) (any, error) {
	if w == nil {
		return nil, errors.New("goldilocks/scs: nil witness")
	}
	vec, ok := w.Vector().(Vector)
	if !ok {
		return nil, errors.Errorf("goldilocks/scs: expected Goldilocks Vector, got %T", w.Vector())
	}
	cfg, err := csolver.NewConfig(opts...)
	if err != nil {
		return nil, errors.Wrap(err, "goldilocks/scs: invalid solver options")
	}
	var overrides HintOverride
	if len(cfg.HintFunctions) > 0 {
		overrides = HintOverride(cfg.HintFunctions)
	}
	values := make([]fr.Element, s.NbWires())
	if err := s.SolveValues(values, vec, overrides); err != nil {
		clear(values)

		return nil, err
	}

	return values, nil
}

// IsSolved checks whether witness w satisfies every SparseR1C gate.
func (s *SparseR1CS) IsSolved(w witness.Witness, opts ...csolver.Option) error {
	sol, err := s.Solve(w, opts...)
	if err != nil {
		return err
	}
	if vals, ok := sol.([]fr.Element); ok {
		clear(vals)
	}

	return nil
}
