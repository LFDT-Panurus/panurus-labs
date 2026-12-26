/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package scs

import (
	"math/big"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/constraint"
	csolver "github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/schema"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Compile-time check: Builder implements frontend.Builder[constraint.U64W1].
var _ frontend.Builder[constraint.U64W1] = (*Builder)(nil)

// linExpr represents C + Σ Terms[i].Coef * w[Terms[i].VID].
type linExpr struct {
	C     fr.Element
	Terms []linearTerm
}

func constExpr(c fr.Element) linExpr {
	return linExpr{C: c}
}

func wireExpr(vid int) linExpr {
	var one fr.Element
	one.SetOne()

	return linExpr{Terms: []linearTerm{{VID: vid, Coef: one}}}
}

func (le linExpr) isConst() bool { return len(le.Terms) == 0 }

// Compress implements constraint.Compressible for frontend.CanonicalVariable.
func (le linExpr) Compress(to *[]uint32) {
	*to = append(*to, uint32(len(le.Terms))) //nolint:gosec // bounded
	for _, tm := range le.Terms {
		*to = append(*to, uint32(tm.VID)) //nolint:gosec // bounded
	}
}

func (le linExpr) eval(values []fr.Element) fr.Element {
	acc := le.C
	var prod fr.Element
	for _, tm := range le.Terms {
		prod.Mul(&tm.Coef, &values[tm.VID])
		acc.Add(&acc, &prod)
	}

	return acc
}

func addExprs(a, b linExpr) linExpr {
	var c fr.Element
	c.Add(&a.C, &b.C)
	if len(a.Terms) == 0 {
		return linExpr{C: c, Terms: b.Terms}
	}
	if len(b.Terms) == 0 {
		return linExpr{C: c, Terms: a.Terms}
	}
	merged := make([]linearTerm, len(a.Terms), len(a.Terms)+len(b.Terms))
	copy(merged, a.Terms)
	for _, bt := range b.Terms {
		found := false
		for i := range merged {
			if merged[i].VID == bt.VID {
				merged[i].Coef.Add(&merged[i].Coef, &bt.Coef)
				if merged[i].Coef.IsZero() {
					merged[i] = merged[len(merged)-1]
					merged = merged[:len(merged)-1]
				}
				found = true

				break
			}
		}
		if !found && !bt.Coef.IsZero() {
			merged = append(merged, bt)
		}
	}

	return linExpr{C: c, Terms: merged}
}

func scaleExpr(a linExpr, s fr.Element) linExpr {
	if s.IsZero() {
		return linExpr{}
	}
	if s.IsOne() {
		return a
	}
	var c fr.Element
	c.Mul(&a.C, &s)
	terms := make([]linearTerm, len(a.Terms))
	for i, tm := range a.Terms {
		terms[i].VID = tm.VID
		terms[i].Coef.Mul(&tm.Coef, &s)
	}

	return linExpr{C: c, Terms: terms}
}

func negExpr(a linExpr) linExpr {
	var negOne fr.Element
	negOne.SetOne()
	negOne.Neg(&negOne)

	return scaleExpr(a, negOne)
}

// Builder implements frontend.Builder[constraint.U64W1] for Goldilocks.
type Builder struct {
	cs       *SparseR1CS
	kv       map[any]any
	booleans map[int]struct{}
	defers   []func(frontend.API) error
	pubDone  bool
}

// NewBuilder constructs a Goldilocks U64W1 SparseR1CS builder for
// frontend.CompileGeneric[constraint.U64W1].
func NewBuilder(field *big.Int, config frontend.CompileConfig) (frontend.Builder[constraint.U64W1], error) {
	if field == nil || field.Cmp(fr.Modulus()) != 0 {
		return nil, errors.Errorf("goldilocks/scs: expected Goldilocks modulus, got %v", field)
	}
	capHint := max(config.Capacity, 64)

	return &Builder{
		cs: &SparseR1CS{
			Constraints: make([]SparseR1C, 0, capHint),
			SolverOps:   make([]SolverOp, 0, capHint),
		},
		kv:       make(map[any]any),
		booleans: make(map[int]struct{}),
	}, nil
}

// SetKeyValue implements the compiler KV store interface used by nativelookup.Collector.
func (b *Builder) SetKeyValue(key, value any) { b.kv[key] = value }

// GetKeyValue implements the compiler KV store interface used by nativelookup.Collector.
func (b *Builder) GetKeyValue(key any) any { return b.kv[key] }

// PublicVariable allocates a public input wire during schema parsing.
func (b *Builder) PublicVariable(schema.LeafInfo) frontend.Variable {
	if b.pubDone {
		panic("scs: PublicVariable called after SecretVariable")
	}
	id := b.cs.NbPublic
	b.cs.NbPublic++

	return wireExpr(id)
}

// SecretVariable allocates a secret input wire during schema parsing.
func (b *Builder) SecretVariable(schema.LeafInfo) frontend.Variable {
	b.pubDone = true
	id := b.cs.NbPublic + b.cs.NbSecret
	b.cs.NbSecret++

	return wireExpr(id)
}

func (b *Builder) allocInternal() int {
	id := b.cs.NbPublic + b.cs.NbSecret + b.cs.NbInternal
	b.cs.NbInternal++

	return id
}

// Compile finalizes deferred callbacks and returns the compiled *SparseR1CS.
func (b *Builder) Compile() (constraint.ConstraintSystemGeneric[constraint.U64W1], error) {
	for _, fn := range b.defers {
		if err := fn(b); err != nil {
			return nil, err
		}
	}

	return b.cs, nil
}

// Compiler returns b as frontend.Compiler.
func (b *Builder) Compiler() frontend.Compiler { return b }

// Field returns the Goldilocks prime modulus.
func (b *Builder) Field() *big.Int { return fr.Modulus() }

// FieldBitLen returns 64.
func (b *Builder) FieldBitLen() int { return 64 }

// Defer registers a callback executed after circuit.Define().
func (b *Builder) Defer(cb func(frontend.API) error) { b.defers = append(b.defers, cb) }

// AddBlueprint is unused by the direct Goldilocks builder.
func (b *Builder) AddBlueprint(constraint.Blueprint) constraint.BlueprintID { return 0 }

// AddInstruction is unused by the direct Goldilocks builder.
func (b *Builder) AddInstruction(constraint.BlueprintID, []uint32) []uint32 { return nil }

// InternalVariable returns the frontend.Variable referencing wireID.
func (b *Builder) InternalVariable(wireID uint32) frontend.Variable {
	return wireExpr(int(wireID))
}

// ToCanonicalVariable returns v as a canonical constraint.Term (matching
// gnark's SCS builder so nativelookup.Collector works without a gnark fork).
// Non-unit linear expressions are materialized into a fresh unit-coefficient wire.
func (b *Builder) ToCanonicalVariable(v frontend.Variable) frontend.CanonicalVariable {
	le := b.toExpr(v)
	if le.isConst() {
		return constraint.Term{VID: 0, CID: constraint.CoeffIdZero}
	}
	if len(le.Terms) == 1 && le.Terms[0].Coef.IsOne() && le.C.IsZero() {
		return constraint.Term{VID: uint32(le.Terms[0].VID), CID: constraint.CoeffIdOne} //nolint:gosec // non-negative wire ID
	}
	w := b.materialize(le)

	return constraint.Term{VID: uint32(w), CID: constraint.CoeffIdOne} //nolint:gosec // non-negative wire ID
}

func (b *Builder) toExpr(v frontend.Variable) linExpr {
	if le, ok := v.(linExpr); ok {
		return le
	}
	e, err := toElement(v)
	if err != nil {
		panic(err)
	}

	return constExpr(e)
}

// ConstantValue returns the constant value of v if v has no wire terms.
func (b *Builder) ConstantValue(v frontend.Variable) (*big.Int, bool) {
	le := b.toExpr(v)
	if !le.isConst() {
		return nil, false
	}

	return new(big.Int).SetUint64(le.C.Uint64()), true
}

// MarkBoolean marks a single-wire variable as boolean (without constraining it).
func (b *Builder) MarkBoolean(v frontend.Variable) {
	le := b.toExpr(v)
	if len(le.Terms) == 1 && le.Terms[0].Coef.IsOne() && le.C.IsZero() {
		b.booleans[le.Terms[0].VID] = struct{}{}
	}
}

// IsBoolean reports whether v is a boolean constant (0 or 1) or marked boolean.
func (b *Builder) IsBoolean(v frontend.Variable) bool {
	le := b.toExpr(v)
	if le.isConst() {
		return le.C.IsZero() || le.C.IsOne()
	}
	if len(le.Terms) == 1 && le.Terms[0].Coef.IsOne() && le.C.IsZero() {
		_, ok := b.booleans[le.Terms[0].VID]

		return ok
	}

	return false
}

// materialize converts le into a single wire ID, emitting minimal 3-wire
// linear SparseR1C gates and matching SolverOps.
func (b *Builder) materialize(le linExpr) int {
	var one, negOne fr.Element
	one.SetOne()
	negOne.Neg(&one)

	switch len(le.Terms) {
	case 0:
		w := b.allocInternal()
		var negC fr.Element
		negC.Neg(&le.C)
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: w, XB: -1, XC: -1,
			QL: one, QC: negC,
		})
		b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
			Kind: opConst, Dst: w, Cst: le.C,
		})

		return w
	case 1:
		if le.Terms[0].Coef.IsOne() && le.C.IsZero() {
			return le.Terms[0].VID
		}
		w := b.allocInternal()
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: le.Terms[0].VID, XB: -1, XC: w,
			QL: le.Terms[0].Coef, QO: negOne, QC: le.C,
		})
		b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
			Kind: opLinear, Dst: w, Cst: le.C, Terms: le.Terms,
		})

		return w
	case 2:
		w := b.allocInternal()
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: le.Terms[0].VID, XB: le.Terms[1].VID, XC: w,
			QL: le.Terms[0].Coef, QR: le.Terms[1].Coef, QO: negOne, QC: le.C,
		})
		b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
			Kind: opLinear, Dst: w, Cst: le.C, Terms: le.Terms,
		})

		return w
	default:
		// Fold 2 terms at a time into running accumulator wires.
		acc := b.allocInternal()
		t0, t1 := le.Terms[0], le.Terms[1]
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: t0.VID, XB: t1.VID, XC: acc,
			QL: t0.Coef, QR: t1.Coef, QO: negOne, QC: le.C,
		})
		b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
			Kind: opLinear, Dst: acc, Cst: le.C, Terms: []linearTerm{t0, t1},
		})
		for i := 2; i < len(le.Terms); i++ {
			next := b.allocInternal()
			ti := le.Terms[i]
			b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
				XA: acc, XB: ti.VID, XC: next,
				QL: one, QR: ti.Coef, QO: negOne,
			})
			b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
				Kind: opLinear, Dst: next, Terms: []linearTerm{{VID: acc, Coef: one}, ti},
			})
			acc = next
		}

		return acc
	}
}

func (b *Builder) assertZero(le linExpr) {
	var one, negOne fr.Element
	one.SetOne()
	negOne.Neg(&one)

	switch len(le.Terms) {
	case 0:
		if !le.C.IsZero() {
			// Preserve constant contradiction explicitly (unsatisfiable gate).
			b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
				XA: -1, XB: -1, XC: -1, QC: le.C,
			})
		}
	case 1:
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: le.Terms[0].VID, XB: -1, XC: -1,
			QL: le.Terms[0].Coef, QC: le.C,
		})
	case 2:
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: le.Terms[0].VID, XB: le.Terms[1].VID, XC: -1,
			QL: le.Terms[0].Coef, QR: le.Terms[1].Coef, QC: le.C,
		})
	case 3:
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: le.Terms[0].VID, XB: le.Terms[1].VID, XC: le.Terms[2].VID,
			QL: le.Terms[0].Coef, QR: le.Terms[1].Coef, QO: le.Terms[2].Coef, QC: le.C,
		})
	default:
		// Materialize first n-2 terms into acc, then constrain acc + last2 == 0.
		n := len(le.Terms)
		prefix := linExpr{C: le.C, Terms: le.Terms[:n-2]}
		acc := b.materialize(prefix)
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: acc, XB: le.Terms[n-2].VID, XC: le.Terms[n-1].VID,
			QL: one, QR: le.Terms[n-2].Coef, QO: le.Terms[n-1].Coef,
		})
	}
}

// Add returns i1 + i2 + Σ in.
// Expressions with >= 2 wire terms are materialized immediately into a single
// wire so shared subexpressions (e.g., Poseidon2 linear layers) are never
// re-materialized on fan-out.
func (b *Builder) Add(i1, i2 frontend.Variable, in ...frontend.Variable) frontend.Variable {
	res := addExprs(b.toExpr(i1), b.toExpr(i2))
	for _, x := range in {
		res = addExprs(res, b.toExpr(x))
	}
	if len(res.Terms) >= 2 {
		return wireExpr(b.materialize(res))
	}

	return res
}

// Neg returns -i1.
func (b *Builder) Neg(i1 frontend.Variable) frontend.Variable {
	return negExpr(b.toExpr(i1))
}

// Sub returns i1 - i2 - Σ in.
func (b *Builder) Sub(i1, i2 frontend.Variable, in ...frontend.Variable) frontend.Variable {
	res := addExprs(b.toExpr(i1), negExpr(b.toExpr(i2)))
	for _, x := range in {
		res = addExprs(res, negExpr(b.toExpr(x)))
	}
	if len(res.Terms) >= 2 {
		return wireExpr(b.materialize(res))
	}

	return res
}

// Mul returns i1 * i2 * Π in.
func (b *Builder) Mul(i1, i2 frontend.Variable, in ...frontend.Variable) frontend.Variable {
	mulTwo := func(x, y linExpr) linExpr {
		if x.isConst() {
			return scaleExpr(y, x.C)
		}
		if y.isConst() {
			return scaleExpr(x, y.C)
		}
		wa := b.materialize(x)
		wb := b.materialize(y)
		wc := b.allocInternal()
		var one, negOne fr.Element
		one.SetOne()
		negOne.Neg(&one)
		b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
			XA: wa, XB: wb, XC: wc,
			QM: one, QO: negOne,
		})
		b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
			Kind: opMul, Dst: wc, A: wa, B: wb,
		})

		return wireExpr(wc)
	}
	res := mulTwo(b.toExpr(i1), b.toExpr(i2))
	for _, x := range in {
		res = mulTwo(res, b.toExpr(x))
	}

	return res
}

// MulAcc returns a + b*c.
func (b *Builder) MulAcc(a, x, y frontend.Variable) frontend.Variable {
	return b.Add(a, b.Mul(x, y))
}

// Inverse returns i1^{-1}, constraining i1 * inv == 1 (rejecting i1 == 0).
func (b *Builder) Inverse(i1 frontend.Variable) frontend.Variable {
	le := b.toExpr(i1)
	if le.isConst() {
		if le.C.IsZero() {
			var one fr.Element
			one.SetOne()
			b.assertZero(constExpr(one))

			return constExpr(fr.Element{})
		}
		var inv fr.Element
		inv.Inverse(&le.C)

		return constExpr(inv)
	}
	wa := b.materialize(le)
	winv := b.allocInternal()
	var one, negOne fr.Element
	one.SetOne()
	negOne.Neg(&one)
	b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
		XA: wa, XB: winv, XC: -1,
		QM: one, QC: negOne,
	})
	b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
		Kind: opInv, Dst: winv, A: wa,
	})

	return wireExpr(winv)
}

// Div returns i1 / i2, enforcing i2 != 0.
func (b *Builder) Div(i1, i2 frontend.Variable) frontend.Variable {
	return b.Mul(i1, b.Inverse(i2))
}

// DivUnchecked returns i1 / i2 (still enforces i2 != 0 on Goldilocks for safety).
func (b *Builder) DivUnchecked(i1, i2 frontend.Variable) frontend.Variable {
	return b.Div(i1, i2)
}

// AssertIsEqual enforces i1 == i2.
func (b *Builder) AssertIsEqual(i1, i2 frontend.Variable) {
	b.assertZero(addExprs(b.toExpr(i1), negExpr(b.toExpr(i2))))
}

// AssertIsDifferent enforces i1 != i2 by constraining (i1 - i2) to be invertible.
func (b *Builder) AssertIsDifferent(i1, i2 frontend.Variable) {
	_ = b.Inverse(b.Sub(i1, i2))
}

// AssertIsBoolean enforces i1 * (i1 - 1) == 0.
func (b *Builder) AssertIsBoolean(i1 frontend.Variable) {
	le := b.toExpr(i1)
	if le.isConst() {
		if !le.C.IsZero() && !le.C.IsOne() {
			var one fr.Element
			one.SetOne()
			b.assertZero(constExpr(one))
		}

		return
	}
	w := b.materialize(le)
	var one, negOne fr.Element
	one.SetOne()
	negOne.Neg(&one)
	b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
		XA: w, XB: w, XC: -1,
		QM: one, QL: negOne,
	})
	b.booleans[w] = struct{}{}
}

// AssertIsCrumb enforces i1 ∈ {0, 1, 2, 3}.
func (b *Builder) AssertIsCrumb(i1 frontend.Variable) {
	_ = b.ToBinary(i1, 2)
}

// IsZero returns 1 if i1 == 0, else 0 (2 gates: x*inv == 1 - isZero, x*isZero == 0).
func (b *Builder) IsZero(i1 frontend.Variable) frontend.Variable {
	le := b.toExpr(i1)
	if le.isConst() {
		if le.C.IsZero() {
			var one fr.Element
			one.SetOne()

			return constExpr(one)
		}

		return constExpr(fr.Element{})
	}
	wx := b.materialize(le)
	wiz := b.allocInternal()
	b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
		Kind: opIsZero, Dst: wiz, A: wx,
	})
	// m = inv(x) if x != 0 else 0 (computed via inline hint-free op)
	wm := b.allocInternal()
	b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
		Kind:   opHint,
		Dsts:   []int{wm},
		HintID: 0,
		HintFn: func(_ *big.Int, ins, outs []*big.Int) error {
			if ins[0].Sign() == 0 {
				outs[0].SetUint64(0)

				return nil
			}
			var e, inv fr.Element
			e.SetBigInt(ins[0])
			inv.Inverse(&e)
			outs[0].SetUint64(inv.Uint64())

			return nil
		},
		HintIns: []linExpr{wireExpr(wx)},
	})
	var one, negOne fr.Element
	one.SetOne()
	negOne.Neg(&one)
	// x * m + isZero - 1 == 0
	b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
		XA: wx, XB: wm, XC: wiz,
		QM: one, QO: one, QC: negOne,
	})
	// x * isZero == 0
	b.cs.Constraints = append(b.cs.Constraints, SparseR1C{
		XA: wx, XB: wiz, XC: -1,
		QM: one,
	})
	b.booleans[wiz] = struct{}{}

	return wireExpr(wiz)
}

// Xor returns a ⊕ b = a + b - 2*a*b (for boolean a, b).
func (b *Builder) Xor(a, c frontend.Variable) frontend.Variable {
	return b.Sub(b.Add(a, c), b.Mul(2, b.Mul(a, c)))
}

// Or returns a | b = a + b - a*b (for boolean a, b).
func (b *Builder) Or(a, c frontend.Variable) frontend.Variable {
	return b.Sub(b.Add(a, c), b.Mul(a, c))
}

// And returns a & b = a*b (for boolean a, b).
func (b *Builder) And(a, c frontend.Variable) frontend.Variable {
	return b.Mul(a, c)
}

// Select returns i1 if cond == 1, else i2: i2 + cond*(i1 - i2).
func (b *Builder) Select(cond, i1, i2 frontend.Variable) frontend.Variable {
	return b.Add(i2, b.Mul(cond, b.Sub(i1, i2)))
}

// Lookup2 selects among i0..i3 using 2 boolean selectors (b0, b1).
func (b *Builder) Lookup2(b0, b1, i0, i1, i2, i3 frontend.Variable) frontend.Variable {
	lo := b.Select(b0, i1, i0)
	hi := b.Select(b0, i3, i2)

	return b.Select(b1, hi, lo)
}

// FromBinary reconstructs Σ 2^i * bits[i] (LSB-first).
func (b *Builder) FromBinary(bits ...frontend.Variable) frontend.Variable {
	if len(bits) == 0 {
		return constExpr(fr.Element{})
	}
	res := b.toExpr(bits[0])
	var pow2 fr.Element
	pow2.SetOne()
	for i := 1; i < len(bits); i++ {
		pow2.Double(&pow2)
		res = addExprs(res, scaleExpr(b.toExpr(bits[i]), pow2))
	}

	return res
}

// ToBinary decomposes i1 into nbBits LSB-first boolean wires (default 64).
// When nbBits == 64, enforces exact canonical < p (0xffffffff00000001) using
// 3 gates: (hi == 0xffffffff) ==> (lo == 0).
func (b *Builder) ToBinary(i1 frontend.Variable, n ...int) []frontend.Variable {
	nbBits := 64
	if len(n) > 0 {
		nbBits = n[0]
	}
	if nbBits < 0 || nbBits > 64 {
		panic(errors.Errorf("goldilocks/scs: ToBinary nbBits=%d out of [0, 64]", nbBits))
	}
	le := b.toExpr(i1)
	if le.isConst() {
		u := le.C.Uint64()
		if nbBits < 64 && u >= (uint64(1)<<uint(nbBits)) {
			var one fr.Element
			one.SetOne()
			b.assertZero(constExpr(one))
		}
		out := make([]frontend.Variable, nbBits)
		for i := range nbBits {
			var bit fr.Element
			bit.SetUint64((u >> uint(i)) & 1)
			out[i] = constExpr(bit)
		}

		return out
	}

	w := b.materialize(le)
	bitIDs := make([]int, nbBits)
	out := make([]frontend.Variable, nbBits)
	for i := range nbBits {
		bitIDs[i] = b.allocInternal()
		out[i] = wireExpr(bitIDs[i])
	}
	b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
		Kind: opBits, A: w, Dsts: bitIDs,
	})
	for i := range nbBits {
		b.AssertIsBoolean(out[i])
	}
	b.AssertIsEqual(b.FromBinary(out...), wireExpr(w))

	if nbBits == 64 {
		// Goldilocks canonical < p check: p = 0xffffffff00000001.
		// A 64-bit integer is < p iff (hi == 0xffffffff) ==> (lo == 0).
		lo := b.FromBinary(out[:32]...)
		hi := b.FromBinary(out[32:64]...)
		isMaxHi := b.IsZero(b.Sub(hi, uint64(0xffffffff)))
		b.AssertIsEqual(b.Mul(isMaxHi, lo), 0)
	}

	return out
}

// AssertIsLessOrEqual enforces v <= bound via canonical 64-bit binary comparison.
func (b *Builder) AssertIsLessOrEqual(v, bound frontend.Variable) {
	vBits := b.ToBinary(v, 64)
	bBits := b.ToBinary(bound, 64)
	// Walk MSB -> LSB: track eq (all higher bits equal); if eq && v_i == 1, require b_i == 1.
	var eq frontend.Variable = 1
	for i := 63; i >= 0; i-- {
		// eq * vBits[i] * (1 - bBits[i]) == 0
		b.AssertIsEqual(b.Mul(eq, b.Mul(vBits[i], b.Sub(1, bBits[i]))), 0)
		same := b.Sub(1, b.Xor(vBits[i], bBits[i]))
		eq = b.Mul(eq, same)
	}
}

// Cmp returns 1 if i1 > i2, 0 if i1 == i2, -1 if i1 < i2.
func (b *Builder) Cmp(i1, i2 frontend.Variable) frontend.Variable {
	aBits := b.ToBinary(i1, 64)
	bBits := b.ToBinary(i2, 64)
	var eq frontend.Variable = 1
	var res frontend.Variable = 0
	for i := 63; i >= 0; i-- {
		diff := b.Sub(aBits[i], bBits[i]) // +1, 0, or -1
		res = b.Add(res, b.Mul(eq, diff))
		same := b.Sub(1, b.Xor(aBits[i], bBits[i]))
		eq = b.Mul(eq, same)
	}

	return res
}

// NewHint allocates nbOutputs internal wires populated by f at solve time.
func (b *Builder) NewHint(f csolver.Hint, nbOutputs int, inputs ...frontend.Variable) ([]frontend.Variable, error) {
	if nbOutputs < 1 {
		return nil, errors.Errorf("goldilocks/scs: NewHint nbOutputs=%d must be >= 1", nbOutputs)
	}
	ins := make([]linExpr, len(inputs))
	for i, v := range inputs {
		ins[i] = b.toExpr(v)
	}
	dsts := make([]int, nbOutputs)
	out := make([]frontend.Variable, nbOutputs)
	for i := range nbOutputs {
		dsts[i] = b.allocInternal()
		out[i] = wireExpr(dsts[i])
	}
	b.cs.SolverOps = append(b.cs.SolverOps, SolverOp{
		Kind:    opHint,
		Dsts:    dsts,
		HintID:  csolver.GetHintID(f),
		HintFn:  f,
		HintIns: ins,
	})

	return out, nil
}

// Println is a no-op in the Goldilocks builder.
func (b *Builder) Println(...frontend.Variable) {}
