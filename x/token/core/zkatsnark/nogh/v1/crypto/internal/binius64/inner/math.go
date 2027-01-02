// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package inner

import (
	"math/bits"
	"slices"
	"sync"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
)

// BinarySubspace represents an additive F2-subspace of B128 spanned by Basis.
type BinarySubspace struct {
	Basis  []field.B128
	Points []field.B128
	Weight field.B128 // barycentric weight (prod_{d != 0} d)^(-1)
}

// NewB8Subspace returns BinarySubspace::<Rijndael8b>::with_dim(dim).isomorphic::<Ghash128b>().
func NewB8Subspace(dim int) *BinarySubspace {
	basis := make([]field.B128, dim)
	for i := range dim {
		basis[i] = field.FromB8(uint8(1 << uint(i)))
	}
	points := make([]field.B128, 1<<uint(dim))
	points[0] = field.Zero
	for i := range dim {
		stride := 1 << uint(i)
		b := basis[i]
		for j := range stride {
			points[j+stride] = points[j].Add(b)
		}
	}
	// Barycentric weight via subspace polynomial recurrence (crates/math/src/univariate.rs:176-199).
	evals := append([]field.B128(nil), basis...)
	prod := field.One
	for i := range dim {
		ei := evals[i]
		prod = prod.Mul(ei)
		for j := i + 1; j < dim; j++ {
			evals[j] = evals[j].Mul(evals[j].Add(ei))
		}
	}

	return &BinarySubspace{
		Basis:  basis,
		Points: points,
		Weight: prod.Inv(),
	}
}

// Extrapolate evaluates the unique polynomial of degree < len(values) taking values on s.Points at z,
// matching crates/math/src/univariate.rs:120-139.
func (s *BinarySubspace) Extrapolate(ch Channel, values []SymElem, z SymElem) SymElem {
	acc := ConstElem(field.Zero)
	prod := ConstElem(field.One)
	for i, val := range values {
		term := ch.Add(z, ConstElem(s.Points[i]))
		nextAcc := ch.Add(ch.Mul(acc, term), ch.Mul(prod, val))
		nextProd := ch.Mul(prod, term)
		acc = nextAcc
		prod = nextProd
	}

	return ch.Mul(acc, ConstElem(s.Weight))
}

// LagrangeEvals returns the Lagrange basis evaluations at z on s.Points,
// matching crates/math/src/univariate.rs:88-112.
func (s *BinarySubspace) LagrangeEvals(ch Channel, z SymElem) []SymElem {
	n := len(s.Points)
	out := make([]SymElem, n)
	prefix := ConstElem(field.One)
	for i := range n {
		out[i] = prefix
		prefix = ch.Mul(prefix, ch.Add(z, ConstElem(s.Points[i])))
	}
	suffix := ConstElem(s.Weight)
	for i := n - 1; i >= 0; i-- {
		out[i] = ch.Mul(out[i], suffix)
		suffix = ch.Mul(suffix, ch.Add(z, ConstElem(s.Points[i])))
	}

	return out
}

// EqIndZero computes prod_i (1 - v[i]) matching binius_math::multilinear::eq::eq_ind_zero.
func EqIndZero(ch Channel, v []SymElem) SymElem {
	acc := ConstElem(field.One)
	for _, x := range v {
		acc = ch.Mul(acc, ch.Add(ConstElem(field.One), x))
	}

	return acc
}

// EqInd computes prod_i eq_one_var(a[i], b[i]).
func EqInd(ch Channel, a, b []SymElem) SymElem {
	acc := ConstElem(field.One)
	for i := range a {
		acc = ch.Mul(acc, EqOneVar(ch, a[i], b[i]))
	}

	return acc
}

// EqIndPartialEval computes the 2^len(r) equality indicator tensor at point r.
func EqIndPartialEval(ch Channel, r []SymElem) []SymElem {
	out := make([]SymElem, 1<<uint(len(r)))
	out[0] = ConstElem(field.One)
	for k, rk := range r {
		stride := 1 << uint(k)
		for i := range stride {
			v := ch.Mul(out[i], rk)
			out[i+stride] = v
			out[i] = ch.Add(out[i], v)
		}
	}

	return out
}

// EvalMultilinearInPlace folds vals (len == 2^len(r)) at point r high-to-low,
// matching binius_math::multilinear::evaluate::evaluate_inplace_scalars.
func EvalMultilinearInPlace(ch Channel, vals []SymElem, r []SymElem) SymElem {
	n := len(vals)
	for _, rk := range slices.Backward(r) {
		half := n >> 1
		for i := range half {
			vals[i] = ch.Add(vals[i], ch.Mul(rk, ch.Add(vals[i+half], vals[i])))
		}
		n = half
	}

	return vals[0]
}

// EvalUnivariate evaluates sum_i coeffs[i] * x^i using Horner's method.
func EvalUnivariate(ch Channel, coeffs []SymElem, x SymElem) SymElem {
	if len(coeffs) == 0 {
		return ConstElem(field.Zero)
	}
	acc := coeffs[len(coeffs)-1]
	for i := len(coeffs) - 2; i >= 0; i-- {
		acc = ch.Add(ch.Mul(acc, x), coeffs[i])
	}

	return acc
}

// EvaluateShiftInds evaluates the 8 shift indicator MLEs at (rI, rJ, rS) (each len 6),
// matching crates/verifier/src/protocols/shift/shift_ind.rs.
func EvaluateShiftInds(ch Channel, rI, rJ, rS []SymElem) [8]SymElem {
	evalSumInds := func(a, b, s []SymElem) (SymElem, SymElem) {
		noCarry := ConstElem(field.One)
		carry := ConstElem(field.Zero)
		for idx := range a {
			bi, si, ai := b[idx], s[idx], a[idx]
			both := ch.Mul(bi, si)
			jOnly := ch.Add(bi, both)
			sOnly := ch.Add(si, both)
			agree := EqOneVar(ch, bi, si)
			nextNoCarry := ExtrapolateLine(
				ch,
				ch.Add(ch.Mul(agree, noCarry), ch.Mul(jOnly, carry)),
				ch.Mul(jOnly, noCarry),
				ai,
			)
			nextCarry := ExtrapolateLine(
				ch,
				ch.Mul(sOnly, carry),
				ch.Add(ch.Mul(sOnly, noCarry), ch.Mul(agree, carry)),
				ai,
			)
			noCarry, carry = nextNoCarry, nextCarry
		}

		return noCarry, carry
	}

	evalOverflow := func(a, s []SymElem) SymElem {
		carry := ConstElem(field.Zero)
		for idx := range a {
			ai, si := a[idx], s[idx]
			oneMinusS := ch.Add(ConstElem(field.One), si)
			carry = ExtrapolateLine(
				ch,
				ch.Mul(si, carry),
				ch.Add(si, ch.Mul(oneMinusS, carry)),
				ai,
			)
		}

		return carry
	}

	evalVariants := func(a, b, s []SymElem) [4]SymElem {
		srl, wrapped := evalSumInds(a, b, s)
		sll, _ := evalSumInds(b, a, s)
		signPos := ConstElem(field.One)
		for _, bj := range b {
			signPos = ch.Mul(signPos, bj)
		}
		sra := ch.Add(srl, ch.Mul(signPos, evalOverflow(a, s)))
		rotr := ch.Add(srl, wrapped)

		return [4]SymElem{sll, srl, sra, rotr}
	}

	v64 := evalVariants(rI, rJ, rS)
	v32 := evalVariants(rI[:5], rJ[:5], rS[:5])
	sameHalf := EqOneVar(ch, rI[5], rJ[5])

	return [8]SymElem{
		v64[0], v64[1], v64[2], v64[3],
		ch.Mul(sameHalf, v32[0]),
		ch.Mul(sameHalf, v32[1]),
		ch.Mul(sameHalf, v32[2]),
		ch.Mul(sameHalf, v32[3]),
	}
}

// --- Normal-basis Frobenius/Karatsuba ring-switching contraction (Prop. 8-10) ---

type u128 struct {
	lo uint64
	hi uint64
}

func (x u128) bit(i int) bool {
	if i < 64 {
		return ((x.lo >> uint(i)) & 1) != 0
	}

	return ((x.hi >> uint(i-64)) & 1) != 0
}

func (x *u128) setBit(i int) {
	if i < 64 {
		x.lo |= uint64(1) << uint(i)
	} else {
		x.hi |= uint64(1) << uint(i-64)
	}
}

func (x u128) xor(y u128) u128 {
	return u128{lo: x.lo ^ y.lo, hi: x.hi ^ y.hi}
}

// RingSwitchStep3DerivedCount is the exact number of derived wires allocated in
// ContractRingSwitch Step 3: 128 rounds * (128 Mul + 128 Add) + 127 rounds * 128 Square.
const RingSwitchStep3DerivedCount = 128*256 + 127*128 // 49,024

// FastRingSwitchStep3Channel is an optional interface implemented by channels that can
// accelerate ContractRingSwitch Step 3 natively when all w[j] are public wires and only
// the 128 final aVec[k] derived wires (at offsets m*384+255) may be live in DerivedToPub.
type FastRingSwitchStep3Channel interface {
	AllPublicWireValues(elems []SymElem, dst []field.B128) bool
	CanFastRingSwitchStep3() bool
	CommitFastRingSwitchStep3(aVals *[128]field.B128, aVec *[128]SymElem)
}

// FastRingSwitchPrivateSkipChannel is an optional interface implemented by verifier channels
// that perform no arithmetic on private wires and only advance privateAlloc.
type FastRingSwitchPrivateSkipChannel interface {
	AllPrivateWires(elems []SymElem) bool
	AdvancePrivate(delta uint32) SymElem
}

type ringSwitchStep3Recorder interface {
	NoteRingSwitchStep3Start()
}

type normalBasisTables struct {
	cRows               [128]u128
	dualBasis           [128]field.B128
	convKernel          [128]field.B128
	dualBasisAllNonZero bool
	privateSkipDelta    uint32
}

// ringSwitchCountChannel mirrors wrappedChannel's exact wire-allocation rules for
// WirePrivate + ConstElem inputs to compute privateSkipDelta without manual counting.
type ringSwitchCountChannel struct {
	derivedAlloc uint32
	privateAlloc uint32
}

func (c *ringSwitchCountChannel) isPublic(e SymElem) bool {
	return !e.IsWire || e.Wire.Kind.IsPublic()
}

func (c *ringSwitchCountChannel) Add(a, b SymElem) SymElem {
	if !a.IsWire && !b.IsWire {
		return ConstElem(a.Val.Add(b.Val))
	}
	if c.isPublic(a) && c.isPublic(b) {
		id := c.derivedAlloc
		c.derivedAlloc++

		return WireElem(Wire{Kind: WireDerived, ID: id})
	}
	id := c.privateAlloc
	c.privateAlloc++

	return WireElem(Wire{Kind: WirePrivate, ID: id})
}

func (c *ringSwitchCountChannel) Mul(a, b SymElem) SymElem {
	if !a.IsWire && !b.IsWire {
		return ConstElem(a.Val.Mul(b.Val))
	}
	if (!a.IsWire && a.Val.IsZero()) || (!b.IsWire && b.Val.IsZero()) {
		return ConstElem(field.Zero)
	}
	if c.isPublic(a) && c.isPublic(b) {
		id := c.derivedAlloc
		c.derivedAlloc++

		return WireElem(Wire{Kind: WireDerived, ID: id})
	}
	id := c.privateAlloc
	c.privateAlloc++

	return WireElem(Wire{Kind: WirePrivate, ID: id})
}

func (c *ringSwitchCountChannel) Square(a SymElem) SymElem {
	if !a.IsWire {
		return ConstElem(a.Val.Square())
	}

	return c.Mul(a, a)
}

func (c *ringSwitchCountChannel) RecvOracle(int, bool) (int, error) { return 0, nil }
func (c *ringSwitchCountChannel) RecvOne() (SymElem, error)         { return SymElem{}, nil }
func (c *ringSwitchCountChannel) RecvMany(int) ([]SymElem, error)   { return nil, nil }
func (c *ringSwitchCountChannel) RecvPublicClaim() (SymElem, error) { return SymElem{}, nil }
func (c *ringSwitchCountChannel) Sample() SymElem                   { return SymElem{} }
func (c *ringSwitchCountChannel) SampleMany(int) []SymElem          { return nil }
func (c *ringSwitchCountChannel) AssertZero(SymElem) error          { return nil }
func (c *ringSwitchCountChannel) VerifyOracleRelation(int, TransparentEval, SymElem) error {
	return nil
}
func (c *ringSwitchCountChannel) PublicValue(SymElem) (field.B128, error) { return field.Zero, nil }

var (
	nbOnce   sync.Once
	nbTables normalBasisTables
)

func invertGF2128(m [128]u128) [128]u128 {
	var inv [128]u128
	for i := range 128 {
		inv[i].setBit(i)
	}
	for col := range 128 {
		pivot := -1
		for r := col; r < 128; r++ {
			if m[r].bit(col) {
				pivot = r

				break
			}
		}
		if pivot < 0 {
			panic("binius64/inner: singular GF(2^128) normal basis matrix")
		}
		m[col], m[pivot] = m[pivot], m[col]         //nolint:gosec // pivot in [col, 128) checked above
		inv[col], inv[pivot] = inv[pivot], inv[col] //nolint:gosec // pivot in [col, 128) checked above
		for r := range 128 {
			if r != col && m[r].bit(col) {
				m[r] = m[r].xor(m[col])
				inv[r] = inv[r].xor(inv[col])
			}
		}
	}

	return inv
}

func getNormalBasisTables() *normalBasisTables {
	nbOnce.Do(func() {
		// 1. Find first standard basis element beta with Tr(beta) = 1 (= 1 << 121).
		var beta field.B128
		for i := range 128 {
			b := field.Basis(i)
			if b.Trace() == 1 {
				beta = b

				break
			}
		}
		var betaPow [128]field.B128
		betaPow[0] = beta
		for j := 1; j < 128; j++ {
			betaPow[j] = betaPow[j-1].Square()
		}

		// 2. M[i, j] = bit_i(beta_j), C = M^{-1}.
		var m [128]u128
		for j := range 128 {
			for i := range 128 {
				var bitSet bool
				if i < 64 {
					bitSet = ((betaPow[j].Lo >> uint(i)) & 1) != 0
				} else {
					bitSet = ((betaPow[j].Hi >> uint(i-64)) & 1) != 0
				}
				if bitSet {
					m[i].setBit(j)
				}
			}
		}
		nbTables.cRows = invertGF2128(m)

		// 3. Dual basis via Gram matrix G[i, l] = Tr(b_i * b_l).
		var gram [128]u128
		var stdBasis [128]field.B128
		for i := range 128 {
			stdBasis[i] = field.Basis(i)
		}
		for i := range 128 {
			for l := range 128 {
				if stdBasis[i].Mul(stdBasis[l]).Trace() == 1 {
					gram[i].setBit(l)
				}
			}
		}
		gramInv := invertGF2128(gram)
		for j := range 128 {
			dj := field.Zero
			for l := range 128 {
				if gramInv[j].bit(l) {
					dj = dj.Add(stdBasis[l])
				}
			}
			nbTables.dualBasis[j] = dj
		}

		// 4. Convolution kernel: conv_kernel[t] = beta_{(-t) mod 128}.
		for t := range 128 {
			nbTables.convKernel[t] = betaPow[(128-t)%128]
		}

		// 5. Verify dualBasis has no zero elements (guarantees Step 3 allocates exactly
		// RingSwitchStep3DerivedCount derived wires) and precompute privateSkipDelta for
		// verifier channels whose private ops only increment privateAlloc.
		allNZ := true
		for j := range 128 {
			if nbTables.dualBasis[j].IsZero() {
				allNZ = false

				break
			}
		}
		nbTables.dualBasisAllNonZero = allNZ

		var cntCh ringSwitchCountChannel
		var dummySHat [128]SymElem
		var dummyAVec [128]SymElem
		for i := range 128 {
			dummySHat[i] = WireElem(Wire{Kind: WirePrivate, ID: uint32(i)})
			dummyAVec[i] = WireElem(Wire{Kind: WireDerived, ID: uint32(i)})
		}
		alpha := contractRingSwitchPrivateSteps(&cntCh, &nbTables, dummySHat[:], &dummyAVec)
		if cntCh.derivedAlloc == 0 && alpha.IsWire && alpha.Wire.Kind == WirePrivate && alpha.Wire.ID == cntCh.privateAlloc-1 {
			nbTables.privateSkipDelta = cntCh.privateAlloc
		}
	})

	return &nbTables
}

type karatsubaArena struct {
	syms [1280]SymElem
	bBuf [128]field.B128
	sPos int
	bPos int
}

func (ka *karatsubaArena) allocSyms(n int) []SymElem {
	s := ka.syms[ka.sPos : ka.sPos+n]
	ka.sPos += n

	return s
}

func (ka *karatsubaArena) allocB(n int) []field.B128 {
	s := ka.bBuf[ka.bPos : ka.bPos+n]
	ka.bPos += n

	return s
}

func karatsubaConstInto(ch Channel, a []SymElem, b []field.B128, out []SymElem, ka *karatsubaArena) {
	n := len(a)
	if n == 1 {
		c := b[0]
		if c.IsZero() {
			out[0] = ConstElem(field.Zero)

			return
		}
		if c == field.One {
			out[0] = a[0]

			return
		}
		out[0] = ch.Mul(a[0], ConstElem(c))

		return
	}
	half := n / 2
	savedS, savedB := ka.sPos, ka.bPos

	p0 := ka.allocSyms(n - 1)
	karatsubaConstInto(ch, a[:half], b[:half], p0, ka)

	p1 := ka.allocSyms(n - 1)
	karatsubaConstInto(ch, a[half:], b[half:], p1, ka)

	aSum := ka.allocSyms(half)
	bSum := ka.allocB(half)
	for i := range half {
		aSum[i] = ch.Add(a[i], a[half+i])
		bSum[i] = b[i].Add(b[half+i])
	}
	pm := ka.allocSyms(n - 1)
	karatsubaConstInto(ch, aSum, bSum, pm, ka)

	for i := range 2*n - 1 {
		out[i] = ConstElem(field.Zero)
	}
	for i := range p0 {
		out[i] = ch.Add(out[i], p0[i])
		out[i+half] = ch.Add(out[i+half], p0[i])
	}
	for i := range p1 {
		out[i+n] = ch.Add(out[i+n], p1[i])
		out[i+half] = ch.Add(out[i+half], p1[i])
	}
	for i := range pm {
		out[i+half] = ch.Add(out[i+half], pm[i])
	}

	ka.sPos, ka.bPos = savedS, savedB
}

func contractRingSwitchPrivateSteps(ch Channel, tbl *normalBasisTables, sHatV []SymElem, aVec *[128]SymElem) SymElem {
	// 1. u[j] = sum_{i : C[j,i] == 1} sHatV[i] in ascending i order.
	var u [128]SymElem
	for j := range 128 {
		acc := ConstElem(field.Zero)
		lo := tbl.cRows[j].lo
		for lo != 0 {
			i := bits.TrailingZeros64(lo)
			acc = ch.Add(acc, sHatV[i])
			lo &= lo - 1
		}
		hi := tbl.cRows[j].hi
		for hi != 0 {
			i := 64 + bits.TrailingZeros64(hi)
			acc = ch.Add(acc, sHatV[i])
			hi &= hi - 1
		}
		u[j] = acc
	}

	// 2. B_k = (u * conv_kernel) mod (X^128 - 1).
	var ka karatsubaArena
	var prod [255]SymElem
	karatsubaConstInto(ch, u[:], tbl.convKernel[:], prod[:], &ka)
	var bVec [128]SymElem
	for k := range 128 {
		val := prod[k]
		if k+128 < len(prod) {
			val = ch.Add(val, prod[k+128])
		}
		bVec[k] = val
	}

	// 4. Horner Frobenius squaring: alpha = a[127]*b[127]; for k=126..0: alpha = alpha^2 + a[k]*b[k].
	alpha := ch.Mul(aVec[127], bVec[127])
	for k := 126; k >= 0; k-- {
		alpha = ch.Add(ch.Square(alpha), ch.Mul(aVec[k], bVec[k]))
	}

	return alpha
}

// ContractRingSwitch computes the field-only Frobenius/Karatsuba ring-switching contraction
// (ePrint 2026/3591 Prop. 8-10), matching crates/verifier/src/ring_switch.rs::contract_ring_switch_b128.
func ContractRingSwitch(ch Channel, sHatV, w []SymElem) SymElem {
	tbl := getNormalBasisTables()

	// Fast path for verifier channels that only advance privateAlloc on private wires:
	// run Step 3 (which computes the 128 public aVec[k] derived wires) and advance privateAlloc
	// by the precomputed exact delta for Steps 1, 2, and 4.
	if skipCh, ok := ch.(FastRingSwitchPrivateSkipChannel); ok && tbl.privateSkipDelta > 0 && len(sHatV) == 128 && skipCh.AllPrivateWires(sHatV) {
		var aVec [128]SymElem
		var wVals [128]field.B128
		if fast3, ok3 := ch.(FastRingSwitchStep3Channel); ok3 && tbl.dualBasisAllNonZero &&
			fast3.AllPublicWireValues(w, wVals[:]) && fast3.CanFastRingSwitchStep3() {
			var aVals [128]field.B128
			for m := range 128 {
				k := 0
				if m != 0 {
					k = 128 - m
				}
				aVals[k] = field.InnerProd(wVals[:], tbl.dualBasis[:])
				if m+1 < 128 {
					for j := range 128 {
						wVals[j] = wVals[j].Square()
					}
				}
			}
			fast3.CommitFastRingSwitchStep3(&aVals, &aVec)

			return skipCh.AdvancePrivate(tbl.privateSkipDelta)
		}
	}

	// 1. u[j] = sum_{i : C[j,i] == 1} sHatV[i] in ascending i order.
	var u [128]SymElem
	for j := range 128 {
		acc := ConstElem(field.Zero)
		lo := tbl.cRows[j].lo
		for lo != 0 {
			i := bits.TrailingZeros64(lo)
			acc = ch.Add(acc, sHatV[i])
			lo &= lo - 1
		}
		hi := tbl.cRows[j].hi
		for hi != 0 {
			i := 64 + bits.TrailingZeros64(hi)
			acc = ch.Add(acc, sHatV[i])
			hi &= hi - 1
		}
		u[j] = acc
	}

	// 2. B_k = (u * conv_kernel) mod (X^128 - 1).
	var ka karatsubaArena
	var prod [255]SymElem
	karatsubaConstInto(ch, u[:], tbl.convKernel[:], prod[:], &ka)
	var bVec [128]SymElem
	for k := range 128 {
		val := prod[k]
		if k+128 < len(prod) {
			val = ch.Add(val, prod[k+128])
		}
		bVec[k] = val
	}

	// 3. A_k = sum_j d_j * w_j^(2^(128 - k)) (all public -> 0 mul constraints).
	if rec, ok := ch.(ringSwitchStep3Recorder); ok {
		rec.NoteRingSwitchStep3Start()
	}
	var aVec [128]SymElem
	var wVals [128]field.B128
	if fast3, ok := ch.(FastRingSwitchStep3Channel); ok && tbl.dualBasisAllNonZero &&
		fast3.AllPublicWireValues(w, wVals[:]) && fast3.CanFastRingSwitchStep3() {
		var aVals [128]field.B128
		for m := range 128 {
			k := 0
			if m != 0 {
				k = 128 - m
			}
			aVals[k] = field.InnerProd(wVals[:], tbl.dualBasis[:])
			if m+1 < 128 {
				for j := range 128 {
					wVals[j] = wVals[j].Square()
				}
			}
		}
		fast3.CommitFastRingSwitchStep3(&aVals, &aVec)
	} else {
		var wPow [128]SymElem
		copy(wPow[:], w)
		for m := range 128 {
			k := 0
			if m != 0 {
				k = 128 - m
			}
			acc := ConstElem(field.Zero)
			for j := range 128 {
				acc = ch.Add(acc, ch.Mul(wPow[j], ConstElem(tbl.dualBasis[j])))
			}
			aVec[k] = acc
			if m+1 < 128 {
				for j := range 128 {
					wPow[j] = ch.Square(wPow[j])
				}
			}
		}
	}

	// 4. Horner Frobenius squaring: alpha = a[127]*b[127]; for k=126..0: alpha = alpha^2 + a[k]*b[k].
	alpha := ch.Mul(aVec[127], bVec[127])
	for k := 126; k >= 0; k-- {
		alpha = ch.Add(ch.Square(alpha), ch.Mul(aVec[k], bVec[k]))
	}

	return alpha
}

// --- Native TensorAlgebra<B1, B128> for eval_rs_eq (runs purely natively after finalize_public!) ---

type tensor128 [128]field.B128

// transpose64x64 performs an in-place 64x64 bit-matrix transpose in 6 SWAR stages
// (Hacker's Delight §7-3), mapping bit c of row r to bit r of row c.
func transpose64x64(a *[64]uint64) {
	const (
		m32 = 0x00000000FFFFFFFF
		m16 = 0x0000FFFF0000FFFF
		m8  = 0x00FF00FF00FF00FF
		m4  = 0x0F0F0F0F0F0F0F0F
		m2  = 0x3333333333333333
		m1  = 0x5555555555555555
	)
	for k := range 32 {
		t := ((a[k] >> 32) ^ a[k+32]) & m32
		a[k+32] ^= t
		a[k] ^= t << 32
	}
	for base := 0; base < 64; base += 32 {
		for k := base; k < base+16; k++ {
			t := ((a[k] >> 16) ^ a[k+16]) & m16
			a[k+16] ^= t
			a[k] ^= t << 16
		}
	}
	for base := 0; base < 64; base += 16 {
		for k := base; k < base+8; k++ {
			t := ((a[k] >> 8) ^ a[k+8]) & m8
			a[k+8] ^= t
			a[k] ^= t << 8
		}
	}
	for base := 0; base < 64; base += 8 {
		for k := base; k < base+4; k++ {
			t := ((a[k] >> 4) ^ a[k+4]) & m4
			a[k+4] ^= t
			a[k] ^= t << 4
		}
	}
	for base := 0; base < 64; base += 4 {
		for k := base; k < base+2; k++ {
			t := ((a[k] >> 2) ^ a[k+2]) & m2
			a[k+2] ^= t
			a[k] ^= t << 2
		}
	}
	for k := 0; k < 64; k += 2 {
		t := ((a[k] >> 1) ^ a[k+1]) & m1
		a[k+1] ^= t
		a[k] ^= t << 1
	}
}

func transposeTensor(t *tensor128) tensor128 {
	var q00, q01, q10, q11 [64]uint64
	for r := range 64 {
		q00[r] = t[r].Lo
		q01[r] = t[r].Hi
		q10[r] = t[64+r].Lo
		q11[r] = t[64+r].Hi
	}
	transpose64x64(&q00)
	transpose64x64(&q01)
	transpose64x64(&q10)
	transpose64x64(&q11)
	var out tensor128
	for c := range 64 {
		out[c] = field.B128{Lo: q00[c], Hi: q10[c]}
		out[64+c] = field.B128{Lo: q01[c], Hi: q11[c]}
	}

	return out
}

func scaleVertical(t *tensor128, s field.B128) tensor128 {
	var out tensor128
	field.MulAddSliceScalar(out[:], t[:], s)

	return out
}

func scaleHorizontal(t *tensor128, s field.B128) tensor128 {
	tr := transposeTensor(t)
	sc := scaleVertical(&tr, s)

	return transposeTensor(&sc)
}

func addTensor(a, b *tensor128) tensor128 {
	var out tensor128
	for i := range 128 {
		out[i] = a[i].Add(b[i])
	}

	return out
}

// EvalRSEq evaluates the native ring-switching transparent polynomial at query,
// matching crates/verifier/src/ring_switch.rs::eval_rs_eq.
func EvalRSEq(nPack int, zVals, query, expandedRowBatch []field.B128) field.B128 {
	n := len(query)
	zLow := zVals[:n]
	surplus := zVals[n:]

	var prefix, eq tensor128
	eq[0] = field.One

	for k := range n {
		xk := zLow[k]
		yk := query[k]
		eqHi := scaleHorizontal(&eq, yk)
		eqLo := addTensor(&eq, &eqHi)
		prefHi := scaleHorizontal(&prefix, yk)

		if ((nPack >> uint(k)) & 1) != 0 {
			diff := addTensor(&prefHi, &eqLo)
			scaled := scaleVertical(&diff, xk)
			prefix = addTensor(&scaled, &eqLo)
		} else {
			prefLo := addTensor(&prefix, &prefHi)
			scaled := scaleVertical(&prefLo, xk)
			prefix = addTensor(&scaled, &prefLo)
		}
		eqDiff := addTensor(&eqHi, &eqLo)
		eqScaled := scaleVertical(&eqDiff, xk)
		eq = addTensor(&eqScaled, &eqLo)
	}

	var res tensor128
	if nPack == (1 << uint(n)) {
		res = eq
	} else {
		res = prefix
	}

	// Scale vertically by eq_ind_zero(surplus).
	surplusScale := field.One
	for _, s := range surplus {
		surplusScale = surplusScale.Mul(field.One.Add(s))
	}
	res = scaleVertical(&res, surplusScale)

	// fold_vertical(expandedRowBatch) = inner_product(transpose(res), expandedRowBatch).
	tr := transposeTensor(&res)

	return field.InnerProd(tr[:], expandedRowBatch)
}
