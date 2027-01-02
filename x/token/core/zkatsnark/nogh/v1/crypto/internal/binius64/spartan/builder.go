// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package spartan implements the outer IronSpartan ZK wrapper (C_0^out symbolic builder,
// wire elimination, ZKWrappedVerifierChannel, IronSpartanIOPVerifier, and ZKVerifier v2).
package spartan

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/inner"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// WitnessSegment identifies a witness segment in the compiled outer C_0^out constraint system.
type WitnessSegment uint8

const (
	// SegPublic identifies the public witness segment (constants, inout, alive derived).
	SegPublic WitnessSegment = 0
	// SegPrecommit identifies the precommit witness segment (OTP keys + blinding).
	SegPrecommit WitnessSegment = 1
	// SegPrivate identifies the private witness segment (alive private wires + blinding).
	SegPrivate WitnessSegment = 2
)

// WitnessIndex addresses one element in a WitnessSegment of C_0^out.
type WitnessIndex struct {
	Seg   WitnessSegment
	Index uint32
}

// MulConstraint represents A * B = C in C_0^out where each operand is a sum of WitnessIndices.
type MulConstraint struct {
	A []WitnessIndex
	B []WitnessIndex
	C []WitnessIndex
}

// CompiledCS is the compiled, blinded, and power-of-2-padded outer constraint system C_0^out.
type CompiledCS struct {
	Constants      []field.B128
	NInOut         int
	NPublic        int // power of 2 >= nConst + nInOut + nDerivedAlive
	LogPublic      int
	PrecommitLen   int // nPrecommit + 6 (2 dummy blinding constraints)
	PrivateLen     int // nPrivateAlive + 6 (2 dummy blinding constraints)
	MulConstraints []MulConstraint
	LogMul         int
	MaskMD         int
	MaskMN         int

	// WitnessLayout maps symbolic wires to public/private vector indices during runtime replay.
	NConst       int
	NPrecommit   int   // precommit wires before +6 blinding
	DerivedToPub []int // -1 if pruned/dead, else index in public[0..NPublic)
	PrivToIdx    []int // -1 if pruned/dead, else index in private[0..PrivateLen-6)
}

// StructuralFingerprint returns SHA256(n_public_le64 || precommit_len_le64 || n_private_alive_le64 || n_mul_le64),
// matching export_go_kats's outer_fp_sha256 KAT.
func (c *CompiledCS) StructuralFingerprint() [32]byte {
	h := sha256.New()
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(c.NPublic)) //nolint:gosec // non-negative circuit dimension
	_, _ = h.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], uint64(c.PrecommitLen)) //nolint:gosec // non-negative circuit dimension
	_, _ = h.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], uint64(c.PrivateLen-6)) //nolint:gosec // PrivateLen >= 6 (includes 6 blinding slots)
	_, _ = h.Write(buf[:])
	binary.LittleEndian.PutUint64(buf[:], uint64(len(c.MulConstraints)))
	_, _ = h.Write(buf[:])
	var out [32]byte
	h.Sum(out[:0])

	return out
}

// MulConstraintsSHA256 returns the exact SHA-256 fingerprint of (n_const, n_inout, mul_constraints)
// matching export_go_kats's outer_mc_sha256 KAT.
func (c *CompiledCS) MulConstraintsSHA256() [32]byte {
	h := sha256.New()
	var u64 [8]byte
	var u32 [4]byte
	binary.LittleEndian.PutUint64(u64[:], uint64(len(c.Constants)))
	_, _ = h.Write(u64[:])
	binary.LittleEndian.PutUint64(u64[:], uint64(c.NInOut)) //nolint:gosec // non-negative circuit dimension
	_, _ = h.Write(u64[:])
	for _, mc := range c.MulConstraints {
		for _, op := range [3][]WitnessIndex{mc.A, mc.B, mc.C} {
			binary.LittleEndian.PutUint32(u32[:], uint32(len(op))) //nolint:gosec // bounded by circuit operand size
			_, _ = h.Write(u32[:])
			for _, w := range op {
				_, _ = h.Write([]byte{uint8(w.Seg)})
				binary.LittleEndian.PutUint32(u32[:], w.Index)
				_, _ = h.Write(u32[:])
			}
		}
	}
	var out [32]byte
	h.Sum(out[:0])

	return out
}

// --- Symbolic Builder + Wire Elimination ---

type symOperand []inner.Wire

func cmpWire(a, b inner.Wire) int {
	if a.Kind != b.Kind {
		if a.Kind < b.Kind {
			return -1
		}

		return 1
	}
	if a.ID < b.ID {
		return -1
	}
	if a.ID > b.ID {
		return 1
	}

	return 0
}

func makeOperand(wires ...inner.Wire) symOperand {
	if len(wires) == 0 {
		return nil
	}
	cp := append([]inner.Wire(nil), wires...)
	slices.SortFunc(cp, cmpWire)
	// Cancel duplicates mod 2.
	out := cp[:0]
	for i := 0; i < len(cp); {
		j := i + 1
		for j < len(cp) && cp[j] == cp[i] {
			j++
		}
		if (j-i)&1 == 1 {
			out = append(out, cp[i])
		}
		i = j
	}

	return out
}

// mergeOperands computes sorted symmetric difference (a XOR b), returning (merged, added, removed)
// where added/removed are relative to a.
func mergeOperands(a, b symOperand) (merged, added, removed []inner.Wire) {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		c := cmpWire(a[i], b[j])
		if c < 0 {
			merged = append(merged, a[i])
			i++
		} else if c > 0 {
			merged = append(merged, b[j])
			added = append(added, b[j])
			j++
		} else {
			removed = append(removed, a[i])
			i++
			j++
		}
	}
	for ; i < len(a); i++ {
		merged = append(merged, a[i])
	}
	for ; j < len(b); j++ {
		merged = append(merged, b[j])
		added = append(added, b[j])
	}

	return merged, added, removed
}

type symMulConstraint struct {
	a, b, c symOperand
}

// BuilderChannel implements inner.Channel to symbolically construct C_0^out, matching
// crates/spartan-verifier/src/wrapper/builder_channel.rs + spartan-frontend/src/circuit_builder.rs.
type BuilderChannel struct {
	constMap   map[field.B128]uint32
	constants  []field.B128
	nInOut     uint32
	nDerived   uint32
	nPrecommit uint32
	nPrivate   uint32

	zeroConstraints []symOperand
	mulConstraints  []symMulConstraint

	ringSwitchStep3Base  uint32
	ringSwitchStep3Count int
}

// NoteRingSwitchStep3Start records the derived wire base index at entry to ContractRingSwitch Step 3.
func (b *BuilderChannel) NoteRingSwitchStep3Start() {
	b.ringSwitchStep3Base = b.nDerived
	b.ringSwitchStep3Count++
}

// NewBuilderChannel creates an empty symbolic C_0^out builder.
func NewBuilderChannel() *BuilderChannel {
	return &BuilderChannel{
		constMap: make(map[field.B128]uint32, 256),
	}
}

func (b *BuilderChannel) internConst(v field.B128) inner.Wire {
	if id, ok := b.constMap[v]; ok {
		return inner.Wire{Kind: inner.WireConstant, ID: id}
	}
	id := uint32(len(b.constants)) //nolint:gosec // bounded by circuit constant count
	b.constants = append(b.constants, v)
	b.constMap[v] = id

	return inner.Wire{Kind: inner.WireConstant, ID: id}
}

func (b *BuilderChannel) allocInOut() inner.SymElem {
	id := b.nInOut
	b.nInOut++

	return inner.WireElem(inner.Wire{Kind: inner.WireInOut, ID: id})
}

func (b *BuilderChannel) allocDerived() inner.SymElem {
	id := b.nDerived
	b.nDerived++

	return inner.WireElem(inner.Wire{Kind: inner.WireDerived, ID: id})
}

func (b *BuilderChannel) allocPrecommit() inner.SymElem {
	id := b.nPrecommit
	b.nPrecommit++

	return inner.WireElem(inner.Wire{Kind: inner.WirePrecommit, ID: id})
}

func (b *BuilderChannel) allocPrivate() inner.Wire {
	id := b.nPrivate
	b.nPrivate++

	return inner.Wire{Kind: inner.WirePrivate, ID: id}
}

func (b *BuilderChannel) toWire(e inner.SymElem) inner.Wire {
	if e.IsWire {
		return e.Wire
	}

	return b.internConst(e.Val)
}

// Add matches CircuitElem::add (does NOT short-circuit wire + Constant(0)).
func (b *BuilderChannel) Add(a, c inner.SymElem) inner.SymElem {
	if !a.IsWire && !c.IsWire {
		return inner.ConstElem(a.Val.Add(c.Val))
	}
	wa := b.toWire(a)
	wc := b.toWire(c)
	if wa.Kind.IsPublic() && wc.Kind.IsPublic() {
		return b.allocDerived()
	}
	out := b.allocPrivate()
	b.zeroConstraints = append(b.zeroConstraints, makeOperand(wa, wc, out))

	return inner.WireElem(out)
}

// Mul matches CircuitElem::mul (short-circuits Constant(0)*x and x*Constant(0), NOT Constant(1)*x).
func (b *BuilderChannel) Mul(a, c inner.SymElem) inner.SymElem {
	if !a.IsWire && !c.IsWire {
		return inner.ConstElem(a.Val.Mul(c.Val))
	}
	if (!a.IsWire && a.Val.IsZero()) || (!c.IsWire && c.Val.IsZero()) {
		return inner.ConstElem(field.Zero)
	}
	wa := b.toWire(a)
	wc := b.toWire(c)
	if wa.Kind.IsPublic() && wc.Kind.IsPublic() {
		return b.allocDerived()
	}
	out := b.allocPrivate()
	b.mulConstraints = append(b.mulConstraints, symMulConstraint{
		a: makeOperand(wa),
		b: makeOperand(wc),
		c: makeOperand(out),
	})

	return inner.WireElem(out)
}

// Square matches CircuitElem::square (calls builder.mul(x, x)).
func (b *BuilderChannel) Square(a inner.SymElem) inner.SymElem {
	if !a.IsWire {
		return inner.ConstElem(a.Val.Square())
	}

	return b.Mul(a, a)
}

// RecvOracle is a symbolic no-op on BuilderChannel (oracle schedule is derived separately).
func (b *BuilderChannel) RecvOracle(_ int, _ bool) (int, error) { return 0, nil }

// RecvOne allocates one public inout ciphertext wire and one precommit OTP key wire, returning inout - key.
func (b *BuilderChannel) RecvOne() (inner.SymElem, error) {
	inout := b.allocInOut()
	key := b.allocPrecommit()

	return b.Add(inout, key), nil
}

// RecvMany calls RecvOne n times and returns the resulting symbolic elements.
func (b *BuilderChannel) RecvMany(n int) ([]inner.SymElem, error) {
	out := make([]inner.SymElem, n)
	for i := range n {
		v, err := b.RecvOne()
		if err != nil {
			return nil, err
		}
		out[i] = v
	}

	return out, nil
}

// RecvPublicClaim allocates one unencrypted public inout wire.
func (b *BuilderChannel) RecvPublicClaim() (inner.SymElem, error) {
	return b.allocInOut(), nil
}

// Sample allocates one public inout wire representing a Fiat-Shamir challenge.
func (b *BuilderChannel) Sample() inner.SymElem {
	return b.allocInOut()
}

// SampleMany allocates n public inout challenge wires.
func (b *BuilderChannel) SampleMany(n int) []inner.SymElem {
	out := make([]inner.SymElem, n)
	for i := range n {
		out[i] = b.allocInOut()
	}

	return out
}

// AssertZero constrains v to equal zero in C_0^out.
func (b *BuilderChannel) AssertZero(v inner.SymElem) error {
	if !v.IsWire {
		if !v.Val.IsZero() {
			return errors.New("binius64/spartan: builder assert_zero on non-zero constant")
		}

		return nil
	}
	b.zeroConstraints = append(b.zeroConstraints, makeOperand(v.Wire))

	return nil
}

// VerifyOracleRelation allocates an OTP-encrypted claim wire and asserts claim == decrypted_claim.
func (b *BuilderChannel) VerifyOracleRelation(_ int, _ inner.TransparentEval, claim inner.SymElem) error {
	decrypted, err := b.RecvOne()
	if err != nil {
		return err
	}

	return b.AssertZero(b.Add(claim, decrypted))
}

// PublicValue is unsupported during symbolic C_0^out construction.
func (b *BuilderChannel) PublicValue(_ inner.SymElem) (field.B128, error) {
	return field.Zero, errors.New("binius64/spartan: PublicValue called on symbolic BuilderChannel")
}

// --- Wire Elimination + Finalize + Blinding/Padding ---

type useSiteKind uint8

const (
	useAdd  useSiteKind = 0
	useMulA useSiteKind = 1
	useMulB useSiteKind = 2
	useMulC useSiteKind = 3
)

type useSite struct {
	kind  useSiteKind
	index int
}

func swapRemoveUse(uses *[]useSite, target useSite) {
	s := *uses
	for i, u := range s {
		if u == target {
			s[i] = s[len(s)-1]
			*uses = s[:len(s)-1]

			return
		}
	}
}

// Compile runs wire elimination (CostModel{16, 2, 1}), finalization, blinding (n_dummy=2),
// and power-of-2 padding to produce CompiledCS matching spartan-frontend + spartan-verifier.
func (b *BuilderChannel) Compile() *CompiledCS {
	nPriv := int(b.nPrivate)
	pruned := make([]bool, nPriv)
	uses := make([][]useSite, nPriv)

	for idx, op := range b.zeroConstraints {
		for _, w := range op {
			if w.Kind == inner.WirePrivate {
				uses[w.ID] = append(uses[w.ID], useSite{kind: useAdd, index: idx})
			}
		}
	}
	for idx, mc := range b.mulConstraints {
		for _, w := range mc.a {
			if w.Kind == inner.WirePrivate {
				uses[w.ID] = append(uses[w.ID], useSite{kind: useMulA, index: idx})
			}
		}
		for _, w := range mc.b {
			if w.Kind == inner.WirePrivate {
				uses[w.ID] = append(uses[w.ID], useSite{kind: useMulB, index: idx})
			}
		}
		for _, w := range mc.c {
			if w.Kind == inner.WirePrivate {
				uses[w.ID] = append(uses[w.ID], useSite{kind: useMulC, index: idx})
			}
		}
	}

	// Single linear wire-elimination pass (CostModel{wire: 16, mul: 2, ref: 1}).
	for cIdx := range b.zeroConstraints {
		op := b.zeroConstraints[cIdx]
		if len(op) == 0 {
			continue
		}
		bestID := -1
		bestUses := 0
		for _, w := range op {
			if w.Kind == inner.WirePrivate && !pruned[w.ID] {
				nu := len(uses[w.ID])
				if bestID == -1 || nu < bestUses {
					bestID = int(w.ID)
					bestUses = nu
				}
			}
		}
		if bestID == -1 {
			continue
		}
		decrement := 16 + 2 + len(op)
		increment := bestUses * (len(op) - 1)
		if decrement <= increment {
			continue
		}

		// Eliminate bestID using zeroConstraints[cIdx].
		b.zeroConstraints[cIdx] = nil
		thisSite := useSite{kind: useAdd, index: cIdx}
		for _, w := range op {
			if w.Kind == inner.WirePrivate && !pruned[w.ID] {
				swapRemoveUse(&uses[w.ID], thisSite)
			}
		}
		pruned[bestID] = true
		wireUses := uses[bestID]
		uses[bestID] = nil

		for _, site := range wireUses {
			var dst *symOperand
			switch site.kind {
			case useAdd:
				dst = &b.zeroConstraints[site.index]
			case useMulA:
				dst = &b.mulConstraints[site.index].a
			case useMulB:
				dst = &b.mulConstraints[site.index].b
			case useMulC:
				dst = &b.mulConstraints[site.index].c
			}
			merged, added, removed := mergeOperands(*dst, op)
			*dst = merged
			for _, w := range added {
				if w.Kind == inner.WirePrivate && !pruned[w.ID] {
					uses[w.ID] = append(uses[w.ID], site)
				}
			}
			for _, w := range removed {
				if w.Kind == inner.WirePrivate && !pruned[w.ID] {
					swapRemoveUse(&uses[w.ID], site)
				}
			}
		}
	}

	// Finalize: ensure One is in constants, convert surviving zeroConstraints to mulConstraints.
	oneWire := b.internConst(field.One)
	zeroConstID, hasZeroConst := b.constMap[field.Zero]

	for _, op := range b.zeroConstraints {
		if len(op) > 0 {
			b.mulConstraints = append(b.mulConstraints, symMulConstraint{
				a: op,
				b: makeOperand(oneWire),
				c: nil,
			})
		}
	}

	// Track which Derived wires appear in any surviving mul constraint.
	derivedAlive := make([]bool, b.nDerived)
	markOp := func(op symOperand) {
		for _, w := range op {
			if w.Kind == inner.WireDerived {
				derivedAlive[w.ID] = true
			}
		}
	}
	for _, mc := range b.mulConstraints {
		markOp(mc.a)
		markOp(mc.b)
		markOp(mc.c)
	}

	nConst := len(b.constants)
	nInOut := int(b.nInOut)
	derivedToPub := make([]int, b.nDerived)
	nextPub := nConst + nInOut
	for i, alive := range derivedAlive {
		if alive {
			derivedToPub[i] = nextPub
			nextPub++
		} else {
			derivedToPub[i] = -1
		}
	}
	logPub := log2Ceil(nextPub)
	nPublic := 1 << uint(logPub)

	privToIdx := make([]int, nPriv)
	nPrivAlive := 0
	for i := range nPriv {
		if !pruned[i] {
			privToIdx[i] = nPrivAlive
			nPrivAlive++
		} else {
			privToIdx[i] = -1
		}
	}

	mapOp := func(op symOperand) []WitnessIndex {
		out := make([]WitnessIndex, 0, len(op))
		for _, w := range op {
			if w.Kind == inner.WireConstant && hasZeroConst && w.ID == zeroConstID {
				continue
			}
			switch w.Kind {
			case inner.WireConstant:
				out = append(out, WitnessIndex{Seg: SegPublic, Index: w.ID})
			case inner.WireInOut:
				out = append(out, WitnessIndex{Seg: SegPublic, Index: uint32(nConst) + w.ID}) //nolint:gosec // bounded by circuit size
			case inner.WireDerived:
				out = append(out, WitnessIndex{Seg: SegPublic, Index: uint32(derivedToPub[w.ID])}) //nolint:gosec // bounded by circuit size
			case inner.WirePrecommit:
				out = append(out, WitnessIndex{Seg: SegPrecommit, Index: w.ID})
			case inner.WirePrivate:
				out = append(out, WitnessIndex{Seg: SegPrivate, Index: uint32(privToIdx[w.ID])}) //nolint:gosec // bounded by circuit size
			}
		}

		return out
	}

	compiledMuls := make([]MulConstraint, 0, len(b.mulConstraints)+4)
	for _, mc := range b.mulConstraints {
		compiledMuls = append(compiledMuls, MulConstraint{
			A: mapOp(mc.a),
			B: mapOp(mc.b),
			C: mapOp(mc.c),
		})
	}

	// BlindingInfo::default(): n_dummy_constraints = 2 for Precommit and 2 for Private.
	nPrecommit := int(b.nPrecommit)
	for i := range 2 {
		base := uint32(nPrecommit + 3*i) //nolint:gosec // bounded by circuit size
		compiledMuls = append(compiledMuls, MulConstraint{
			A: []WitnessIndex{{Seg: SegPrecommit, Index: base}},
			B: []WitnessIndex{{Seg: SegPrecommit, Index: base + 1}},
			C: []WitnessIndex{{Seg: SegPrecommit, Index: base + 2}},
		})
	}
	precommitLen := nPrecommit + 6

	for i := range 2 {
		base := uint32(nPrivAlive + 3*i)
		compiledMuls = append(compiledMuls, MulConstraint{
			A: []WitnessIndex{{Seg: SegPrivate, Index: base}},
			B: []WitnessIndex{{Seg: SegPrivate, Index: base + 1}},
			C: []WitnessIndex{{Seg: SegPrivate, Index: base + 2}},
		})
	}
	privateLen := nPrivAlive + 6

	// Pad mul_constraints to next power of 2 with one * one = one.
	logMul := log2Ceil(len(compiledMuls))
	targetMuls := 1 << uint(logMul)
	oneIdx := WitnessIndex{Seg: SegPublic, Index: oneWire.ID}
	padMC := MulConstraint{A: []WitnessIndex{oneIdx}, B: []WitnessIndex{oneIdx}, C: []WitnessIndex{oneIdx}}
	for len(compiledMuls) < targetMuls {
		compiledMuls = append(compiledMuls, padMC)
	}

	// mask_buffer_dimensions(logMul, 2): mD = 2, mN = max(log2Ceil(logMul), log2Ceil(2*logMul+1)-2).
	mD := 2
	mN := log2Ceil(logMul)
	if alt := log2Ceil(2*logMul+1) - mD; alt > mN {
		mN = alt
	}

	return &CompiledCS{
		Constants:      b.constants,
		NInOut:         nInOut,
		NPublic:        nPublic,
		LogPublic:      logPub,
		PrecommitLen:   precommitLen,
		PrivateLen:     privateLen,
		MulConstraints: compiledMuls,
		LogMul:         logMul,
		MaskMD:         mD,
		MaskMN:         mN,
		NConst:         nConst,
		NPrecommit:     nPrecommit,
		DerivedToPub:   derivedToPub,
		PrivToIdx:      privToIdx,
	}
}

func log2Ceil(n int) int {
	if n <= 1 {
		return 0
	}

	return bits.Len(uint(n - 1))
}
