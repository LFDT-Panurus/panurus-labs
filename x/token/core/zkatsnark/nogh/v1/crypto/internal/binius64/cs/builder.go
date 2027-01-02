// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package cs

import (
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// Wire references a 64-bit word in a circuit being constructed by Builder.
type Wire ValueIndex

// MakeValueIndex packs a segment and 30-bit index into a ValueIndex.
func MakeValueIndex(seg ValueSegment, idx uint32) ValueIndex {
	return ValueIndex((uint32(seg) << 30) | (idx & ((1 << 30) - 1)))
}

// Term creates an unshifted ShiftedValueIndex for wire w.
func Term(w Wire) ShiftedValueIndex {
	return ShiftedValueIndex{
		ValueIndex: ValueIndex(w),
		Inner:      Shift{Variant: ShiftSll, Amount: 0},
		Outer:      Shift{Variant: ShiftSll, Amount: 0},
	}
}

// ShiftedTerm creates a ShiftedValueIndex with an inner shift applied to wire w.
func ShiftedTerm(w Wire, v ShiftVariant, amt uint8) ShiftedValueIndex {
	return ShiftedValueIndex{
		ValueIndex: ValueIndex(w),
		Inner:      Shift{Variant: v, Amount: amt},
		Outer:      Shift{Variant: ShiftSll, Amount: 0},
	}
}

type evalOpKind uint8

const (
	opXor evalOpKind = iota
	opAnd
	opAdd32Carry
	opAdd64Carry
	opShifted
	opCh
	opMaj
)

type evalOp struct {
	kind  evalOpKind
	dst   uint32 // private index
	a, b  ValueIndex
	c     ValueIndex // used for opCh, opMaj, or 3-input xor
	terms []ShiftedValueIndex
}

// Circuit holds a compiled IMUL=0, BMUL=0 ConstraintSystem together with its deterministic
// witness evaluation tape.
type Circuit struct {
	CS      *ConstraintSystem
	evalOps []evalOp
	Zero    Wire
	AllOnes Wire
	Mask32  Wire
}

// Builder constructs an IMUL=0, BMUL=0 Binius64+1 ConstraintSystem and witness evaluation tape.
type Builder struct {
	constMap map[uint64]uint32
	consts   []uint64
	nInOut   uint32
	nPrivate uint32

	zeroConstraints []ZeroConstraint
	andConstraints  []AndConstraint
	evalOps         []evalOp

	Zero    Wire
	AllOnes Wire
	Mask32  Wire
}

// NewBuilder creates a Builder pre-seeded with constants 0, ^uint64(0), and 0xffffffff.
func NewBuilder() *Builder {
	b := &Builder{
		constMap: make(map[uint64]uint32, 128),
	}
	b.Zero = b.AddConstant(0)
	b.AllOnes = b.AddConstant(^uint64(0))
	b.Mask32 = b.AddConstant(0xffffffff)

	return b
}

// AddConstant interns a 64-bit constant word and returns its Wire.
func (b *Builder) AddConstant(v uint64) Wire {
	if id, ok := b.constMap[v]; ok {
		return Wire(MakeValueIndex(SegmentConstant, id))
	}
	id := uint32(len(b.consts)) //nolint:gosec // bounded by circuit constant count
	b.consts = append(b.consts, v)
	b.constMap[v] = id

	return Wire(MakeValueIndex(SegmentConstant, id))
}

// AddInOut allocates a public input word wire.
func (b *Builder) AddInOut() Wire {
	id := b.nInOut
	b.nInOut++

	return Wire(MakeValueIndex(SegmentInOut, id))
}

// AddWitness allocates a caller-supplied private witness word wire.
func (b *Builder) AddWitness() Wire {
	id := b.nPrivate
	b.nPrivate++

	return Wire(MakeValueIndex(SegmentPrivate, id))
}

func (b *Builder) allocDerived() (Wire, uint32) {
	id := b.nPrivate
	b.nPrivate++

	return Wire(MakeValueIndex(SegmentPrivate, id)), id
}

// AssertZero constrains the XOR-sum of operand terms to equal 0.
func (b *Builder) AssertZero(op Operand) {
	b.zeroConstraints = append(b.zeroConstraints, ZeroConstraint{Val: op})
}

// AssertEq constrains wire x == wire y.
func (b *Builder) AssertEq(x, y Wire) {
	if x == y {
		return
	}
	b.AssertZero(Operand{Term(x), Term(y)})
}

// AssertAnd constrains A & B = C.
func (b *Builder) AssertAnd(a, c, dst Operand) {
	b.andConstraints = append(b.andConstraints, AndConstraint{A: a, B: c, C: dst})
}

// BXor computes x ^ y into a new derived wire.
func (b *Builder) BXor(x, y Wire) Wire {
	w, id := b.allocDerived()
	b.AssertZero(Operand{Term(x), Term(y), Term(w)})
	b.evalOps = append(b.evalOps, evalOp{
		kind: opXor,
		dst:  id,
		a:    ValueIndex(x),
		b:    ValueIndex(y),
	})

	return w
}

// BXorTerms computes the XOR-sum of arbitrary shifted terms into a new derived wire.
func (b *Builder) BXorTerms(terms ...ShiftedValueIndex) Wire {
	w, id := b.allocDerived()
	op := make(Operand, 0, len(terms)+1)
	op = append(op, terms...)
	op = append(op, Term(w))
	b.AssertZero(op)
	b.evalOps = append(b.evalOps, evalOp{
		kind:  opShifted,
		dst:   id,
		terms: append([]ShiftedValueIndex(nil), terms...),
	})

	return w
}

// BAnd computes x & y into a new derived wire.
func (b *Builder) BAnd(x, y Wire) Wire {
	w, id := b.allocDerived()
	b.AssertAnd(Operand{Term(x)}, Operand{Term(y)}, Operand{Term(w)})
	b.evalOps = append(b.evalOps, evalOp{
		kind: opAnd,
		dst:  id,
		a:    ValueIndex(x),
		b:    ValueIndex(y),
	})

	return w
}

// ShiftWire computes Shift{v, amt}.Apply(x) into a new derived wire.
func (b *Builder) ShiftWire(x Wire, v ShiftVariant, amt uint8) Wire {
	if amt == 0 && (v == ShiftSll || v == ShiftSlr || v == ShiftSar || v == ShiftRotr) {
		return x
	}
	w, id := b.allocDerived()
	st := ShiftedTerm(x, v, amt)
	b.AssertZero(Operand{st, Term(w)})
	b.evalOps = append(b.evalOps, evalOp{
		kind:  opShifted,
		dst:   id,
		terms: []ShiftedValueIndex{st},
	})

	return w
}

// Shl shifts x left by amt bits (logical 64-bit).
func (b *Builder) Shl(x Wire, amt uint8) Wire { return b.ShiftWire(x, ShiftSll, amt) }

// Shr shifts x right by amt bits (logical 64-bit).
func (b *Builder) Shr(x Wire, amt uint8) Wire { return b.ShiftWire(x, ShiftSlr, amt) }

// AssertHi32Zero constrains the upper 32 bits of wire x to be zero.
func (b *Builder) AssertHi32Zero(x Wire) {
	b.AssertZero(Operand{ShiftedTerm(x, ShiftSlr, 32)})
}

// AssertRangeBits constrains x < 2^maxBits (requiring 1 <= maxBits <= 64).
// For maxBits == 64 this is a no-op because wires are 64-bit unsigned words.
func (b *Builder) AssertRangeBits(x Wire, maxBits int) {
	if maxBits >= 64 {
		return
	}
	if maxBits <= 0 {
		b.AssertEq(x, b.Zero)

		return
	}
	b.AssertZero(Operand{ShiftedTerm(x, ShiftSlr, uint8(maxBits))})
}

// IAdd64 computes 64-bit unsigned addition (x + y) returning (sum, carryOutBit) where carryOutBit
// is in {0, 1} (bit 0). Uses 1 AndConstraint + 2 ZeroConstraints.
func (b *Builder) IAdd64(x, y Wire) (sum, carryOut Wire) {
	cout, coutID := b.allocDerived()
	// (x ^ (cout << 1)) & (y ^ (cout << 1)) = cout ^ (cout << 1)
	b.AssertAnd(
		Operand{Term(x), ShiftedTerm(cout, ShiftSll, 1)},
		Operand{Term(y), ShiftedTerm(cout, ShiftSll, 1)},
		Operand{Term(cout), ShiftedTerm(cout, ShiftSll, 1)},
	)
	b.evalOps = append(b.evalOps, evalOp{
		kind: opAdd64Carry,
		dst:  coutID,
		a:    ValueIndex(x),
		b:    ValueIndex(y),
	})
	sum = b.BXorTerms(Term(x), Term(y), ShiftedTerm(cout, ShiftSll, 1))
	carryOut = b.Shr(cout, 63)

	return sum, carryOut
}

// AddU64ToU128 adds a 64-bit unsigned wire v into a 128-bit accumulator (lo, hi).
func (b *Builder) AddU64ToU128(lo, hi, v Wire) (newLo, newHi Wire) {
	var carry Wire
	newLo, carry = b.IAdd64(lo, v)
	newHi, _ = b.IAdd64(hi, carry)

	return newLo, newHi
}

// AssertNonZero enforces x != 0 in uint64 via IAdd64(x, ^uint64(0)).carryOut == 1.
func (b *Builder) AssertNonZero(x Wire) {
	cout, coutID := b.allocDerived()
	b.AssertAnd(
		Operand{Term(x), ShiftedTerm(cout, ShiftSll, 1)},
		Operand{Term(b.AllOnes), ShiftedTerm(cout, ShiftSll, 1)},
		Operand{Term(cout), ShiftedTerm(cout, ShiftSll, 1)},
	)
	b.evalOps = append(b.evalOps, evalOp{
		kind: opAdd64Carry,
		dst:  coutID,
		a:    ValueIndex(x),
		b:    ValueIndex(b.AllOnes),
	})
	one := b.AddConstant(1)
	b.AssertZero(Operand{ShiftedTerm(cout, ShiftSlr, 63), Term(one)})
}

// IAdd32 computes (x + y) mod 2^32 for wires with hi32 == 0, returning sum with hi32 == 0.
// Uses 1 AndConstraint + 1 ZeroConstraint via SLL32 carry propagation!
func (b *Builder) IAdd32(x, y Wire) Wire {
	cout, coutID := b.allocDerived()
	// (x ^ SLL32(cout, 1)) & (y ^ SLL32(cout, 1)) = cout ^ SLL32(cout, 1)
	b.AssertAnd(
		Operand{Term(x), ShiftedTerm(cout, ShiftSll32, 1)},
		Operand{Term(y), ShiftedTerm(cout, ShiftSll32, 1)},
		Operand{Term(cout), ShiftedTerm(cout, ShiftSll32, 1)},
	)
	b.evalOps = append(b.evalOps, evalOp{
		kind: opAdd32Carry,
		dst:  coutID,
		a:    ValueIndex(x),
		b:    ValueIndex(y),
	})

	return b.BXorTerms(Term(x), Term(y), ShiftedTerm(cout, ShiftSll32, 1))
}

// ch32 computes SHA-256 Ch(e, f, g) = g ^ (e & (f ^ g)) in 1 AndConstraint.
func (b *Builder) ch32(e, f, g Wire) Wire {
	w, id := b.allocDerived()
	// e & (f ^ g) = w ^ g
	b.AssertAnd(
		Operand{Term(e)},
		Operand{Term(f), Term(g)},
		Operand{Term(w), Term(g)},
	)
	b.evalOps = append(b.evalOps, evalOp{
		kind: opCh,
		dst:  id,
		a:    ValueIndex(e),
		b:    ValueIndex(f),
		c:    ValueIndex(g),
	})

	return w
}

// maj32 computes SHA-256 Maj(a, b, c) = c ^ ((a ^ c) & (b ^ c)) in 1 AndConstraint.
func (b *Builder) maj32(a, bWire, c Wire) Wire {
	w, id := b.allocDerived()
	b.AssertAnd(
		Operand{Term(a), Term(c)},
		Operand{Term(bWire), Term(c)},
		Operand{Term(w), Term(c)},
	)
	b.evalOps = append(b.evalOps, evalOp{
		kind: opMaj,
		dst:  id,
		a:    ValueIndex(a),
		b:    ValueIndex(bWire),
		c:    ValueIndex(c),
	})

	return w
}

var sha256IV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

// SHA256Fixed computes the SHA-256 digest of a fixed-length message of lenBytes bytes packed into
// big-endian 32-bit words (stored in the low 32 bits of each wire, with hi32 == 0).
// If lenBytes % 4 != 0, the final input word must hold the remaining bytes in its MSBs (bits 31..8*(4-rem))
// with low bytes zeroed; SHA256Fixed appends the FIPS 180-4 0x80 delimiter, zero padding, and 64-bit
// big-endian bit-length automatically.
func (b *Builder) SHA256Fixed(msgWords []Wire, lenBytes int) [8]Wire {
	// Pad to 16-word (64-byte) blocks per FIPS 180-4.
	fullWords := lenBytes / 4
	rem := lenBytes % 4
	totalPadBytes := ((lenBytes + 1 + 8 + 63) / 64) * 64
	totalWords := totalPadBytes / 4

	padded := make([]Wire, totalWords)
	for i := range fullWords {
		padded[i] = msgWords[i]
	}
	if rem == 0 {
		padded[fullWords] = b.AddConstant(0x80000000)
		for i := fullWords + 1; i < totalWords-2; i++ {
			padded[i] = b.Zero
		}
	} else {
		delim := uint64(0x80) << uint(8*(3-rem))
		padded[fullWords] = b.BXor(msgWords[fullWords], b.AddConstant(delim))
		for i := fullWords + 1; i < totalWords-2; i++ {
			padded[i] = b.Zero
		}
	}
	bitLen := uint64(lenBytes) * 8 //nolint:gosec // lenBytes >= 0
	padded[totalWords-2] = b.AddConstant(bitLen >> 32)
	padded[totalWords-1] = b.AddConstant(bitLen & 0xffffffff)

	var state [8]Wire
	for i := range 8 {
		state[i] = b.AddConstant(uint64(sha256IV[i]))
	}
	var kWires [64]Wire
	for i := range 64 {
		kWires[i] = b.AddConstant(uint64(sha256K[i]))
	}

	nBlocks := totalWords / 16
	for blk := range nBlocks {
		var w [64]Wire
		copy(w[:16], padded[blk*16:(blk+1)*16])
		for i := 16; i < 64; i++ {
			s0 := b.BXorTerms(
				ShiftedTerm(w[i-15], ShiftRotr32, 7),
				ShiftedTerm(w[i-15], ShiftRotr32, 18),
				ShiftedTerm(w[i-15], ShiftSrl32, 3),
			)
			s1 := b.BXorTerms(
				ShiftedTerm(w[i-2], ShiftRotr32, 17),
				ShiftedTerm(w[i-2], ShiftRotr32, 19),
				ShiftedTerm(w[i-2], ShiftSrl32, 10),
			)
			t := b.IAdd32(w[i-16], s0)
			t = b.IAdd32(t, w[i-7])
			w[i] = b.IAdd32(t, s1)
		}

		a, bW, c, d, e, f, g, h := state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
		for i := range 64 {
			sig1 := b.BXorTerms(
				ShiftedTerm(e, ShiftRotr32, 6),
				ShiftedTerm(e, ShiftRotr32, 11),
				ShiftedTerm(e, ShiftRotr32, 25),
			)
			ch := b.ch32(e, f, g)
			t1 := b.IAdd32(h, sig1)
			t1 = b.IAdd32(t1, ch)
			t1 = b.IAdd32(t1, kWires[i])
			t1 = b.IAdd32(t1, w[i])

			sig0 := b.BXorTerms(
				ShiftedTerm(a, ShiftRotr32, 2),
				ShiftedTerm(a, ShiftRotr32, 13),
				ShiftedTerm(a, ShiftRotr32, 22),
			)
			maj := b.maj32(a, bW, c)
			t2 := b.IAdd32(sig0, maj)

			h = g
			g = f
			f = e
			e = b.IAdd32(d, t1)
			d = c
			c = bW
			bW = a
			a = b.IAdd32(t1, t2)
		}

		next := [8]Wire{a, bW, c, d, e, f, g, h}
		for i := range 8 {
			state[i] = b.IAdd32(state[i], next[i])
		}
	}

	return state
}

// Build finalizes the Builder into an immutable Circuit.
func (b *Builder) Build() *Circuit {
	// Ensure at least 2 private words so LogSegmentWords >= 1.
	for b.nPrivate < 2 {
		b.nPrivate++
	}
	sys := &ConstraintSystem{
		Constants:       append([]uint64(nil), b.consts...),
		NInOut:          int(b.nInOut),
		NPrivate:        int(b.nPrivate),
		ZeroConstraints: append([]ZeroConstraint(nil), b.zeroConstraints...),
		AndConstraints:  append([]AndConstraint(nil), b.andConstraints...),
	}

	return &Circuit{
		CS:      sys,
		evalOps: append([]evalOp(nil), b.evalOps...),
		Zero:    b.Zero,
		AllOnes: b.AllOnes,
		Mask32:  b.Mask32,
	}
}

// WitnessFiller holds public and private word buffers being populated for a Circuit.
type WitnessFiller struct {
	c       *Circuit
	InOut   []uint64
	Private []uint64
}

// NewWitnessFiller creates a zeroed WitnessFiller for c.
func (c *Circuit) NewWitnessFiller() *WitnessFiller {
	return &WitnessFiller{
		c:       c,
		InOut:   make([]uint64, c.CS.NInOut),
		Private: make([]uint64, c.CS.NPrivate),
	}
}

// Set assigns val to a Wire (SegmentInOut or SegmentPrivate).
func (wf *WitnessFiller) Set(w Wire, val uint64) {
	vi := ValueIndex(w)
	switch vi.Segment() {
	case SegmentInOut:
		wf.InOut[vi.Index()] = val
	case SegmentPrivate:
		wf.Private[vi.Index()] = val
	default:
		panic("binius64/cs: cannot Set constant wire")
	}
}

func (wf *WitnessFiller) get(vi ValueIndex) uint64 {
	switch vi.Segment() {
	case SegmentConstant:
		return wf.c.CS.Constants[vi.Index()]
	case SegmentInOut:
		return wf.InOut[vi.Index()]
	case SegmentPrivate:
		return wf.Private[vi.Index()]
	default:
		return 0
	}
}

// Populate evaluates all derived private wires in topological order.
func (wf *WitnessFiller) Populate() error {
	for _, op := range wf.c.evalOps {
		switch op.kind {
		case opXor:
			wf.Private[op.dst] = wf.get(op.a) ^ wf.get(op.b)
		case opAnd:
			wf.Private[op.dst] = wf.get(op.a) & wf.get(op.b)
		case opShifted:
			var acc uint64
			for _, t := range op.terms {
				w := wf.get(t.ValueIndex)
				acc ^= t.Outer.Apply(t.Inner.Apply(w))
			}
			wf.Private[op.dst] = acc
		case opCh:
			e, f, g := wf.get(op.a), wf.get(op.b), wf.get(op.c)
			wf.Private[op.dst] = g ^ (e & (f ^ g))
		case opMaj:
			a, b, c := wf.get(op.a), wf.get(op.b), wf.get(op.c)
			wf.Private[op.dst] = c ^ ((a ^ c) & (b ^ c))
		case opAdd32Carry:
			a := uint32(wf.get(op.a)) //nolint:gosec // intentional low-32-bit truncation
			b := uint32(wf.get(op.b)) //nolint:gosec // intentional low-32-bit truncation
			sum32 := a + b
			// cout[i] = maj(a[i], b[i], cin[i]); cin = a ^ b ^ sum32 (shifted right by 1? No: cin[i] = a[i]^b[i]^sum[i], so cout[i] = maj(a[i],b[i],cin[i])).
			cin := a ^ b ^ sum32
			cout := (a & b) | ((a ^ b) & cin)
			wf.Private[op.dst] = uint64(cout)
		case opAdd64Carry:
			a := wf.get(op.a)
			b := wf.get(op.b)
			sum64, _ := bits.Add64(a, b, 0)
			cin := a ^ b ^ sum64
			cout := (a & b) | ((a ^ b) & cin)
			wf.Private[op.dst] = cout
		default:
			return errors.Errorf("binius64/cs: unknown evalOp kind %d", op.kind)
		}
	}

	return nil
}

// Wipe zeroes all private witness words in the filler.
func (wf *WitnessFiller) Wipe() {
	clear(wf.Private)
}
