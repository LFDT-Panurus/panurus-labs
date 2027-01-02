// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package cs implements Binius64+1's IMUL=0, BMUL=0 binary-word ConstraintSystem (v10 wire format)
// and ZKVerifier v2 header serialization/deserialization.
package cs

import (
	"encoding/binary"
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

const (
	// SerializationVersion matches binius_core::ConstraintSystem::SERIALIZATION_VERSION.
	SerializationVersion uint32 = 10
	// ZKVerifierVersion matches binius_verifier::zk_config::ZKVerifier VERSION = 2.
	ZKVerifierVersion uint32 = 2

	// MaxValuesPerSegment caps declared segment sizes to guard against OOM on untrusted input.
	MaxValuesPerSegment = 1 << 24
	// MaxConstraints caps constraint slice allocations on untrusted input.
	MaxConstraints = 1 << 22
	// MaxOperandTerms caps terms per operand on untrusted input.
	MaxOperandTerms = 1 << 16
	// MaxVKBytes caps total VK payload size.
	MaxVKBytes = 8 << 20
)

// ValueSegment identifies which segment of a ValueVec a ValueIndex references.
type ValueSegment uint8

const (
	SegmentConstant ValueSegment = 0
	SegmentInOut    ValueSegment = 1
	SegmentPrivate  ValueSegment = 2
	SegmentScratch  ValueSegment = 3
)

// ValueIndex packs a 2-bit ValueSegment (top bits) and a 30-bit index (low bits).
type ValueIndex uint32

// Segment returns the ValueSegment tag.
func (v ValueIndex) Segment() ValueSegment {
	return ValueSegment(v >> 30)
}

// Index returns the 30-bit index within Segment().
func (v ValueIndex) Index() uint32 {
	return uint32(v) & ((1 << 30) - 1)
}

// ShiftVariant identifies one of the 8 Binius64 word-shift operations.
type ShiftVariant uint8

const (
	ShiftSll    ShiftVariant = 0
	ShiftSlr    ShiftVariant = 1
	ShiftSar    ShiftVariant = 2
	ShiftRotr   ShiftVariant = 3
	ShiftSll32  ShiftVariant = 4
	ShiftSrl32  ShiftVariant = 5
	ShiftSra32  ShiftVariant = 6
	ShiftRotr32 ShiftVariant = 7
)

// MaxAmount returns the exclusive upper bound on shift amount for this variant (32 or 64).
func (v ShiftVariant) MaxAmount() uint8 {
	if v >= ShiftSll32 {
		return 32
	}

	return 64
}

// Shift represents one shift operation (variant, amount).
type Shift struct {
	Variant ShiftVariant
	Amount  uint8
}

// ShiftedValueIndex references a ValueIndex with an inner and outer shift applied in sequence.
type ShiftedValueIndex struct {
	ValueIndex ValueIndex
	Inner      Shift
	Outer      Shift
}

// Operand is an XOR-sum of ShiftedValueIndex terms.
type Operand []ShiftedValueIndex

// ZeroConstraint enforces VAL = 0.
type ZeroConstraint struct {
	Val Operand
}

// AndConstraint enforces A & B = C.
type AndConstraint struct {
	A Operand
	B Operand
	C Operand
}

// ConstraintSystem represents a Binius64 IMUL=0, BMUL=0 binary-word constraint system.
type ConstraintSystem struct {
	Constants       []uint64
	NInOut          int
	NPrivate        int
	ZeroConstraints []ZeroConstraint
	AndConstraints  []AndConstraint
}

// NConst returns the number of circuit constants.
func (cs *ConstraintSystem) NConst() int { return len(cs.Constants) }

// OffsetInOut returns the starting word offset of the InOut segment within the public words slice.
func (cs *ConstraintSystem) OffsetInOut() int {
	return len(cs.Constants)
}

// LogPublicWords returns ceil(log2(len(Constants) + NInOut)) for InoutSegment::Public.
func (cs *ConstraintSystem) LogPublicWords() int {
	return log2Ceil(len(cs.Constants) + cs.NInOut)
}

// LogWitnessWords returns ceil(log2(NPrivate)) for InoutSegment::Public.
func (cs *ConstraintSystem) LogWitnessWords() int {
	return log2Ceil(cs.NPrivate)
}

// LogSegmentWords returns max(LogPublicWords(), LogWitnessWords()).
func (cs *ConstraintSystem) LogSegmentWords() int {
	p := cs.LogPublicWords()
	w := cs.LogWitnessWords()
	if p > w {
		return p
	}

	return w
}

// LogAndConstraints returns ceil(log2(len(AndConstraints))).
func (cs *ConstraintSystem) LogAndConstraints() int {
	return log2Ceil(len(cs.AndConstraints))
}

// LogZeroConstraints returns ceil(log2(len(ZeroConstraints))).
func (cs *ConstraintSystem) LogZeroConstraints() int {
	return log2Ceil(len(cs.ZeroConstraints))
}

func log2Ceil(n int) int {
	if n <= 1 {
		return 0
	}

	return bits.Len(uint(n - 1))
}

type byteReader struct {
	buf []byte
	pos int
}

func (r *byteReader) rem() int { return len(r.buf) - r.pos }

func (r *byteReader) readU8() (uint8, error) {
	if r.rem() < 1 {
		return 0, errors.New("binius64/cs: unexpected EOF reading u8")
	}
	v := r.buf[r.pos]
	r.pos++

	return v, nil
}

func (r *byteReader) readU32() (uint32, error) {
	if r.rem() < 4 {
		return 0, errors.New("binius64/cs: unexpected EOF reading u32")
	}
	v := binary.LittleEndian.Uint32(r.buf[r.pos : r.pos+4])
	r.pos += 4

	return v, nil
}

func (r *byteReader) readU64() (uint64, error) {
	if r.rem() < 8 {
		return 0, errors.New("binius64/cs: unexpected EOF reading u64")
	}
	v := binary.LittleEndian.Uint64(r.buf[r.pos : r.pos+8])
	r.pos += 8

	return v, nil
}

func (r *byteReader) readShift() (Shift, error) {
	vByte, err := r.readU8()
	if err != nil {
		return Shift{}, err
	}
	if vByte > uint8(ShiftRotr32) {
		return Shift{}, errors.Errorf("binius64/cs: invalid ShiftVariant %d", vByte)
	}
	amtU32, err := r.readU32()
	if err != nil {
		return Shift{}, err
	}
	variant := ShiftVariant(vByte)
	if amtU32 >= uint32(variant.MaxAmount()) {
		return Shift{}, errors.Errorf("binius64/cs: shift amount %d out of range for variant %d", amtU32, vByte)
	}

	return Shift{Variant: variant, Amount: uint8(amtU32)}, nil //nolint:gosec // validated < variant.MaxAmount() <= 64
}

func (r *byteReader) readOperand(nConst, nInOut, nPrivate uint32) (Operand, error) {
	nU32, err := r.readU32()
	if err != nil {
		return nil, err
	}
	// Each ShiftedValueIndex is 14 bytes on the wire (u32 + u8 + u32 + u8 + u32).
	if int(nU32) > MaxOperandTerms || int(nU32)*14 > r.rem() {
		return nil, errors.Errorf("binius64/cs: operand length %d exceeds limit or remaining bytes", nU32)
	}
	op := make(Operand, int(nU32))
	for i := range op {
		viRaw, err := r.readU32()
		if err != nil {
			return nil, err
		}
		vi := ValueIndex(viRaw)
		switch vi.Segment() {
		case SegmentConstant:
			if vi.Index() >= nConst {
				return nil, errors.Errorf("binius64/cs: constant ValueIndex %d out of range [0, %d)", vi.Index(), nConst)
			}
		case SegmentInOut:
			if vi.Index() >= nInOut {
				return nil, errors.Errorf("binius64/cs: inout ValueIndex %d out of range [0, %d)", vi.Index(), nInOut)
			}
		case SegmentPrivate:
			if vi.Index() >= nPrivate {
				return nil, errors.Errorf("binius64/cs: private ValueIndex %d out of range [0, %d)", vi.Index(), nPrivate)
			}
		default:
			return nil, errors.Errorf("binius64/cs: scratch ValueIndex not allowed in constraints")
		}
		inner, err := r.readShift()
		if err != nil {
			return nil, err
		}
		outer, err := r.readShift()
		if err != nil {
			return nil, err
		}
		op[i] = ShiftedValueIndex{
			ValueIndex: vi,
			Inner:      inner,
			Outer:      outer,
		}
	}

	return op, nil
}

// UnmarshalConstraintSystem decodes a v10 ConstraintSystem from data, returning the system and
// number of bytes consumed. Rejects non-empty IMUL or BMUL constraint sets.
func UnmarshalConstraintSystem(data []byte) (*ConstraintSystem, int, error) {
	if len(data) > MaxVKBytes {
		return nil, 0, errors.Errorf("binius64/cs: input length %d exceeds MaxVKBytes %d", len(data), MaxVKBytes)
	}
	r := byteReader{buf: data}
	ver, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	if ver != SerializationVersion {
		return nil, 0, errors.Errorf("binius64/cs: unsupported ConstraintSystem version %d (want %d)", ver, SerializationVersion)
	}

	nConstU32, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	if int(nConstU32) > MaxValuesPerSegment || int(nConstU32)*8 > r.rem() {
		return nil, 0, errors.Errorf("binius64/cs: constants length %d out of bounds", nConstU32)
	}
	constants := make([]uint64, int(nConstU32))
	for i := range constants {
		w, err := r.readU64()
		if err != nil {
			return nil, 0, err
		}
		constants[i] = w
	}

	nInOutU32, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	nPrivateU32, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	if int(nInOutU32) > MaxValuesPerSegment || int(nPrivateU32) > MaxValuesPerSegment {
		return nil, 0, errors.Errorf("binius64/cs: segment size out of bounds (inout=%d private=%d)", nInOutU32, nPrivateU32)
	}

	nZeroU32, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	// Each ZeroConstraint has at least 4 bytes (1 operand length u32).
	if int(nZeroU32) > MaxConstraints || int(nZeroU32)*4 > r.rem() {
		return nil, 0, errors.Errorf("binius64/cs: zero_constraints length %d out of bounds", nZeroU32)
	}
	zeros := make([]ZeroConstraint, int(nZeroU32))
	for i := range zeros {
		op, err := r.readOperand(nConstU32, nInOutU32, nPrivateU32)
		if err != nil {
			return nil, 0, err
		}
		zeros[i] = ZeroConstraint{Val: op}
	}

	nAndU32, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	// Each AndConstraint has at least 12 bytes (3 operand lengths u32).
	if int(nAndU32) > MaxConstraints || int(nAndU32)*12 > r.rem() {
		return nil, 0, errors.Errorf("binius64/cs: and_constraints length %d out of bounds", nAndU32)
	}
	ands := make([]AndConstraint, int(nAndU32))
	for i := range ands {
		a, err := r.readOperand(nConstU32, nInOutU32, nPrivateU32)
		if err != nil {
			return nil, 0, err
		}
		b, err := r.readOperand(nConstU32, nInOutU32, nPrivateU32)
		if err != nil {
			return nil, 0, err
		}
		c, err := r.readOperand(nConstU32, nInOutU32, nPrivateU32)
		if err != nil {
			return nil, 0, err
		}
		ands[i] = AndConstraint{A: a, B: b, C: c}
	}

	nImulU32, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	if nImulU32 != 0 {
		return nil, 0, errors.Errorf("binius64/cs: IMUL constraints unsupported (got %d)", nImulU32)
	}
	nBmulU32, err := r.readU32()
	if err != nil {
		return nil, 0, err
	}
	if nBmulU32 != 0 {
		return nil, 0, errors.Errorf("binius64/cs: BMUL constraints unsupported (got %d)", nBmulU32)
	}

	out := &ConstraintSystem{
		Constants:       constants,
		NInOut:          int(nInOutU32),
		NPrivate:        int(nPrivateU32),
		ZeroConstraints: zeros,
		AndConstraints:  ands,
	}
	if out.LogSegmentWords() < 1 {
		return nil, 0, errors.New("binius64/cs: constraint system must have at least 2 words in public or private segment")
	}
	logC := max(out.LogAndConstraints(), out.LogZeroConstraints())
	if 22+out.LogSegmentWords()+logC > 64 {
		return nil, 0, errors.Errorf("binius64/cs: wiring address width %d exceeds 64 bits", 22+out.LogSegmentWords()+logC)
	}

	return out, r.pos, nil
}

// MarshalBytes serializes cs in exact v10 wire format (binius_utils encodes usize as u32 LE).
func (cs *ConstraintSystem) MarshalBytes() []byte {
	var out []byte
	out = binary.LittleEndian.AppendUint32(out, SerializationVersion)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(cs.Constants))) //nolint:gosec // bounded by circuit size
	for _, w := range cs.Constants {
		out = binary.LittleEndian.AppendUint64(out, w)
	}
	out = binary.LittleEndian.AppendUint32(out, uint32(cs.NInOut))   //nolint:gosec // bounded by circuit size
	out = binary.LittleEndian.AppendUint32(out, uint32(cs.NPrivate)) //nolint:gosec // bounded by circuit size

	appendOp := func(op Operand) {
		out = binary.LittleEndian.AppendUint32(out, uint32(len(op))) //nolint:gosec // bounded by circuit size
		for _, term := range op {
			out = binary.LittleEndian.AppendUint32(out, uint32(term.ValueIndex))
			out = append(out, uint8(term.Inner.Variant))
			out = binary.LittleEndian.AppendUint32(out, uint32(term.Inner.Amount))
			out = append(out, uint8(term.Outer.Variant))
			out = binary.LittleEndian.AppendUint32(out, uint32(term.Outer.Amount))
		}
	}

	out = binary.LittleEndian.AppendUint32(out, uint32(len(cs.ZeroConstraints))) //nolint:gosec // bounded by circuit size
	for _, z := range cs.ZeroConstraints {
		appendOp(z.Val)
	}
	out = binary.LittleEndian.AppendUint32(out, uint32(len(cs.AndConstraints))) //nolint:gosec // bounded by circuit size
	for _, a := range cs.AndConstraints {
		appendOp(a.A)
		appendOp(a.B)
		appendOp(a.C)
	}
	// Empty IMUL and BMUL constraint vectors.
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = binary.LittleEndian.AppendUint32(out, 0)

	return out
}

// ZKVerifierHeader holds the deserialized ZKVerifier v2 payload.
type ZKVerifierHeader struct {
	CS           *ConstraintSystem
	CSBytes      []byte
	LogInvRate   int
	SecurityBits int
}

// UnmarshalZKVerifierV2 decodes a serialized ZKVerifier v2 blob with strict bounds checking.
func UnmarshalZKVerifierV2(data []byte) (*ZKVerifierHeader, error) {
	if len(data) < 12 || len(data) > MaxVKBytes {
		return nil, errors.Errorf("binius64/cs: invalid ZKVerifier v2 size %d", len(data))
	}
	ver := binary.LittleEndian.Uint32(data[0:4])
	if ver != ZKVerifierVersion {
		return nil, errors.Errorf("binius64/cs: unsupported ZKVerifier version %d (want %d)", ver, ZKVerifierVersion)
	}
	sys, consumed, err := UnmarshalConstraintSystem(data[4:])
	if err != nil {
		return nil, err
	}
	off := 4 + consumed
	if len(data)-off != 8 {
		return nil, errors.Errorf("binius64/cs: expected 8 trailing param bytes in ZKVerifier v2, got %d", len(data)-off)
	}
	logInvRate := binary.LittleEndian.Uint32(data[off : off+4])
	secBits := binary.LittleEndian.Uint32(data[off+4 : off+8])
	if logInvRate < 1 || logInvRate > 8 {
		return nil, errors.Errorf("binius64/cs: log_inv_rate %d out of range [1, 8]", logInvRate)
	}
	if secBits < 80 || secBits > 256 {
		return nil, errors.Errorf("binius64/cs: security_bits %d out of range [80, 256]", secBits)
	}

	return &ZKVerifierHeader{
		CS:           sys,
		CSBytes:      data[4:off],
		LogInvRate:   int(logInvRate),
		SecurityBits: int(secBits),
	}, nil
}

// MarshalZKVerifierV2 encodes a ConstraintSystem and FRI parameters in ZKVerifier v2 wire format.
func MarshalZKVerifierV2(sys *ConstraintSystem, logInvRate, securityBits int) []byte {
	csBytes := sys.MarshalBytes()
	out := make([]byte, 0, 12+len(csBytes))
	out = binary.LittleEndian.AppendUint32(out, ZKVerifierVersion)
	out = append(out, csBytes...)
	out = binary.LittleEndian.AppendUint32(out, uint32(logInvRate))   //nolint:gosec // logInvRate in [1, 3]
	out = binary.LittleEndian.AppendUint32(out, uint32(securityBits)) //nolint:gosec // securityBits >= 0

	return out
}
