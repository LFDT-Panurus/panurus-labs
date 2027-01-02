// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package action implements the Binius64+1 ZKAT-SNARK ActionCircuit (Corollary-56 SHA-256 note &
// type commitments, exact 128-bit unsigned value conservation with PublicValueDelta, output
// non-zero checks, MaxBits range checks, and ActionHash binding) plus a bounded ArityCache.
package action

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/bits"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/spartan"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

const (
	// NoteCommitmentPreimageLen is 97 bytes (2 SHA-256 blocks, strictly outside L_Π per Cor. 56).
	NoteCommitmentPreimageLen = 97
	// TypeCommitmentPreimageLen is 65 bytes (2 SHA-256 blocks, strictly outside L_Π per Cor. 56).
	TypeCommitmentPreimageLen = 65

	// DefaultLogInvRate is the production FRI inverse rate (2^3 = 8 => rate 1/8).
	DefaultLogInvRate = 3
	// DefaultSecurityBits is the production FRI query-phase security target (128 bits => q = 155).
	DefaultSecurityBits = 128
)

// NoteCommitmentBytes computes the Corollary-56 97-byte SHA-256 note commitment:
//
//	SHA256((value + Δ_NC) [32B BE] || tokenType [32B] || rand [32B] || 0x11 [1B])
//
// where Δ_NC = 2^251 + 2 * 2^64 (bit 251 = 0x08000000 in word 0; bit 65 = 0x00000002 in word 5).
func NoteCommitmentBytes(value uint64, tokenType, randBytes [32]byte) [32]byte {
	var buf [NoteCommitmentPreimageLen]byte
	buf[0] = 0x08  // 2^251
	buf[23] = 0x02 // 2 * 2^64 (byte 23 = LSB of word 5)
	binary.BigEndian.PutUint64(buf[24:32], value)
	copy(buf[32:64], tokenType[:])
	copy(buf[64:96], randBytes[:])
	buf[96] = 0x11
	sum := sha256.Sum256(buf[:])
	clear(buf[:])

	return sum
}

// TypeCommitmentBytes computes the Corollary-56 65-byte SHA-256 type commitment:
//
//	SHA256(tokenType [32B] || typeRand [32B] || 0x12 [1B])
func TypeCommitmentBytes(tokenType, typeRand [32]byte) [32]byte {
	var buf [TypeCommitmentPreimageLen]byte
	copy(buf[0:32], tokenType[:])
	copy(buf[32:64], typeRand[:])
	buf[64] = 0x12
	sum := sha256.Sum256(buf[:])
	clear(buf[:])

	return sum
}

// AssertCorollary56Safe verifies that lenBytes is strictly outside Binius64+1's forbidden set
// L_Π = {0, 33, 63} ∪ {16 * 2^a : a >= 0} ∪ {32 + 16 * 2^a : a >= 0} ∪ {n >= 40 : n ≡ 8 (mod 16)}
// (ePrint 2026/3591 Cor. 56, extended for 32-byte salted Merkle leaves and 63-byte leaf-salt KDF).
func AssertCorollary56Safe(lenBytes int) error {
	isPow2 := func(x int) bool { return x > 0 && (x&(x-1)) == 0 }
	isPow2_16 := lenBytes >= 16 && lenBytes%16 == 0 && isPow2(lenBytes/16)
	isSaltedLeaf := lenBytes >= 48 && (lenBytes-32)%16 == 0 && isPow2((lenBytes-32)/16)
	isTranscriptLen := lenBytes >= 40 && lenBytes%16 == 8
	if lenBytes <= 0 || lenBytes == 33 || lenBytes == 63 || isPow2_16 || isSaltedLeaf || isTranscriptLen {
		return errors.Errorf("binius64/action: Corollary 56 violation: preimage length %d lies in L_Π", lenBytes)
	}

	return nil
}

// PublicInputs holds the public statement of a Binius64+1 ZKAT-SNARK action proof.
type PublicInputs struct {
	CommitmentsIn    [][32]byte
	CommitmentsOut   [][32]byte
	TypeCommitment   [32]byte
	PublicValueDelta uint64
	ActionHash       [32]byte
}

// Witness holds the secret inputs of a Binius64+1 ZKAT-SNARK action proof.
type Witness struct {
	InValues  []uint64
	InRand    [][32]byte
	OutValues []uint64
	OutRand   [][32]byte
	TokenType [32]byte
	TypeRand  [32]byte
}

// Wipe zeroes all secret witness material in w.
func (w *Witness) Wipe() {
	clear(w.InValues)
	clear(w.InRand)
	clear(w.OutValues)
	clear(w.OutRand)
	clear(w.TokenType[:])
	clear(w.TypeRand[:])
}

// Circuit holds a compiled ActionCircuit for a fixed (SnarkIn, Out, MaxBits) arity.
type Circuit struct {
	SnarkIn int
	Out     int
	MaxBits int
	Inner   *cs.Circuit

	// Private wires
	inValues  []cs.Wire
	inRand    [][8]cs.Wire
	outValues []cs.Wire
	outRand   [][8]cs.Wire
	tokenType [8]cs.Wire
	typeRand  [8]cs.Wire

	// Public wires
	cmIn       [][8]cs.Wire
	cmOut      [][8]cs.Wire
	tc         [8]cs.Wire
	pubDelta   cs.Wire
	actionHash [4]cs.Wire
}

// BuildCircuit constructs the Binius64+1 ActionCircuit for (snarkIn, out, maxBits).
// Requires snarkIn >= 0, out >= 1, and 1 <= maxBits <= 64.
func BuildCircuit(snarkIn, out, maxBits int) (*Circuit, error) {
	if snarkIn < 0 || out < 1 {
		return nil, errors.Errorf("binius64/action: invalid arity (snarkIn=%d, out=%d)", snarkIn, out)
	}
	if maxBits < 1 || maxBits > 64 {
		return nil, errors.Errorf("binius64/action: maxBits %d out of range [1, 64]", maxBits)
	}
	if err := AssertCorollary56Safe(NoteCommitmentPreimageLen); err != nil {
		return nil, err
	}
	if err := AssertCorollary56Safe(TypeCommitmentPreimageLen); err != nil {
		return nil, err
	}

	b := cs.NewBuilder()
	ac := &Circuit{
		SnarkIn:   snarkIn,
		Out:       out,
		MaxBits:   maxBits,
		inValues:  make([]cs.Wire, snarkIn),
		inRand:    make([][8]cs.Wire, snarkIn),
		outValues: make([]cs.Wire, out),
		outRand:   make([][8]cs.Wire, out),
		cmIn:      make([][8]cs.Wire, snarkIn),
		cmOut:     make([][8]cs.Wire, out),
	}

	// Private witness wires.
	for i := range snarkIn {
		ac.inValues[i] = b.AddWitness()
		for k := range 8 {
			ac.inRand[i][k] = b.AddWitness()
			b.AssertHi32Zero(ac.inRand[i][k])
		}
	}
	for j := range out {
		ac.outValues[j] = b.AddWitness()
		for k := range 8 {
			ac.outRand[j][k] = b.AddWitness()
			b.AssertHi32Zero(ac.outRand[j][k])
		}
	}
	for k := range 8 {
		ac.tokenType[k] = b.AddWitness()
		b.AssertHi32Zero(ac.tokenType[k])
	}
	for k := range 8 {
		ac.typeRand[k] = b.AddWitness()
		b.AssertHi32Zero(ac.typeRand[k])
	}

	// Public input wires.
	for i := range snarkIn {
		for k := range 8 {
			ac.cmIn[i][k] = b.AddInOut()
		}
	}
	for j := range out {
		for k := range 8 {
			ac.cmOut[j][k] = b.AddInOut()
		}
	}
	for k := range 8 {
		ac.tc[k] = b.AddInOut()
	}
	ac.pubDelta = b.AddInOut()
	for k := range 4 {
		ac.actionHash[k] = b.AddInOut()
	}

	deltaW0 := b.AddConstant(0x08000000) // 2^251 in word 0
	deltaW5 := b.AddConstant(0x00000002) // 2 * 2^64 in word 5
	tagNote := b.AddConstant(0x11000000) // trailing 1B domain tag (byte 96)
	tagType := b.AddConstant(0x12000000) // trailing 1B domain tag (byte 64)

	buildNoteWords := func(v cs.Wire, r *[8]cs.Wire) []cs.Wire {
		vHi := b.Shr(v, 32)
		vLo := b.BAnd(v, b.Mask32)
		words := make([]cs.Wire, 0, 25)
		words = append(words, deltaW0, b.Zero, b.Zero, b.Zero, b.Zero, deltaW5, vHi, vLo)
		words = append(words, ac.tokenType[:]...)
		words = append(words, r[:]...)
		words = append(words, tagNote)

		return words
	}

	// 1. Input note commitments + range checks + 128-bit sum.
	sumInLo, sumInHi := b.Zero, b.Zero
	for i := range snarkIn {
		b.AssertRangeBits(ac.inValues[i], maxBits)
		dig := b.SHA256Fixed(buildNoteWords(ac.inValues[i], &ac.inRand[i]), NoteCommitmentPreimageLen)
		for k := range 8 {
			b.AssertEq(dig[k], ac.cmIn[i][k])
		}
		sumInLo, sumInHi = b.AddU64ToU128(sumInLo, sumInHi, ac.inValues[i])
	}
	b.AssertRangeBits(ac.pubDelta, maxBits)
	sumInLo, sumInHi = b.AddU64ToU128(sumInLo, sumInHi, ac.pubDelta)

	// 2. Output note commitments + non-zero check + range checks + 128-bit sum.
	sumOutLo, sumOutHi := b.Zero, b.Zero
	for j := range out {
		b.AssertRangeBits(ac.outValues[j], maxBits)
		b.AssertNonZero(ac.outValues[j])
		dig := b.SHA256Fixed(buildNoteWords(ac.outValues[j], &ac.outRand[j]), NoteCommitmentPreimageLen)
		for k := range 8 {
			b.AssertEq(dig[k], ac.cmOut[j][k])
		}
		sumOutLo, sumOutHi = b.AddU64ToU128(sumOutLo, sumOutHi, ac.outValues[j])
	}

	// 3. Exact 128-bit unsigned value conservation.
	b.AssertEq(sumInLo, sumOutLo)
	b.AssertEq(sumInHi, sumOutHi)

	// 4. Shared TokenType commitment.
	typeWords := make([]cs.Wire, 0, 17)
	typeWords = append(typeWords, ac.tokenType[:]...)
	typeWords = append(typeWords, ac.typeRand[:]...)
	typeWords = append(typeWords, tagType)
	tcDig := b.SHA256Fixed(typeWords, TypeCommitmentPreimageLen)
	for k := range 8 {
		b.AssertEq(tcDig[k], ac.tc[k])
	}

	ac.Inner = b.Build()

	return ac, nil
}

// PackPublicInputs converts PublicInputs into the flat uint64 slice expected by ZKVerifier.Verify.
func (c *Circuit) PackPublicInputs(pub *PublicInputs) ([]uint64, error) {
	if pub == nil {
		return nil, errors.New("binius64/action: nil PublicInputs")
	}
	if len(pub.CommitmentsIn) != c.SnarkIn {
		return nil, errors.Errorf("binius64/action: expected %d input commitments, got %d", c.SnarkIn, len(pub.CommitmentsIn))
	}
	if len(pub.CommitmentsOut) != c.Out {
		return nil, errors.Errorf("binius64/action: expected %d output commitments, got %d", c.Out, len(pub.CommitmentsOut))
	}
	if c.MaxBits < 64 && bits.Len64(pub.PublicValueDelta) > c.MaxBits {
		return nil, errors.Errorf("binius64/action: PublicValueDelta exceeds %d-bit bound", c.MaxBits)
	}
	words := make([]uint64, 0, c.Inner.CS.NInOut)
	appendDigest := func(d [32]byte) {
		for k := range 8 {
			words = append(words, uint64(binary.BigEndian.Uint32(d[4*k:4*k+4])))
		}
	}
	for i := range c.SnarkIn {
		appendDigest(pub.CommitmentsIn[i])
	}
	for j := range c.Out {
		appendDigest(pub.CommitmentsOut[j])
	}
	appendDigest(pub.TypeCommitment)
	words = append(words, pub.PublicValueDelta)
	for k := range 4 {
		words = append(words, binary.LittleEndian.Uint64(pub.ActionHash[8*k:8*k+8]))
	}

	return words, nil
}

// FillWitness populates a WitnessFiller from (pub, wit) and evaluates all derived private wires.
func (c *Circuit) FillWitness(pub *PublicInputs, wit *Witness) (*cs.WitnessFiller, error) {
	if pub == nil || wit == nil {
		return nil, errors.New("binius64/action: nil PublicInputs or Witness")
	}
	if len(wit.InValues) != c.SnarkIn || len(wit.InRand) != c.SnarkIn {
		return nil, errors.Errorf("binius64/action: input witness length mismatch (want %d)", c.SnarkIn)
	}
	if len(wit.OutValues) != c.Out || len(wit.OutRand) != c.Out {
		return nil, errors.Errorf("binius64/action: output witness length mismatch (want %d)", c.Out)
	}
	pubWords, err := c.PackPublicInputs(pub)
	if err != nil {
		return nil, err
	}

	wf := c.Inner.NewWitnessFiller()
	copy(wf.InOut, pubWords)

	setBytes8 := func(wires *[8]cs.Wire, b [32]byte) {
		for k := range 8 {
			wf.Set(wires[k], uint64(binary.BigEndian.Uint32(b[4*k:4*k+4])))
		}
	}
	for i := range c.SnarkIn {
		wf.Set(c.inValues[i], wit.InValues[i])
		setBytes8(&c.inRand[i], wit.InRand[i])
	}
	for j := range c.Out {
		wf.Set(c.outValues[j], wit.OutValues[j])
		setBytes8(&c.outRand[j], wit.OutRand[j])
	}
	setBytes8(&c.tokenType, wit.TokenType)
	setBytes8(&c.typeRand, wit.TypeRand)

	if err := wf.Populate(); err != nil {
		wf.Wipe()

		return nil, err
	}

	return wf, nil
}

// Bundle holds a compiled ActionCircuit together with its precomputed ZKVerifier and ZKProver.
type Bundle struct {
	Circuit  *Circuit
	Verifier *spartan.ZKVerifier
	Prover   *spartan.ZKProver
}

// NewBundle builds a complete (Circuit, ZKVerifier, ZKProver) bundle for the given parameters.
func NewBundle(snarkIn, out, maxBits, logInvRate, securityBits int) (*Bundle, error) {
	ac, err := BuildCircuit(snarkIn, out, maxBits)
	if err != nil {
		return nil, err
	}
	v, err := spartan.Setup(ac.Inner.CS, nil, logInvRate, securityBits)
	if err != nil {
		return nil, err
	}

	return &Bundle{
		Circuit:  ac,
		Verifier: v,
		Prover:   spartan.NewProver(v),
	}, nil
}

// Prove generates a Binius64+1 ZK proof for (pub, wit), wiping all private witness buffers before returning.
func (b *Bundle) Prove(pub *PublicInputs, wit *Witness, rng io.Reader) ([]byte, error) {
	wf, err := b.Circuit.FillWitness(pub, wit)
	if err != nil {
		return nil, err
	}
	defer wf.Wipe()

	return b.Prover.Prove(wf.InOut, wf.Private, rng)
}

// Verify checks a Binius64+1 ZK proof against pub.
func (b *Bundle) Verify(pub *PublicInputs, proof []byte) error {
	pubWords, err := b.Circuit.PackPublicInputs(pub)
	if err != nil {
		return err
	}

	return b.Verifier.Verify(pubWords, proof)
}
