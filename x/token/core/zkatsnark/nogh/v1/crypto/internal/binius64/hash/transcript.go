// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package hash

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// ProverTranscript is a single flat-tape Fiat-Shamir prover transcript matching Rust FiatShamirBuf.
type ProverTranscript struct {
	buf        []byte
	challenger *StreamHasherChallenger
}

// NewProverTranscript creates an empty ProverTranscript backed by StreamHasherChallenger.
func NewProverTranscript() *ProverTranscript {
	return &ProverTranscript{
		challenger: NewStreamHasherChallenger(),
	}
}

// NewProverTranscriptWithCap creates a ProverTranscript with its proof tape pre-sized to
// capBytes to avoid repeated slice doubling during proving.
func NewProverTranscriptWithCap(capBytes int) *ProverTranscript {
	var buf []byte
	if capBytes > 0 {
		buf = make([]byte, 0, capBytes)
	}

	return &ProverTranscript{
		buf:        buf,
		challenger: NewStreamHasherChallenger(),
	}
}

// Observe absorbs bytes into the challenger without writing them to the proof tape.
func (t *ProverTranscript) Observe(p []byte) {
	t.challenger.Observe(p)
}

// WriteMessage appends p to the proof tape AND observes it into the challenger.
func (t *ProverTranscript) WriteMessage(p []byte) {
	t.buf = append(t.buf, p...)
	t.challenger.Observe(p)
}

// WriteMessageB128 writes a B128 element to the proof tape AND observes it.
func (t *ProverTranscript) WriteMessageB128(v field.B128) {
	var raw [16]byte
	v.PutBytes(raw[:])
	t.WriteMessage(raw[:])
}

// WriteDecommitment appends p to the proof tape WITHOUT observing it into the challenger.
func (t *ProverTranscript) WriteDecommitment(p []byte) {
	t.buf = append(t.buf, p...)
}

// WriteDecommitmentB128 writes a B128 element to the proof tape WITHOUT observing it.
func (t *ProverTranscript) WriteDecommitmentB128(v field.B128) {
	var raw [16]byte
	v.PutBytes(raw[:])
	t.buf = append(t.buf, raw[:]...)
}

// SampleB128 draws a B128 challenge from the challenger.
func (t *ProverTranscript) SampleB128() field.B128 {
	return t.challenger.SampleB128()
}

// SampleBits draws a bits-wide challenge from the challenger.
func (t *ProverTranscript) SampleBits(bits int) uint64 {
	return t.challenger.SampleBits(bits)
}

// Finalize returns the serialized proof bytes.
func (t *ProverTranscript) Finalize() []byte {
	return t.buf
}

// VerifierTranscript is a single flat-tape Fiat-Shamir verifier transcript matching Rust FiatShamirBuf.
type VerifierTranscript struct {
	buf        []byte
	pos        int
	challenger *StreamHasherChallenger
}

// NewVerifierTranscript creates a VerifierTranscript reading from proofBytes.
func NewVerifierTranscript(proofBytes []byte) *VerifierTranscript {
	return &VerifierTranscript{
		buf:        proofBytes,
		pos:        0,
		challenger: NewStreamHasherChallenger(),
	}
}

// Remaining returns the number of unread bytes left in the proof tape.
func (t *VerifierTranscript) Remaining() int {
	return len(t.buf) - t.pos
}

// Observe absorbs bytes into the challenger without reading from the proof tape.
func (t *VerifierTranscript) Observe(p []byte) {
	t.challenger.Observe(p)
}

// ReadMessage reads len(dst) bytes from the proof tape AND observes them into the challenger.
func (t *VerifierTranscript) ReadMessage(dst []byte) error {
	if len(dst) > len(t.buf)-t.pos {
		return errors.Errorf("binius64/hash: transcript message truncated: need %d bytes, have %d", len(dst), len(t.buf)-t.pos)
	}
	copy(dst, t.buf[t.pos:t.pos+len(dst)])
	t.pos += len(dst)
	t.challenger.Observe(dst)

	return nil
}

// ReadMessageB128 reads one B128 element from the proof tape AND observes it.
func (t *VerifierTranscript) ReadMessageB128() (field.B128, error) {
	var raw [16]byte
	if err := t.ReadMessage(raw[:]); err != nil {
		return field.Zero, err
	}

	return field.UnmarshalBytes(raw[:])
}

// ReadMessageB128Slice reads n B128 elements from the proof tape AND observes them.
func (t *VerifierTranscript) ReadMessageB128Slice(dst []field.B128) error {
	need := len(dst) * 16
	if need > len(t.buf)-t.pos {
		return errors.Errorf("binius64/hash: transcript message slice truncated: need %d bytes, have %d", need, len(t.buf)-t.pos)
	}
	chunk := t.buf[t.pos : t.pos+need]
	t.pos += need
	t.challenger.Observe(chunk)
	for i := range dst {
		v, err := field.UnmarshalBytes(chunk[16*i : 16*(i+1)])
		if err != nil {
			return err
		}
		dst[i] = v
	}

	return nil
}

// ReadDecommitment reads len(dst) bytes from the proof tape WITHOUT observing them.
func (t *VerifierTranscript) ReadDecommitment(dst []byte) error {
	if len(dst) > len(t.buf)-t.pos {
		return errors.Errorf("binius64/hash: transcript decommitment truncated: need %d bytes, have %d", len(dst), len(t.buf)-t.pos)
	}
	copy(dst, t.buf[t.pos:t.pos+len(dst)])
	t.pos += len(dst)

	return nil
}

// ReadDecommitmentB128Slice reads n B128 elements from the proof tape WITHOUT observing them.
func (t *VerifierTranscript) ReadDecommitmentB128Slice(dst []field.B128) error {
	need := len(dst) * 16
	if need > len(t.buf)-t.pos {
		return errors.Errorf("binius64/hash: transcript decommitment slice truncated: need %d bytes, have %d", need, len(t.buf)-t.pos)
	}
	chunk := t.buf[t.pos : t.pos+need]
	t.pos += need
	for i := range dst {
		v, err := field.UnmarshalBytes(chunk[16*i : 16*(i+1)])
		if err != nil {
			return err
		}
		dst[i] = v
	}

	return nil
}

// SampleB128 draws a B128 challenge from the challenger.
func (t *VerifierTranscript) SampleB128() field.B128 {
	return t.challenger.SampleB128()
}

// SampleBits draws a bits-wide challenge from the challenger.
func (t *VerifierTranscript) SampleBits(bits int) uint64 {
	return t.challenger.SampleBits(bits)
}

// Finalize verifies that every byte of the proof tape was consumed (rejects trailing advice).
func (t *VerifierTranscript) Finalize() error {
	if t.pos != len(t.buf) {
		return errors.Errorf("binius64/hash: transcript has %d unconsumed trailing bytes", len(t.buf)-t.pos)
	}

	return nil
}
