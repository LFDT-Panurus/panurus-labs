/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package transcript implements a domain-separated SHA-256 Fiat-Shamir
// transcript for Goldilocks F_{p^4} HyperPlonk + WHIR. Every challenge is
// sampled uniformly in the full 256-bit extension field F_{p^4} (e4.E4) —
// never in the 64-bit base field F_p.
package transcript

import (
	"crypto/sha256"
	"encoding/binary"
	"math/big"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/internal/fastsha256"
)

// Transcript maintains a chained 32-byte Fiat-Shamir state.
type Transcript struct {
	state [sha256.Size]byte
}

// New initializes a Transcript with domain separator tag.
func New(tag string) *Transcript {
	var t Transcript
	t.state = fastsha256.Sum256([]byte("goldilocks-hyperplonk-whir/v1/" + tag))

	return &t
}

// Append absorbs a labeled byte slice into the transcript state.
func (t *Transcript) Append(label string, data []byte) {
	// state' = SHA-256(state || u32(len(label)) || label || u64(len(data)) || data)
	hdr := make([]byte, 0, sha256.Size+4+len(label)+8)
	hdr = append(hdr, t.state[:]...)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(len(label))) //nolint:gosec // short ASCII label
	hdr = append(hdr, label...)
	hdr = binary.BigEndian.AppendUint64(hdr, uint64(len(data)))
	t.state = fastsha256.Sum256Two(hdr, data)
}

// AppendBase absorbs a slice of base-field elements in canonical 8B BE form
// in a single batched SHA-256 call.
func (t *Transcript) AppendBase(label string, elems ...fr.Element) {
	buf := make([]byte, len(elems)*fr.Bytes)
	for i := range elems {
		b := elems[i].Bytes()
		copy(buf[i*fr.Bytes:(i+1)*fr.Bytes], b[:])
	}
	t.Append(label, buf)
}

// AppendE4 absorbs a slice of E4 extension-field elements in canonical 32B BE
// form in a single batched SHA-256 call.
func (t *Transcript) AppendE4(label string, elems ...e4.E4) {
	buf := make([]byte, len(elems)*e4.Bytes)
	for i := range elems {
		b := elems[i].Bytes()
		copy(buf[i*e4.Bytes:(i+1)*e4.Bytes], b[:])
	}
	t.Append(label, buf)
}

// Challenge derives a uniform 256-bit F_{p^4} challenge from the transcript.
// Each of the 4 base-field coordinates is reduced from a 128-bit uniform hash
// output modulo p (statistical distance < 2^-64 from uniform).
func (t *Transcript) Challenge(label string) e4.E4 {
	// Advance state and derive two 256-bit blocks (512 bits = 4 * 128 bits).
	in0 := make([]byte, 0, sha256.Size+4+len(label)+1)
	in0 = append(in0, t.state[:]...)
	in0 = binary.BigEndian.AppendUint32(in0, uint32(len(label))) //nolint:gosec // short label
	in0 = append(in0, label...)
	in0 = append(in0, 0x00)

	in1 := make([]byte, len(in0))
	copy(in1, in0)
	in1[len(in1)-1] = 0x01

	d0, d1 := fastsha256.Sum256Pair(in0, in1)
	t.state = d0

	var blocks [64]byte
	copy(blocks[0:32], d0[:])
	copy(blocks[32:64], d1[:])

	mod := fr.Modulus()
	var tmp big.Int
	var coords [e4.Degree]fr.Element
	for i := range e4.Degree {
		tmp.SetBytes(blocks[i*16 : (i+1)*16])
		tmp.Mod(&tmp, mod)
		coords[i].SetUint64(tmp.Uint64())
	}
	var out e4.E4
	out.SetCoords(coords)

	return out
}

// ChallengeBytes derives n pseudorandom bytes from the transcript (used for
// WHIR query index sampling).
func (t *Transcript) ChallengeBytes(label string, n int) []byte {
	out := make([]byte, 0, n)
	var ctr uint32
	for len(out) < n {
		in := make([]byte, 0, sha256.Size+4+len(label)+4)
		in = append(in, t.state[:]...)
		in = binary.BigEndian.AppendUint32(in, uint32(len(label))) //nolint:gosec // short label
		in = append(in, label...)
		in = binary.BigEndian.AppendUint32(in, ctr)
		d := fastsha256.Sum256(in)
		t.state = d
		need := min(sha256.Size, n-len(out))
		out = append(out, d[:need]...)
		ctr++
	}

	return out
}
