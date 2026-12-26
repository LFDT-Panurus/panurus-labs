/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	"crypto/rand"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/proto"

	snarknote "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/protos-go/v1/note"
	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

func optionalHashFunc(hashFunc []string) (string, error) {
	if len(hashFunc) == 0 || hashFunc[0] == "" {
		return params.DefaultCommitmentScheme, nil
	}
	if len(hashFunc) > 1 {
		return "", errors.Errorf("note: expected at most one hash function, got %d", len(hashFunc))
	}

	return hashFunc[0], nil
}

// DefaultRandomnessLength is 64 bytes (512 bits), providing at least 256 bits
// of entropy and negligible modular reduction bias (< 2^-256) across all
// supported 254/255-bit elliptic curves.
const DefaultRandomnessLength = 64

// Note is the complete private description of a token, everything needed
// to spend it. It is never published on-chain in cleartext.
//
// Note stores only what must persist for the token's entire lifetime:
// Randomness is the exact value that must be resupplied to open the token's
// commitment whenever it is spent, however far in the future that is.
//
// It deliberately does not store any value-commitment randomness (RCV),
// that is generated fresh every time the token is used in a proof, by the
// WitnessBuilder, and has no relationship to anything stored here.
//
// Randomness is stored as raw bytes to avoid locking Note to a single
// curve's field element type. It is reduced into the appropriate curve's
// scalar field at usage sites.
type Note struct {
	Value      uint64
	TokenType  string
	Randomness []byte
	Issuer     []byte
}

// FieldElementFromBytes converts raw randomness or element bytes into the
// canonical 32-byte encoding of an element of curve's scalar field. Canonical
// 32-byte inputs are returned unchanged; longer byte sequences (e.g. 48 or 64
// bytes wide randomness) and non-canonical 32-byte sequences are reduced
// modulo the field order, ensuring uniform sampling across any curve.
func FieldElementFromBytes(b []byte, curve ecc.ID) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("note: empty bytes for field element")
	}
	if curve == ecc.UNKNOWN {
		s, err := snarkhash.For(curve, params.CommitmentPoseidon2)
		if err != nil {
			return nil, errors.Wrapf(err, "note: field element conversion failed")
		}

		return s.FieldElement(b), nil
	}
	s, err := poseidon2.ForCurve(curve)
	if err != nil {
		return nil, errors.Wrapf(err, "note: field element conversion failed")
	}

	return s.FieldElement(b), nil
}

// EncodeTokenTypeBytes maps a token type string to the canonical 32-byte
// encoding of an element of curve's scalar field.
func EncodeTokenTypeBytes(tokenType string, curve ecc.ID) ([]byte, error) {
	if curve == ecc.UNKNOWN {
		s, err := snarkhash.For(curve, params.CommitmentPoseidon2)
		if err != nil {
			return nil, errors.Wrapf(err, "note: token type encoding failed")
		}

		return s.EncodeTokenType(tokenType), nil
	}
	s, err := poseidon2.ForCurve(curve)
	if err != nil {
		return nil, errors.Wrapf(err, "note: token type encoding failed")
	}

	return s.EncodeTokenType(tokenType), nil
}

// SampleRandomness generates cryptographically secure uniform random bytes.
// If byteLen is omitted or non-positive, it defaults to DefaultRandomnessLength (64 bytes).
func SampleRandomness(byteLen ...int) ([]byte, error) {
	n := DefaultRandomnessLength
	if len(byteLen) > 0 && byteLen[0] > 0 {
		n = byteLen[0]
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, errors.Wrapf(err, "note: randomness sampling failed")
	}

	return b, nil
}

// SampleFieldRandomness samples a uniform random element of curve's scalar
// field and returns its canonical 32-byte encoding.
func SampleFieldRandomness(curve ecc.ID) ([]byte, error) {
	if curve == ecc.UNKNOWN {
		s, err := snarkhash.For(curve, params.CommitmentPoseidon2)
		if err != nil {
			return nil, errors.Wrapf(err, "note: randomness generation failed")
		}

		return s.RandomFieldElement()
	}
	s, err := poseidon2.ForCurve(curve)
	if err != nil {
		return nil, errors.Wrapf(err, "note: randomness generation failed")
	}

	return s.RandomFieldElement()
}

// NewRandomNote constructs a Note for a newly created token whose commitment
// randomness is a uniform element of curve's scalar field. The curve is
// mandatory so the randomness is always valid for the curve the note is
// committed under.
func NewRandomNote(value uint64, tokenType string, curve ecc.ID) (*Note, error) {
	rBytes, err := SampleFieldRandomness(curve)
	if err != nil {
		return nil, err
	}

	return &Note{Value: value, TokenType: tokenType, Randomness: rBytes, Issuer: nil}, nil
}

// ComputeTypeCommitment computes a hiding commitment to the token type using
// the selected hash function (defaulting to poseidon2 when hashFunc is omitted
// or empty). All inputs and outputs in a single action share the same
// typeRandomness, so they produce the same TypeCommitment, letting the
// validator confirm type homogeneity without learning the plaintext type.
func ComputeTypeCommitment(tokenType string, typeRandomness []byte, curve ecc.ID, hashFunc ...string) ([]byte, error) {
	hf, err := optionalHashFunc(hashFunc)
	if err != nil {
		return nil, err
	}
	s, err := snarkhash.For(curve, hf)
	if err != nil {
		return nil, errors.Wrapf(err, "note: type commitment computation failed")
	}
	if len(typeRandomness) == 0 {
		return nil, errors.New("note: invalid type randomness bytes: empty")
	}
	tc, err := s.TypeCommitment(tokenType, typeRandomness)
	if err != nil {
		return nil, errors.Wrapf(err, "note: type commitment computation failed")
	}

	return tc, nil
}

// Commitment computes the note commitment for (Value, TokenType, Randomness)
// using the selected hash function (defaulting to poseidon2 when hashFunc is
// omitted or empty) and returns the result as raw bytes.
//
// This must match circuit.ActionCircuit.Define exactly: same three inputs,
// same order, same hash function.
func (n *Note) Commitment(curve ecc.ID, hashFunc ...string) ([]byte, error) {
	hf, err := optionalHashFunc(hashFunc)
	if err != nil {
		return nil, err
	}
	s, err := snarkhash.For(curve, hf)
	if err != nil {
		return nil, errors.Wrapf(err, "note: commitment computation failed")
	}
	if len(n.Randomness) == 0 {
		return nil, errors.New("note: invalid randomness bytes: empty")
	}
	cm, err := s.NoteCommitment(n.Value, n.TokenType, n.Randomness)
	if err != nil {
		return nil, errors.Wrapf(err, "note: commitment computation failed")
	}

	return cm, nil
}

// Serialize encodes the Note as protobuf bytes.
func (n *Note) Serialize() ([]byte, error) {
	return proto.Marshal(&snarknote.Note{
		Value:      n.Value,
		TokenType:  n.TokenType,
		Randomness: n.Randomness,
		Issuer:     n.Issuer,
	})
}

// Deserialize reconstructs a Note from bytes produced by Serialize.
func Deserialize(raw []byte) (*Note, error) {
	pb := &snarknote.Note{}
	if err := proto.Unmarshal(raw, pb); err != nil {
		return nil, errors.Wrapf(err, "note: invalid protobuf encoding")
	}

	return &Note{
		Value:      pb.Value,
		TokenType:  pb.TokenType,
		Randomness: pb.Randomness,
		Issuer:     pb.Issuer,
	}, nil
}
