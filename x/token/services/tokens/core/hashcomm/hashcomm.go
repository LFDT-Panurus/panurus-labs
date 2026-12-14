/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package hashcomm defines a token representation for the Panurus tokens service (token/services/tokens)
// whose ledger data is a hash commitment, as comm is for Pedersen commitments.
//
// The commitment to (type, value, bf) is a SHA-256 digest. It is binding as long as SHA-256 is
// collision resistant and it is hiding in the random oracle model. It has no algebraic structure, so
// it does not rest on the discrete logarithm and it survives a quantum adversary.
package hashcomm

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/LFDT-Panurus/panurus/token/services/tokens"
	"github.com/LFDT-Panurus/panurus/token/services/tokens/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// Type is the identifier of the hash-commitment token representation.
	// Panurus uses 1 (fabtoken) and 2 (comm). A future collision is possible.
	Type driver.Type = 3

	// Version is the version byte of the wire formats of this package.
	Version byte = 1

	// DigestSize is the size in bytes of a commitment.
	DigestSize = sha256.Size
	// RandomnessSize is the size in bytes of a blinding factor.
	RandomnessSize = 32

	// MaxTypeLength bounds the length of a token type.
	MaxTypeLength = 1024
	// MaxFieldLength bounds the length of any length-prefixed field.
	MaxFieldLength = 1 << 16

	tokenLabel = "cfabtoken.token.v1" //nolint:gosec // domain label, not a credential
)

// WrapTokenWithType serializes the token and wraps it with the hash-commitment type identifier.
func WrapTokenWithType(token driver.Token) (driver.Token, error) {
	return tokens.WrapWithType(Type, token)
}

// UnmarshalTypedToken deserializes a byte slice into a TypedToken and verifies it matches the hash-commitment type.
func UnmarshalTypedToken(token driver.Token) (*tokens.TypedToken, error) {
	ttoken, err := tokens.UnmarshalTypedToken(token)
	if err != nil {
		return nil, errors.Wrapf(err, "failed unmarshalling token")
	}
	if ttoken.Type != Type {
		return nil, errors.Errorf("invalid token type [%v]", ttoken.Type)
	}
	if err := requireCanonical(token, ttoken.Token); err != nil {
		return nil, err
	}

	return ttoken, nil
}

// requireCanonical refuses a byte string that is not the canonical encoding of its token.
// The typed wrapper tolerates a sequence whose declared length is longer than its payload,
// so a non-canonical input also decodes; accepting it would give one token more than one
// ledger form, and re-serializing would silently change the bytes (#28). Checking at the
// wrapper covers Deserialize and every direct caller of UnmarshalTypedToken.
func requireCanonical(raw, body driver.Token) error {
	tok, err := decodeToken(body)
	if err != nil {
		return err
	}
	canonical, err := tok.Serialize()
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, raw) {
		return errors.New("non-canonical token encoding")
	}

	return nil
}

// WrapMetadataWithType serializes the metadata and wraps it with the hash-commitment type identifier.
func WrapMetadataWithType(metadata driver.Metadata) (driver.Metadata, error) {
	return tokens.WrapMetadataWithType(Type, metadata)
}

// UnmarshalTypedMetadata deserializes a byte slice into a TypedMetadata and verifies it matches the hash-commitment type.
func UnmarshalTypedMetadata(metadata driver.Metadata) (*tokens.TypedMetadata, error) {
	tmetadata, err := tokens.UnmarshalTypedMetadata(metadata)
	if err != nil {
		return nil, errors.Wrapf(err, "failed unmarshalling metadata")
	}
	if tmetadata.Type != Type {
		return nil, errors.Errorf("invalid metadata type [%v]", tmetadata.Type)
	}

	return tmetadata, nil
}

// NewRandomness returns RandomnessSize uniformly random bytes.
func NewRandomness() ([]byte, error) {
	r := make([]byte, RandomnessSize)
	if _, err := rand.Read(r); err != nil {
		return nil, errors.Wrap(err, "failed getting randomness")
	}

	return r, nil
}

// Digest returns SHA-256(label | len(a) | a | ...): every part is length-prefixed, so that the
// encoding is injective, and the label separates the domains.
func Digest(label string, parts ...[]byte) []byte {
	h := sha256.New()
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(label)))) // #nosec G115 -- label is a constant
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p)))) // #nosec G115 -- parts are bounded by the callers
		h.Write(p)
	}

	return h.Sum(nil)
}

func appendBytes(out, b []byte) []byte {
	out = binary.BigEndian.AppendUint32(out, uint32(len(b))) // #nosec G115 -- bounded by callers

	return append(out, b...)
}

type reader struct{ b []byte }

func (r *reader) version() error {
	if len(r.b) < 1 {
		return errors.New("empty input")
	}
	if r.b[0] != Version {
		return errors.Errorf("unsupported version [%d]", r.b[0])
	}
	r.b = r.b[1:]

	return nil
}

func (r *reader) uint64() (uint64, error) {
	if len(r.b) < 8 {
		return 0, errors.New("truncated input")
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]

	return v, nil
}

func (r *reader) bytes(limit int) ([]byte, error) {
	if len(r.b) < 4 {
		return nil, errors.New("truncated input")
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(limit) { //nolint:gosec // limit is a non-negative constant
		return nil, errors.Errorf("field too long [%d]", n)
	}
	if uint64(len(r.b)-4) < uint64(n) { //nolint:gosec // len(r.b) >= 4 checked above
		return nil, errors.New("truncated input")
	}
	out := slices.Clone(r.b[4 : 4+n])
	r.b = r.b[4+n:]

	return out, nil
}

func (r *reader) done() error {
	if len(r.b) != 0 {
		return errors.Errorf("trailing bytes [%d]", len(r.b))
	}

	return nil
}
