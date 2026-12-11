/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package hashcomm

import (
	"bytes"
	"encoding/binary"

	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Metadata is the opening of a token commitment: type, value, and blinding factor.
// Whoever holds it can de-obfuscate the token.
type Metadata struct {
	// Type is the token type.
	Type token.Type
	// Value is the token value.
	Value uint64
	// BF is the blinding factor, RandomnessSize random bytes.
	BF []byte
	// Issuer is the issuer identity. It is set in the metadata of the outputs of an issue action only,
	// so that Deobfuscate can return it, and is empty everywhere else.
	Issuer []byte
}

// NewMetadata returns an opening of the given type and value with a random blinding factor.
func NewMetadata(typ token.Type, value uint64) (*Metadata, error) {
	bf, err := NewRandomness()
	if err != nil {
		return nil, err
	}
	md := &Metadata{Type: typ, Value: value, BF: bf}
	if err := md.Validate(); err != nil {
		return nil, err
	}

	return md, nil
}

// Validate checks that the opening is well formed.
func (m *Metadata) Validate() error {
	if m == nil {
		return errors.New("nil opening")
	}
	if m.Type == "" {
		return errors.New("empty token type")
	}
	if len(m.Type) > MaxTypeLength {
		return errors.Errorf("token type too long [%d]", len(m.Type))
	}
	if len(m.BF) != RandomnessSize {
		return errors.Errorf("invalid blinding factor length [%d], expected [%d]", len(m.BF), RandomnessSize)
	}
	if len(m.Issuer) > MaxFieldLength {
		return errors.New("issuer too long")
	}

	return nil
}

// Clone returns a deep copy of the opening.
func (m *Metadata) Clone() *Metadata {
	if m == nil {
		return nil
	}

	return &Metadata{Type: m.Type, Value: m.Value, BF: bytes.Clone(m.BF), Issuer: bytes.Clone(m.Issuer)}
}

// Equal returns true if the type, the value and the blinding factor are equal. The issuer is ignored.
func (m *Metadata) Equal(o *Metadata) bool {
	return m != nil && o != nil && m.Type == o.Type && m.Value == o.Value && bytes.Equal(m.BF, o.BF)
}

// Serialize encodes the opening as a typed metadata wrapping:
// version | len(type) | type | value | len(bf) | bf | len(issuer) | issuer.
func (m *Metadata) Serialize() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	raw := appendBytes([]byte{Version}, []byte(m.Type))
	raw = binary.BigEndian.AppendUint64(raw, m.Value)
	raw = appendBytes(raw, m.BF)
	raw = appendBytes(raw, m.Issuer)

	return WrapMetadataWithType(raw)
}

// Deserialize decodes a typed opening. It rejects another type, a wrong blinding factor length and trailing bytes.
func (m *Metadata) Deserialize(raw []byte) error {
	if m == nil {
		return errors.New("nil opening")
	}
	typed, err := UnmarshalTypedMetadata(raw)
	if err != nil {
		return err
	}
	r := &reader{b: typed.Metadata}
	if err := r.version(); err != nil {
		return err
	}
	typ, err := r.bytes(MaxTypeLength)
	if err != nil {
		return errors.Wrap(err, "failed reading type")
	}
	value, err := r.uint64()
	if err != nil {
		return errors.Wrap(err, "failed reading value")
	}
	bf, err := r.bytes(RandomnessSize)
	if err != nil {
		return errors.Wrap(err, "failed reading blinding factor")
	}
	issuer, err := r.bytes(MaxFieldLength)
	if err != nil {
		return errors.Wrap(err, "failed reading issuer")
	}
	if err := r.done(); err != nil {
		return err
	}
	if len(issuer) == 0 {
		issuer = nil
	}
	res := &Metadata{Type: token.Type(typ), Value: value, BF: bf, Issuer: issuer}
	if err := res.Validate(); err != nil {
		return err
	}
	*m = *res

	return nil
}

// Commit returns SHA-256("cfabtoken.token.v1" | type | value | bf), each part length-prefixed.
func Commit(m *Metadata) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}

	return Digest(tokenLabel, []byte(m.Type), binary.BigEndian.AppendUint64(nil, m.Value), m.BF), nil
}

// Verify checks that the commitment opens to m.
func Verify(commitment []byte, m *Metadata) error {
	if len(commitment) != DigestSize {
		return errors.Errorf("invalid commitment length [%d], expected [%d]", len(commitment), DigestSize)
	}
	c, err := Commit(m)
	if err != nil {
		return err
	}
	if !bytes.Equal(c, commitment) {
		return errors.New("commitment does not match opening")
	}

	return nil
}
