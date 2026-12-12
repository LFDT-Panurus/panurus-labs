/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package hashcomm

import (
	"bytes"

	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Token is the ledger form of a hash-commitment token: the owner identity and the commitment.
type Token struct {
	// Owner is the owner identity. Empty for a redeemed token.
	Owner []byte
	// Data is the commitment, a DigestSize-byte SHA-256 digest.
	Data []byte
}

// GetOwner returns the owner of the token.
func (t *Token) GetOwner() []byte {
	return t.Owner
}

// IsRedeem returns true if the token has no owner.
func (t *Token) IsRedeem() bool {
	return len(t.Owner) == 0
}

// Validate checks that the token is well formed.
func (t *Token) Validate() error {
	if t == nil {
		return errors.New("nil token")
	}
	if len(t.Data) != DigestSize {
		return errors.Errorf("invalid commitment length [%d], expected [%d]", len(t.Data), DigestSize)
	}
	if len(t.Owner) > MaxFieldLength {
		return errors.New("token owner too long")
	}

	return nil
}

// Serialize encodes the token as a typed token wrapping: version | len(owner) | owner | len(data) | data.
func (t *Token) Serialize() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	raw := appendBytes([]byte{Version}, t.Owner)
	raw = appendBytes(raw, t.Data)

	return WrapTokenWithType(raw)
}

// Deserialize decodes a typed token. It rejects another type, a wrong commitment length and trailing bytes.
func (t *Token) Deserialize(raw []byte) error {
	if t == nil {
		return errors.New("nil token")
	}
	typed, err := UnmarshalTypedToken(raw)
	if err != nil {
		return err
	}
	r := &reader{b: typed.Token}
	if err := r.version(); err != nil {
		return err
	}
	owner, err := r.bytes(MaxFieldLength)
	if err != nil {
		return errors.Wrap(err, "failed reading owner")
	}
	data, err := r.bytes(DigestSize)
	if err != nil {
		return errors.Wrap(err, "failed reading data")
	}
	if err := r.done(); err != nil {
		return err
	}
	res := &Token{Owner: owner, Data: data}
	if err := res.Validate(); err != nil {
		return err
	}
	// The typed wrapper tolerates trailing bytes inside its sequence, so a byte string that is
	// not the canonical encoding of this token also decodes. Accepting it would give one token
	// more than one ledger form, and re-serializing would silently change the bytes (#28).
	canonical, err := res.Serialize()
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, raw) {
		return errors.New("non-canonical token encoding")
	}
	*t = *res

	return nil
}

// ToClear verifies the commitment of tok against md and returns the clear token.
// quantity is the hex quantity of md.Value, computed by the caller with the precision of the public parameters.
func ToClear(tok *Token, md *Metadata, quantity string) (*token.Token, error) {
	if err := tok.Validate(); err != nil {
		return nil, err
	}
	if err := Verify(tok.Data, md); err != nil {
		return nil, errors.Wrap(err, "failed verifying token commitment")
	}

	return &token.Token{
		Owner:    append([]byte(nil), tok.Owner...),
		Type:     md.Type,
		Quantity: quantity,
	}, nil
}
