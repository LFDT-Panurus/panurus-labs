/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Token is the ledger format of a cfabtoken output: the owner identity and the token commitment.
type Token struct {
	// Owner is the owner identity. Empty for a redeemed token.
	Owner []byte
	// Data is the serialized token commitment (a G1 point).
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
	if len(t.Data) == 0 {
		return errors.New("empty token data")
	}
	if len(t.Owner) > MaxFieldLength || len(t.Data) > MaxFieldLength {
		return errors.New("token field too long")
	}

	return nil
}

// Serialize encodes the token as: version | len(owner) | owner | len(data) | data.
func (t *Token) Serialize() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	out := appendBytes([]byte{Version}, t.Owner)

	return appendBytes(out, t.Data), nil
}

// Deserialize decodes a token. It rejects empty data and trailing bytes.
func (t *Token) Deserialize(raw []byte) error {
	if t == nil {
		return errors.New("nil token")
	}
	r := &reader{b: raw}
	if err := r.version(); err != nil {
		return err
	}
	owner, err := r.bytes(MaxFieldLength)
	if err != nil {
		return errors.Wrap(err, "failed reading owner")
	}
	data, err := r.bytes(MaxFieldLength)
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
	*t = *res

	return nil
}

// ToClear verifies the commitment of tok against op and returns the clear token.
// The quantity is hex encoded with the given precision (in bits).
func ToClear(tok *Token, op *Opening, gens []*math.G1, curve *math.Curve, precision uint64) (*token.Token, error) {
	if err := tok.Validate(); err != nil {
		return nil, err
	}
	if err := op.Validate(); err != nil {
		return nil, err
	}
	if curve == nil {
		return nil, errors.New("nil curve")
	}
	c, err := curve.NewG1FromBytes(tok.Data)
	if err != nil {
		return nil, errors.Wrap(err, "invalid token commitment")
	}
	if err := Verify(c, op, gens, curve); err != nil {
		return nil, errors.Wrap(err, "failed verifying token commitment")
	}
	q, err := token.UInt64ToQuantity(op.Value, precision)
	if err != nil {
		return nil, errors.Wrap(err, "failed converting value to quantity")
	}

	return &token.Token{
		Owner:    append([]byte(nil), tok.Owner...),
		Type:     op.Type,
		Quantity: q.Hex(),
	}, nil
}
