/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package actions

import (
	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Output is an action output: the ledger form (Owner, Data) plus the clear opening.
type Output struct {
	// Owner is the owner identity. Empty means redeem.
	Owner []byte
	// Data is the serialized token commitment (G1).
	Data []byte
	// Op is the opening of the commitment. It is never part of the ledger form.
	Op *token.Opening
}

// Opening returns the opening of the output commitment.
func (o *Output) Opening() *token.Opening { return o.Op }

// Serialize returns the ledger bytes of the output (owner and commitment, no opening).
func (o *Output) Serialize() ([]byte, error) {
	if o == nil {
		return nil, errors.New("nil output")
	}
	t := &token.Token{Owner: o.Owner, Data: o.Data}

	return t.Serialize()
}

// IsRedeem returns true if the output has no owner.
func (o *Output) IsRedeem() bool { return len(o.Owner) == 0 }

// GetOwner returns the owner of the output.
func (o *Output) GetOwner() []byte { return o.Owner }

// Validate checks the output. If checkOwner is set, the owner must be non-empty.
func (o *Output) Validate(checkOwner bool) error {
	if o == nil {
		return errors.New("nil output")
	}
	if checkOwner && len(o.Owner) == 0 {
		return errors.New("token owner cannot be empty")
	}
	if len(o.Data) == 0 {
		return errors.New("token commitment cannot be empty")
	}
	if len(o.Owner) > token.MaxFieldLength || len(o.Data) > token.MaxFieldLength {
		return errors.New("token field too long")
	}
	if err := o.Op.Validate(); err != nil {
		return errors.Wrap(err, "invalid opening")
	}

	return nil
}

// serialize encodes owner | data | opening.
func (o *Output) serialize() ([]byte, error) {
	if err := o.Validate(false); err != nil {
		return nil, err
	}
	op, err := o.Op.Serialize()
	if err != nil {
		return nil, errors.Wrap(err, "failed serializing opening")
	}
	out := appendBytes(nil, o.Owner)
	out = appendBytes(out, o.Data)

	return appendBytes(out, op), nil
}

func (r *reader) output(curve math.CurveID) (*Output, error) {
	owner, err := r.bytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed reading owner")
	}
	data, err := r.bytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed reading commitment")
	}
	raw, err := r.bytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed reading opening")
	}
	op := &token.Opening{}
	if err := op.Deserialize(raw, curve); err != nil {
		return nil, errors.Wrap(err, "failed deserializing opening")
	}

	return &Output{Owner: owner, Data: data, Op: op}, nil
}
