/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package token binds the hash-commitment token type (hashcomm) to the quantity precision of cfabtoken.
// A token on the ledger is a typed token holding the owner and a SHA-256 commitment to (type, value, bf).
package token

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

type (
	// Token is the ledger form of a cfabtoken output: the owner identity and the token commitment.
	Token = hashcomm.Token
	// Opening is the opening of a token commitment: type, value, and blinding factor.
	Opening = hashcomm.Metadata
)

const (
	// MaxTypeLength bounds the length of a token type.
	MaxTypeLength = hashcomm.MaxTypeLength
	// DigestSize is the size in bytes of a token commitment.
	DigestSize = hashcomm.DigestSize
	// MaxFieldLength bounds the length of any length-prefixed field of a token.
	MaxFieldLength = hashcomm.MaxFieldLength
)

// NewOpening returns an opening of the given type and value with a random blinding factor.
func NewOpening(typ token.Type, value uint64) (*Opening, error) {
	return hashcomm.NewMetadata(typ, value)
}

// Commit returns the commitment of the opening.
func Commit(op *Opening) ([]byte, error) {
	return hashcomm.Commit(op)
}

// Verify checks that the commitment opens to op.
func Verify(commitment []byte, op *Opening) error {
	return hashcomm.Verify(commitment, op)
}

// ToClear verifies the commitment of tok against op and returns the clear token.
// The quantity is hex encoded with the given precision (in bits).
func ToClear(tok *Token, op *Opening, precision uint64) (*token.Token, error) {
	if err := op.Validate(); err != nil {
		return nil, err
	}
	q, err := token.UInt64ToQuantity(op.Value, precision)
	if err != nil {
		return nil, errors.Wrap(err, "failed converting value to quantity")
	}

	return hashcomm.ToClear(tok, op, q.Hex())
}
