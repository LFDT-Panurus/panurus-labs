/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package identity implements the committed-EID owner identity of cfabtoken.
// An owner identity is a hash commitment E = SHA-256(eid, r) to the
// enrollment ID of an x509 certificate. A signature carries the certificate,
// the opening randomness r, and the x509 signature.
package identity

import (
	"unicode/utf8"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	"github.com/LFDT-Panurus/panurus/token/services/identity/marshal"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// CommittedEIDIdentityType is the typed-identity type of committed-EID identities.
	// Panurus uses 1-6 and the pqidemix identity uses 7.
	CommittedEIDIdentityType int32 = 8
	// IdentityType is an alias of CommittedEIDIdentityType.
	IdentityType = CommittedEIDIdentityType

	// MaxEIDLength bounds the length in bytes of an enrollment ID.
	MaxEIDLength = 1024

	eidLabel = "cfabtoken.eid.v1"
)

// Commit returns the owner commitment SHA-256("cfabtoken.eid.v1" | eid | r), each part length-prefixed.
// r is RandomnessSize random bytes. The commitment is binding as SHA-256 is collision resistant, and hiding
// in the random oracle model if r is uniform.
func Commit(eid string, r []byte) ([]byte, error) {
	if err := checkR(r); err != nil {
		return nil, err
	}
	if err := checkEID(eid); err != nil {
		return nil, err
	}

	return hashcomm.Digest(eidLabel, []byte(eid), r), nil
}

// ParseCommitment strictly decodes a commitment: exactly DigestSize bytes.
func ParseCommitment(raw []byte) ([]byte, error) {
	if len(raw) != hashcomm.DigestSize {
		return nil, errors.Errorf("invalid commitment length [%d], expected [%d]", len(raw), hashcomm.DigestSize)
	}

	return raw, nil
}

// NewRandomness returns a fresh commitment randomness.
func NewRandomness() ([]byte, error) {
	return hashcomm.NewRandomness()
}

// checkR checks the length of a commitment randomness.
func checkR(r []byte) error {
	if len(r) != hashcomm.RandomnessSize {
		return errors.Errorf("invalid randomness length [%d], expected [%d]", len(r), hashcomm.RandomnessSize)
	}

	return nil
}

func checkEID(eid string) error {
	if eid == "" {
		return errors.New("empty enrollment id")
	}
	if len(eid) > MaxEIDLength {
		return errors.Errorf("enrollment id too long [%d]", len(eid))
	}
	if !utf8.ValidString(eid) {
		return errors.New("enrollment id is not valid UTF-8")
	}

	return nil
}

// EIDOpening is the opening (EID, R) of an EID commitment.
type EIDOpening struct {
	EID string
	R   []byte
}

type eidOpeningASN1 struct {
	EID []byte
	R   []byte
}

// Serialize returns the canonical DER encoding of the opening.
func (o *EIDOpening) Serialize() ([]byte, error) {
	if o == nil {
		return nil, errors.New("invalid opening")
	}
	if err := checkEID(o.EID); err != nil {
		return nil, err
	}
	if err := checkR(o.R); err != nil {
		return nil, err
	}

	return marshalDER(eidOpeningASN1{EID: []byte(o.EID), R: o.R})
}

// Deserialize strictly decodes an opening produced by Serialize.
// It rejects trailing bytes, non-canonical encodings, and a wrong-length R.
func (o *EIDOpening) Deserialize(raw []byte) error {
	if o == nil {
		return errors.New("nil opening")
	}
	if len(raw) > MaxEIDLength+maxRLen+64 {
		return errors.New("opening too large")
	}
	var a eidOpeningASN1
	if err := marshal.UnmarshalCanonicalDER(raw, &a); err != nil {
		return errors.Wrap(err, "invalid opening encoding")
	}
	if err := checkEID(string(a.EID)); err != nil {
		return err
	}
	if err := checkR(a.R); err != nil {
		return err
	}
	o.EID, o.R = string(a.EID), a.R

	return nil
}
