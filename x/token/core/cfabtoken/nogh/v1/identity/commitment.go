/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package identity implements the committed-EID owner identity of cfabtoken.
// An owner identity is a Pedersen commitment E = h0^H(eid) * h1^r to the
// enrollment ID of an x509 certificate. A signature carries the certificate,
// the opening randomness r, and the x509 signature.
package identity

import (
	"bytes"
	"unicode/utf8"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/services/identity/marshal"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// CommittedEIDIdentityType is the typed-identity type of committed-EID identities.
	// Panurus uses 1-6 and the lazer identity uses 7.
	CommittedEIDIdentityType int32 = 8
	// IdentityType is an alias of CommittedEIDIdentityType.
	IdentityType = CommittedEIDIdentityType

	// NumGenerators is the number of generators of the EID commitment.
	NumGenerators = 2

	// MaxEIDLength bounds the length in bytes of an enrollment ID.
	MaxEIDLength = 1024
)

// CheckGenerators checks that gens are valid generators of the EID commitment:
// exactly NumGenerators distinct points, none of which is the identity.
func CheckGenerators(curve *math.Curve, gens []*math.G1) error {
	if curve == nil {
		return errors.New("nil curve")
	}
	if len(gens) != NumGenerators {
		return errors.Errorf("invalid number of generators, expected [%d], got [%d]", NumGenerators, len(gens))
	}
	for i, g := range gens {
		if g == nil {
			return errors.Errorf("generator [%d] is nil", i)
		}
		if g.IsInfinity() {
			return errors.Errorf("generator [%d] is the identity element", i)
		}
	}
	if gens[0].Equals(gens[1]) {
		return errors.New("generators are not distinct")
	}

	return nil
}

// Commit returns h0^HashToZr(eid) * h1^r.
func Commit(curve *math.Curve, gens []*math.G1, eid string, r *math.Zr) (*math.G1, error) {
	if err := CheckGenerators(curve, gens); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("nil randomness")
	}
	if err := checkEID(eid); err != nil {
		return nil, err
	}

	return gens[0].Mul2(curve.HashToZr([]byte(eid)), gens[1], r), nil
}

// ParseCommitment strictly decodes a commitment: canonical encoding, on the curve,
// and not the identity element.
func ParseCommitment(curve *math.Curve, raw []byte) (*math.G1, error) {
	if curve == nil {
		return nil, errors.New("nil curve")
	}
	if len(raw) == 0 {
		return nil, errors.New("empty commitment")
	}
	p, err := curve.NewG1FromBytes(raw)
	if err != nil {
		return nil, errors.Wrap(err, "invalid commitment point")
	}
	if p == nil || p.IsInfinity() {
		return nil, errors.New("commitment is the identity element")
	}
	if !bytes.Equal(p.Bytes(), raw) {
		return nil, errors.New("non-canonical commitment encoding")
	}

	return p, nil
}

// parseR strictly decodes a canonical scalar.
func parseR(curve *math.Curve, raw []byte) (*math.Zr, error) {
	r, err := curve.NewZrFromBytesCanonical(raw)
	if err != nil {
		return nil, errors.Wrap(err, "invalid randomness")
	}

	return r, nil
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
	R   *math.Zr
}

type eidOpeningASN1 struct {
	EID []byte
	R   []byte
}

// Serialize returns the canonical DER encoding of the opening.
func (o *EIDOpening) Serialize() ([]byte, error) {
	if o == nil || o.R == nil {
		return nil, errors.New("invalid opening")
	}
	if err := checkEID(o.EID); err != nil {
		return nil, err
	}

	return marshalDER(eidOpeningASN1{EID: []byte(o.EID), R: o.R.Bytes()})
}

// Deserialize strictly decodes an opening produced by Serialize.
// It rejects trailing bytes, non-canonical encodings, and non-canonical R.
func (o *EIDOpening) Deserialize(curve *math.Curve, raw []byte) error {
	if curve == nil {
		return errors.New("nil curve")
	}
	var a eidOpeningASN1
	if err := marshal.UnmarshalCanonicalDER(raw, &a); err != nil {
		return errors.Wrap(err, "invalid opening encoding")
	}
	if err := checkEID(string(a.EID)); err != nil {
		return err
	}
	r, err := parseR(curve, a.R)
	if err != nil {
		return err
	}
	o.EID, o.R = string(a.EID), r

	return nil
}
