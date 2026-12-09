/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package token implements the Pedersen token commitment of cfabtoken, its opening,
// and the ledger token format.
package token

import (
	"bytes"
	"encoding/binary"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// Version is the version byte of the wire formats in this package.
	Version byte = 1
	// MaxTypeLength bounds the length of a token type.
	MaxTypeLength = 1024
	// MaxFieldLength bounds the length of any length-prefixed field.
	MaxFieldLength = 1 << 16
	// NumGenerators is the number of Pedersen generators of a token commitment.
	NumGenerators = 3
)

// Opening is the opening of a token commitment: type, value, and blinding factor.
type Opening struct {
	// Type is the token type.
	Type token.Type
	// Value is the token value.
	Value uint64
	// BF is the blinding factor.
	BF *math.Zr
	// Issuer is the issuer identity. It is set in the metadata of the outputs of an issue action only,
	// so that Deobfuscate can return it, and is empty everywhere else.
	Issuer []byte
}

// NewOpening returns an opening of the given type and value with a random blinding factor.
func NewOpening(curve *math.Curve, typ token.Type, value uint64) (*Opening, error) {
	if curve == nil {
		return nil, errors.New("nil curve")
	}
	rng, err := curve.Rand()
	if err != nil {
		return nil, errors.Wrap(err, "failed getting randomness")
	}
	op := &Opening{Type: typ, Value: value, BF: curve.NewRandomZr(rng)}
	if err := op.Validate(); err != nil {
		return nil, err
	}

	return op, nil
}

// Validate checks that the opening is well formed.
func (o *Opening) Validate() error {
	if o == nil {
		return errors.New("nil opening")
	}
	if o.Type == "" {
		return errors.New("empty token type")
	}
	if len(o.Type) > MaxTypeLength {
		return errors.Errorf("token type too long [%d]", len(o.Type))
	}
	if o.BF == nil {
		return errors.New("nil blinding factor")
	}

	return nil
}

// Clone returns a deep copy of the opening.
func (o *Opening) Clone() *Opening {
	if o == nil {
		return nil
	}
	c := &Opening{Type: o.Type, Value: o.Value, Issuer: bytes.Clone(o.Issuer)}
	if o.BF != nil {
		c.BF = o.BF.Copy()
	}

	return c
}

// Serialize encodes the opening as: version | len(type) | type | value | len(bf) | bf | len(issuer) | issuer.
func (o *Opening) Serialize() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	out := []byte{Version}
	out = appendBytes(out, []byte(o.Type))
	out = binary.BigEndian.AppendUint64(out, o.Value)

	out = appendBytes(out, o.BF.Bytes())

	return appendBytes(out, o.Issuer), nil
}

// Deserialize decodes an opening. It rejects trailing bytes and non-canonical scalars.
func (o *Opening) Deserialize(raw []byte, curveID math.CurveID) error {
	if o == nil {
		return errors.New("nil opening")
	}
	curve, err := curveByID(curveID)
	if err != nil {
		return err
	}
	r := &reader{b: raw}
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
	bfRaw, err := r.bytes(MaxFieldLength)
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
	bf, err := curve.NewZrFromBytesCanonical(bfRaw)
	if err != nil {
		return errors.Wrap(err, "invalid blinding factor")
	}
	if len(issuer) == 0 {
		issuer = nil
	}
	res := &Opening{Type: token.Type(typ), Value: value, BF: bf, Issuer: issuer}
	if err := res.Validate(); err != nil {
		return err
	}
	*o = *res

	return nil
}

// Commit returns C = g0^H(type) * g1^value * g2^bf.
func Commit(op *Opening, gens []*math.G1, curve *math.Curve) (*math.G1, error) {
	if err := op.Validate(); err != nil {
		return nil, err
	}
	if curve == nil {
		return nil, errors.New("nil curve")
	}
	if err := checkGens(gens); err != nil {
		return nil, err
	}
	c := gens[0].Mul(curve.HashToZr([]byte(op.Type)))
	c.Add(gens[1].Mul(curve.NewZrFromUint64(op.Value)))
	c.Add(gens[2].Mul(op.BF))

	return c, nil
}

// Verify checks that the commitment opens to op.
func Verify(commitment *math.G1, op *Opening, gens []*math.G1, curve *math.Curve) error {
	if commitment == nil {
		return errors.New("nil commitment")
	}
	c, err := Commit(op, gens, curve)
	if err != nil {
		return err
	}
	if !c.Equals(commitment) {
		return errors.New("commitment does not match opening")
	}

	return nil
}

func checkGens(gens []*math.G1) error {
	if len(gens) != NumGenerators {
		return errors.Errorf("invalid number of generators [%d], expected [%d]", len(gens), NumGenerators)
	}
	for i, g := range gens {
		if g == nil {
			return errors.Errorf("nil generator [%d]", i)
		}
	}

	return nil
}

func curveByID(id math.CurveID) (*math.Curve, error) {
	if int(id) < 0 || int(id) >= len(math.Curves) || math.Curves[id] == nil {
		return nil, errors.Errorf("unknown curve [%d]", id)
	}

	return math.Curves[id], nil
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
	out := append([]byte(nil), r.b[4:4+n]...)
	r.b = r.b[4+n:]

	return out, nil
}

func (r *reader) done() error {
	if len(r.b) != 0 {
		return errors.Errorf("trailing bytes [%d]", len(r.b))
	}

	return nil
}
