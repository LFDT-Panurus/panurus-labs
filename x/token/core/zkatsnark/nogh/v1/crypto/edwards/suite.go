/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package edwards

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Coords holds the big-endian affine coordinates of a twisted Edwards point.
type Coords struct {
	X, Y []byte
}

// Suite is the curve-independent, byte-oriented view of a Curve.
type Suite interface {
	// Name identifies the embedded curve, e.g. "jubjub".
	Name() string
	// ElementSize is the byte length of one coordinate (32 for BLS12-381/BN254).
	ElementSize() int
	// CheckPoint fails unless X and Y are canonical field elements of the
	// curve's field and (X, Y) lies on the curve.
	CheckPoint(c Coords) error
	// CheckPointBytes splits raw X || Y (2*ElementSize bytes), checks that
	// both coordinates are canonical field elements, and checks that the point
	// lies on the curve. Returns the decoded (X, Y) big.Ints on success.
	CheckPointBytes(raw []byte) (x, y *big.Int, err error)
	// FieldModulus is the modulus of the curve's base field (the scalar field
	// of the outer pairing curve).
	FieldModulus() *big.Int
	// Generators returns the value (V), token-type (T), and randomness (R) generators.
	Generators() (v, t, r Coords)
	// GeneratorsBigInt returns the (X, Y) big.Int coordinates of V, T, and R.
	GeneratorsBigInt() (vx, vy, tx, ty, rx, ry *big.Int)
	// FieldElement reduces arbitrary big-endian bytes into the curve's base field.
	FieldElement(b []byte) []byte
	// RandomScalar returns a canonical random scalar in [0, subgroup order).
	RandomScalar() ([]byte, error)
	// NoteCommit computes v·V + t·T + r·R and returns 64-byte X || Y.
	NoteCommit(value uint64, tokenTypeBytes, randomness []byte) []byte
	// TypeCommit computes t·T + r·R and returns 64-byte X || Y.
	TypeCommit(tokenTypeBytes, randomness []byte) []byte
	// ValueCommit computes v·V + salt·R and returns 64-byte X || Y.
	ValueCommit(valueBytes, salt []byte) []byte
	// ValueCommitUint64 computes v·V + salt·R and returns 64-byte X || Y.
	ValueCommitUint64(value uint64, salt []byte) []byte
	// ZeroValueCommit returns the identity point (0, 1) as 64-byte X || Y.
	ZeroValueCommit() []byte
}

// ForCurve returns the Suite of the twisted Edwards curve embedded in the
// scalar field of the given pairing curve.
//
//nolint:ireturn // callers must stay curve-agnostic; concrete types differ per curve
func ForCurve(id ecc.ID) (Suite, error) {
	switch id {
	case ecc.BLS12_381:
		return newSuite(Jubjub()), nil
	case ecc.BN254:
		return newSuite(BabyJubjub()), nil
	default:
		return nil, errors.Errorf("edwards: unsupported curve %s", id)
	}
}

type suite[F any, PF Field[F], P any] struct{ c *Curve[F, PF, P] }

//nolint:ireturn // see ForCurve
func newSuite[F any, PF Field[F], P any](c *Curve[F, PF, P]) Suite {
	return suite[F, PF, P]{c}
}

func (s suite[F, PF, P]) Name() string           { return s.c.Name() }
func (s suite[F, PF, P]) ElementSize() int       { return s.c.ElementSize() }
func (s suite[F, PF, P]) FieldModulus() *big.Int { return new(big.Int).Set(s.c.g.Modulus) }

func (s suite[F, PF, P]) coords(p P) Coords {
	x, y := s.c.g.Coords(p)

	return Coords{X: PF(&x).Marshal(), Y: PF(&y).Marshal()}
}

func (s suite[F, PF, P]) Generators() (Coords, Coords, Coords) {
	return s.coords(s.c.V), s.coords(s.c.T), s.coords(s.c.R)
}

func (s suite[F, PF, P]) GeneratorsBigInt() (vx, vy, tx, ty, rx, ry *big.Int) {
	v, t, r := s.Generators()

	return new(big.Int).SetBytes(v.X), new(big.Int).SetBytes(v.Y),
		new(big.Int).SetBytes(t.X), new(big.Int).SetBytes(t.Y),
		new(big.Int).SetBytes(r.X), new(big.Int).SetBytes(r.Y)
}

func (s suite[F, PF, P]) CheckPoint(c Coords) error {
	pt, err := s.c.PointFromBytes(c.X, c.Y)
	if err != nil {
		return err
	}
	if !s.c.IsOnCurve(pt) {
		return errors.Errorf("%s: point not on curve", s.c.Name())
	}

	return nil
}

func (s suite[F, PF, P]) CheckPointBytes(raw []byte) (*big.Int, *big.Int, error) {
	want := 2 * s.c.size
	if len(raw) != want {
		return nil, nil, errors.Errorf("%s: expected %d-byte point, got %d", s.c.Name(), want, len(raw))
	}
	xBytes, yBytes := raw[:s.c.size], raw[s.c.size:]
	pt, err := s.c.PointFromBytes(xBytes, yBytes)
	if err != nil {
		return nil, nil, err
	}
	if !s.c.IsOnCurve(pt) {
		return nil, nil, errors.Errorf("%s: point not on curve", s.c.Name())
	}

	return new(big.Int).SetBytes(xBytes), new(big.Int).SetBytes(yBytes), nil
}

func (s suite[F, PF, P]) FieldElement(b []byte) []byte {
	var e F
	PF(&e).SetBytes(b)

	return PF(&e).Marshal()
}

func (s suite[F, PF, P]) RandomScalar() ([]byte, error) {
	r, err := s.c.RandomScalar()
	if err != nil {
		return nil, err
	}

	return PF(&r).Marshal(), nil
}

func (s suite[F, PF, P]) element(b []byte) F {
	var e F
	PF(&e).SetBytes(b)

	return e
}

func (s suite[F, PF, P]) NoteCommit(value uint64, tokenTypeBytes, randomness []byte) []byte {
	pt := s.c.NoteCommit(value, s.element(tokenTypeBytes), s.element(randomness))

	return s.c.MarshalPoint(pt)
}

func (s suite[F, PF, P]) TypeCommit(tokenTypeBytes, randomness []byte) []byte {
	pt := s.c.TypeCommit(s.element(tokenTypeBytes), s.element(randomness))

	return s.c.MarshalPoint(pt)
}

func (s suite[F, PF, P]) ValueCommit(valueBytes, salt []byte) []byte {
	pt := s.c.ValueCommitElem(s.element(valueBytes), s.element(salt))

	return s.c.MarshalPoint(pt)
}

func (s suite[F, PF, P]) ValueCommitUint64(value uint64, salt []byte) []byte {
	pt := s.c.ValueCommit(value, s.element(salt))

	return s.c.MarshalPoint(pt)
}

func (s suite[F, PF, P]) ZeroValueCommit() []byte {
	return s.c.MarshalPoint(s.c.Identity())
}
