/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package scs implements a minimal, auditable, zero-fork Goldilocks U64W1
// SparseR1CS constraint system, frontend.Builder (invoked via
// frontend.CompileGeneric[constraint.U64W1]), witness.Witness, and flat-scan
// native witness solver.
package scs

import (
	"encoding/binary"
	"io"
	"math/big"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend/schema"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Compile-time check: VectorWitness implements gnark's witness.Witness.
var _ witness.Witness = (*VectorWitness)(nil)

// Vector is a slice of Goldilocks base-field elements.
type Vector = []fr.Element

// VectorWitness implements gnark's witness.Witness directly over Goldilocks
// without delegating to gnark's witness.New (which does not register Goldilocks
// in gnark v0.16.5).
type VectorWitness struct {
	nbPublic int
	nbSecret int
	vec      Vector
}

// NewWitness constructs a VectorWitness over a copy-free view of vec
// (len(vec) must equal nbPublic + nbSecret).
func NewWitness(nbPublic, nbSecret int, vec Vector) (*VectorWitness, error) {
	if nbPublic < 0 || nbSecret < 0 || len(vec) != nbPublic+nbSecret {
		return nil, errors.Errorf("goldilocks/scs: invalid witness lengths pub=%d sec=%d len=%d", nbPublic, nbSecret, len(vec))
	}

	return &VectorWitness{
		nbPublic: nbPublic,
		nbSecret: nbSecret,
		vec:      vec,
	}, nil
}

// NbPublic returns the number of public inputs in the witness.
func (w *VectorWitness) NbPublic() int { return w.nbPublic }

// NbSecret returns the number of secret inputs in the witness.
func (w *VectorWitness) NbSecret() int { return w.nbSecret }

// Wipe zeroes the underlying witness vector (for secret hygiene).
func (w *VectorWitness) Wipe() {
	if w != nil {
		clear(w.vec)
	}
}

// Public returns a VectorWitness containing only the public portion of w.
func (w *VectorWitness) Public() (witness.Witness, error) {
	pub := make(Vector, w.nbPublic)
	copy(pub, w.vec[:w.nbPublic])

	return &VectorWitness{nbPublic: w.nbPublic, nbSecret: 0, vec: pub}, nil
}

// Vector returns the underlying []goldilocks.Element slice.
func (w *VectorWitness) Vector() any {
	return w.vec
}

// MarshalBinary encodes w as nbPublic(u32) || nbSecret(u32) || canonical 8B BE elements.
func (w *VectorWitness) MarshalBinary() ([]byte, error) {
	out := make([]byte, 8+len(w.vec)*fr.Bytes)
	binary.BigEndian.PutUint32(out[0:4], uint32(w.nbPublic)) //nolint:gosec // bounded
	binary.BigEndian.PutUint32(out[4:8], uint32(w.nbSecret)) //nolint:gosec // bounded
	for i := range w.vec {
		b := w.vec[i].Bytes()
		copy(out[8+i*fr.Bytes:8+(i+1)*fr.Bytes], b[:])
	}

	return out, nil
}

// UnmarshalBinary decodes a canonical VectorWitness, rejecting non-canonical >= p limbs.
func (w *VectorWitness) UnmarshalBinary(data []byte) error {
	if len(data) < 8 {
		return errors.New("goldilocks/scs: truncated witness header")
	}
	nbPub := int(binary.BigEndian.Uint32(data[0:4]))
	nbSec := int(binary.BigEndian.Uint32(data[4:8]))
	total := nbPub + nbSec
	if nbPub < 0 || nbSec < 0 || total < nbPub || len(data) != 8+total*fr.Bytes {
		return errors.Errorf("goldilocks/scs: invalid witness payload length %d for pub=%d sec=%d", len(data), nbPub, nbSec)
	}
	vec := make(Vector, total)
	for i := range total {
		if err := vec[i].SetBytesCanonical(data[8+i*fr.Bytes : 8+(i+1)*fr.Bytes]); err != nil {
			return errors.Wrapf(err, "goldilocks/scs: non-canonical witness element %d", i)
		}
	}
	w.nbPublic = nbPub
	w.nbSecret = nbSec
	w.vec = vec

	return nil
}

// WriteTo writes the binary encoding of w to wr.
func (w *VectorWitness) WriteTo(wr io.Writer) (int64, error) {
	b, err := w.MarshalBinary()
	if err != nil {
		return 0, err
	}
	n, err := wr.Write(b)

	return int64(n), err
}

// ReadFrom reads a binary-encoded VectorWitness from rd.
func (w *VectorWitness) ReadFrom(rd io.Reader) (int64, error) {
	b, err := io.ReadAll(rd)
	if err != nil {
		return 0, err
	}
	if err := w.UnmarshalBinary(b); err != nil {
		return int64(len(b)), err
	}

	return int64(len(b)), nil
}

// Fill populates w from a schema value channel.
func (w *VectorWitness) Fill(nbPublic, nbSecret int, values <-chan any) error {
	vec := make(Vector, 0, nbPublic+nbSecret)
	for v := range values {
		elem, err := toElement(v)
		if err != nil {
			return err
		}
		vec = append(vec, elem)
	}
	if len(vec) != nbPublic+nbSecret {
		return errors.Errorf("goldilocks/scs: Fill got %d values, want %d", len(vec), nbPublic+nbSecret)
	}
	w.nbPublic = nbPublic
	w.nbSecret = nbSecret
	w.vec = vec

	return nil
}

// ToJSON is unsupported; use binary or direct VectorWitness construction.
func (w *VectorWitness) ToJSON(*schema.Schema) ([]byte, error) {
	return nil, errors.New("goldilocks/scs: JSON witness serialization unsupported")
}

// FromJSON is unsupported; use binary or direct VectorWitness construction.
func (w *VectorWitness) FromJSON(*schema.Schema, []byte) error {
	return errors.New("goldilocks/scs: JSON witness deserialization unsupported")
}

func toElement(v any) (fr.Element, error) {
	var e fr.Element
	switch x := v.(type) {
	case fr.Element:
		return x, nil
	case *fr.Element:
		if x == nil {
			return e, errors.New("goldilocks/scs: nil *fr.Element")
		}

		return *x, nil
	case uint64:
		e.SetUint64(x)

		return e, nil
	case int:
		e.SetInt64(int64(x))

		return e, nil
	case int64:
		e.SetInt64(x)

		return e, nil
	case uint32:
		e.SetUint64(uint64(x))

		return e, nil
	case uint:
		e.SetUint64(uint64(x))

		return e, nil
	case *big.Int:
		if x == nil {
			return e, errors.New("goldilocks/scs: nil *big.Int")
		}
		e.SetBigInt(x)

		return e, nil
	case big.Int:
		e.SetBigInt(&x)

		return e, nil
	default:
		return e, errors.Errorf("goldilocks/scs: unsupported witness element type %T", v)
	}
}
