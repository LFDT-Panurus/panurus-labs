/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hash

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
)

// GoldilocksModulus is the 64-bit Goldilocks prime p = 2^64 - 2^32 + 1.
const GoldilocksModulus uint64 = 0xffffffff00000001

// MarshalGoldilocks4 encodes 4 canonical Goldilocks field elements as 32 bytes
// (4 × 8-byte little-endian uint64 limbs, each strictly < p).
func MarshalGoldilocks4(elems [4]fr.Element) []byte {
	out := make([]byte, 32)
	for i := range 4 {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], elems[i].Uint64())
	}

	return out
}

// UnmarshalGoldilocks4Canonical decodes 32 bytes into 4 canonical Goldilocks
// field elements, rejecting any length != 32 or any 64-bit limb >= p.
func UnmarshalGoldilocks4Canonical(b []byte) ([4]fr.Element, error) {
	var out [4]fr.Element
	if len(b) != 32 {
		return out, errors.Errorf("hash: expected 32 bytes for Goldilocks 4-limb encoding, got %d", len(b))
	}
	for i := range 4 {
		u := binary.LittleEndian.Uint64(b[i*8 : (i+1)*8])
		if u >= GoldilocksModulus {
			return out, errors.Errorf("hash: non-canonical Goldilocks limb %d (>= p)", i)
		}
		out[i].SetUint64(u)
	}

	return out, nil
}

// Goldilocks4FromBytes maps arbitrary non-empty randomness bytes into 4
// canonical Goldilocks field elements. If b is already a canonical 32-byte
// 4-limb encoding (all limbs < p), it is returned unchanged; otherwise b is
// domain-separated via SHA-256 into 4 uniform 62-bit limbs (< p).
func Goldilocks4FromBytes(b []byte) ([4]fr.Element, error) {
	var out [4]fr.Element
	if len(b) == 0 {
		return out, errors.New("hash: empty bytes for Goldilocks field elements")
	}
	if len(b) == 32 {
		if elems, err := UnmarshalGoldilocks4Canonical(b); err == nil {
			return elems, nil
		}
	}
	h := sha256.New()
	h.Write([]byte("zkatsnark/goldilocks-rand/v1"))
	h.Write(b)
	sum := h.Sum(nil)
	for i := range 4 {
		u := binary.BigEndian.Uint64(sum[i*8:(i+1)*8]) & ((uint64(1) << 62) - 1)
		out[i].SetUint64(u)
	}

	return out, nil
}

// goldilocksPoseidon2Suite implements Suite over the Goldilocks field
// (p = 2^64 - 2^32 + 1) using width-12 Poseidon2 Davies-Meyer 256-bit
// (4-element = 32-byte) commitments matching circuit/gadgets.GoldilocksCompress12Circuit.
type goldilocksPoseidon2Suite struct{}

func (goldilocksPoseidon2Suite) FieldElement(b []byte) []byte {
	elems, err := Goldilocks4FromBytes(b)
	if err != nil {
		return make([]byte, 32)
	}

	return MarshalGoldilocks4(elems)
}

func (goldilocksPoseidon2Suite) RandomFieldElement() ([]byte, error) {
	var elems [4]fr.Element
	for i := range 4 {
		if _, err := elems[i].SetRandom(); err != nil {
			return nil, errors.Wrap(err, "hash: Goldilocks random field element failed")
		}
	}

	return MarshalGoldilocks4(elems), nil
}

func (goldilocksPoseidon2Suite) EncodeTokenType(tokenType string) []byte {
	return MarshalGoldilocks4(gadgets.GoldilocksTokenTypeLimbs(tokenType))
}

func (goldilocksPoseidon2Suite) NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error) {
	r, err := Goldilocks4FromBytes(randomness)
	if err != nil {
		return nil, err
	}
	tt := gadgets.GoldilocksTokenTypeLimbs(tokenType)

	return MarshalGoldilocks4(gadgets.GoldilocksNoteCommitment(value, tt, r)), nil
}

func (goldilocksPoseidon2Suite) TypeCommitment(tokenType string, typeRandomness []byte) ([]byte, error) {
	r, err := Goldilocks4FromBytes(typeRandomness)
	if err != nil {
		return nil, err
	}
	tt := gadgets.GoldilocksTokenTypeLimbs(tokenType)

	return MarshalGoldilocks4(gadgets.GoldilocksTypeCommitment(tt, r)), nil
}

func (goldilocksPoseidon2Suite) ValueHash([]byte, []byte) ([]byte, error) {
	return nil, errors.New("hash: ZKAT-DLOG migration ValueHash is unsupported on Goldilocks")
}

func (goldilocksPoseidon2Suite) ValueHashUint64(uint64, []byte) ([]byte, error) {
	return nil, errors.New("hash: ZKAT-DLOG migration ValueHashUint64 is unsupported on Goldilocks")
}

func (goldilocksPoseidon2Suite) ZeroValueHash() ([]byte, error) {
	return nil, errors.New("hash: ZKAT-DLOG migration ZeroValueHash is unsupported on Goldilocks")
}

// GoldilocksBytes32FromBytes normalizes non-empty randomness bytes into 32 bytes
// for Goldilocks SHA-256 commitment schemes.
func GoldilocksBytes32FromBytes(b []byte) ([32]byte, error) {
	var out [32]byte
	if len(b) == 0 {
		return out, errors.New("hash: empty bytes for Goldilocks SHA-256 randomness")
	}
	if len(b) == 32 {
		copy(out[:], b)

		return out, nil
	}
	h := sha256.New()
	h.Write([]byte("zkatsnark/goldilocks-rand/v1"))
	h.Write(b)
	copy(out[:], h.Sum(nil))

	return out, nil
}

// goldilocksSHA256Suite implements Suite over Goldilocks for "sha256" (compact=false)
// and "sha256-compact" (compact=true), returning full 32-byte (256-bit) SHA-256 digests.
type goldilocksSHA256Suite struct {
	compact bool
}

func (goldilocksSHA256Suite) FieldElement(b []byte) []byte {
	out, err := GoldilocksBytes32FromBytes(b)
	if err != nil {
		return make([]byte, 32)
	}

	return out[:]
}

func (goldilocksSHA256Suite) RandomFieldElement() ([]byte, error) {
	out := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, out); err != nil {
		return nil, errors.Wrap(err, "hash: Goldilocks SHA-256 random element failed")
	}

	return out, nil
}

func (goldilocksSHA256Suite) EncodeTokenType(tokenType string) []byte {
	tt := gadgets.GoldilocksSHA256TokenTypeBytes(tokenType)

	return tt[:]
}

func (s goldilocksSHA256Suite) NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error) {
	r, err := GoldilocksBytes32FromBytes(randomness)
	if err != nil {
		return nil, err
	}
	tt := gadgets.GoldilocksSHA256TokenTypeBytes(tokenType)
	var sum [32]byte
	if s.compact {
		sum = gadgets.GoldilocksSHA256CompactNoteCommitment(value, tt, r)
	} else {
		sum = gadgets.GoldilocksSHA256NoteCommitment(value, tt, r)
	}

	return sum[:], nil
}

func (s goldilocksSHA256Suite) TypeCommitment(tokenType string, typeRandomness []byte) ([]byte, error) {
	r, err := GoldilocksBytes32FromBytes(typeRandomness)
	if err != nil {
		return nil, err
	}
	tt := gadgets.GoldilocksSHA256TokenTypeBytes(tokenType)
	var sum [32]byte
	if s.compact {
		sum = gadgets.GoldilocksSHA256CompactTypeCommitment(tt, r)
	} else {
		sum = gadgets.GoldilocksSHA256TypeCommitment(tt, r)
	}

	return sum[:], nil
}

func (goldilocksSHA256Suite) ValueHash([]byte, []byte) ([]byte, error) {
	return nil, errors.New("hash: ZKAT-DLOG migration ValueHash is unsupported on Goldilocks")
}

func (goldilocksSHA256Suite) ValueHashUint64(uint64, []byte) ([]byte, error) {
	return nil, errors.New("hash: ZKAT-DLOG migration ValueHashUint64 is unsupported on Goldilocks")
}

func (goldilocksSHA256Suite) ZeroValueHash() ([]byte, error) {
	return nil, errors.New("hash: ZKAT-DLOG migration ZeroValueHash is unsupported on Goldilocks")
}
