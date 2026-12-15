/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package hash provides curve- and commitment-scheme-independent native Go
// implementations of the scalar-field commitment operations used by the
// zkatsnark driver (NoteCommitment, ValueHash, TypeCommitment).
//
// Supported hash functions:
//   - "poseidon2" (default): width-2 / width-3 Poseidon2 Davies-Meyer compression
//   - "mimc": gnark-crypto MiMC over the curve's scalar field
//   - "sha256": SHA-256 over canonical 32-byte big-endian field elements, digest reduced mod r
//   - "sha3": SHA3-256 over canonical 32-byte big-endian field elements, digest reduced mod r
//   - "keccak256": legacy Keccak-256 over canonical 32-byte big-endian field elements, digest reduced mod r
//
// Every Suite returned by For must match the corresponding in-circuit gadget
// in circuit/gadgets bit-for-bit.
package hash

import (
	"crypto/sha256"
	stdhash "hash"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381fr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	bls12381mimc "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254mimc "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"golang.org/x/crypto/sha3"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

// Suite is the curve- and commitment-scheme-independent, byte-oriented view of the
// scalar-field operations needed to build note, type, and value commitments.
type Suite = poseidon2.Suite

type field[E any] interface {
	*E
	SetUint64(uint64) *E
	SetBytes([]byte) *E
	SetBigInt(*big.Int) *E
	Add(*E, *E) *E
	SetRandom() (*E, error)
	Marshal() []byte
}

// For returns the Suite for the given pairing curve and hash function.
// An empty hashFunc selects params.DefaultCommitmentScheme ("poseidon2").
//
//nolint:ireturn // callers stay curve- and hash-agnostic; concrete types differ per (curve, hash)
func For(curve ecc.ID, hashFunc string) (Suite, error) {
	if hashFunc == "" {
		hashFunc = params.DefaultCommitmentScheme
	}
	hf, err := params.ParseCommitmentScheme(hashFunc)
	if err != nil {
		return nil, errors.Wrap(err, "hash")
	}

	if hf == params.CommitmentPoseidon2 {
		return poseidon2.ForCurve(curve)
	}
	if hf == params.CommitmentPedersen {
		es, err := edwards.ForCurve(curve)
		if err != nil {
			return nil, errors.Wrap(err, "hash")
		}

		return pedersenSuite{es: es}, nil
	}

	switch curve {
	case ecc.BLS12_381:
		return newHasherSuite[bls12381fr.Element, *bls12381fr.Element](hf, func() stdhash.Hash { return bls12381mimc.NewMiMC() })
	case ecc.BN254:
		return newHasherSuite[bn254fr.Element, *bn254fr.Element](hf, func() stdhash.Hash { return bn254mimc.NewMiMC() })
	default:
		return nil, errors.Errorf("hash: unsupported curve %s", curve)
	}
}

func newHasherSuite[E any, PE field[E]](hf string, newMiMC func() stdhash.Hash) (hasherSuite[E, PE], error) {
	var newHash func() stdhash.Hash
	switch hf {
	case params.CommitmentMiMC:
		newHash = newMiMC
	case params.CommitmentSHA256:
		newHash = sha256.New
	case params.CommitmentSHA3:
		newHash = sha3.New256
	case params.CommitmentKeccak256:
		newHash = sha3.NewLegacyKeccak256
	default:
		return hasherSuite[E, PE]{}, errors.Errorf("hash: unsupported hash function %q", hf)
	}

	var domVH, domNC E
	PE(&domVH).SetBigInt(poseidon2.DomainValueHashShift())
	PE(&domNC).SetBigInt(poseidon2.DomainNoteCommitShift())

	return hasherSuite[E, PE]{
		newHash: newHash,
		domVH:   domVH,
		domNC:   domNC,
	}, nil
}

type hasherSuite[E any, PE field[E]] struct {
	newHash func() stdhash.Hash
	domVH   E
	domNC   E
}

func (s hasherSuite[E, PE]) element(b []byte) E {
	var e E
	PE(&e).SetBytes(b)

	return e
}

func (s hasherSuite[E, PE]) hashElements(elems ...E) ([]byte, error) {
	h := s.newHash()
	for i := range elems {
		if _, err := h.Write(PE(&elems[i]).Marshal()); err != nil {
			return nil, errors.Wrap(err, "hash: write failed")
		}
	}
	var out E
	PE(&out).SetBytes(h.Sum(nil))

	return PE(&out).Marshal(), nil
}

// FieldElement implements Suite.
func (s hasherSuite[E, PE]) FieldElement(b []byte) []byte {
	e := s.element(b)

	return PE(&e).Marshal()
}

// RandomFieldElement implements Suite.
func (s hasherSuite[E, PE]) RandomFieldElement() ([]byte, error) {
	var e E
	if _, err := PE(&e).SetRandom(); err != nil {
		return nil, errors.Wrap(err, "hash: randomness generation failed")
	}

	return PE(&e).Marshal(), nil
}

// EncodeTokenType implements Suite.
func (s hasherSuite[E, PE]) EncodeTokenType(tokenType string) []byte {
	return s.FieldElement(poseidon2.TokenTypeBytes(tokenType))
}

// TypeCommitment implements Suite.
func (s hasherSuite[E, PE]) TypeCommitment(tokenType string, randomness []byte) ([]byte, error) {
	return s.hashElements(s.element(poseidon2.TokenTypeBytes(tokenType)), s.element(randomness))
}

// NoteCommitment implements Suite.
func (s hasherSuite[E, PE]) NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error) {
	var v, tagged E
	PE(&v).SetUint64(value)
	PE(&tagged).Add(&v, &s.domNC)

	return s.hashElements(tagged, s.element(poseidon2.TokenTypeBytes(tokenType)), s.element(randomness))
}

// ValueHash implements Suite.
func (s hasherSuite[E, PE]) ValueHash(value []byte, salt []byte) ([]byte, error) {
	v := s.element(value)
	var tagged E
	PE(&tagged).Add(&v, &s.domVH)

	return s.hashElements(tagged, s.element(salt))
}

// ValueHashUint64 implements Suite.
func (s hasherSuite[E, PE]) ValueHashUint64(value uint64, salt []byte) ([]byte, error) {
	var v, tagged E
	PE(&v).SetUint64(value)
	PE(&tagged).Add(&v, &s.domVH)

	return s.hashElements(tagged, s.element(salt))
}

// ZeroValueHash implements Suite.
func (s hasherSuite[E, PE]) ZeroValueHash() ([]byte, error) {
	var zero E

	return s.hashElements(s.domVH, zero)
}

// pedersenSuite adapts an edwards.Suite to hash.Suite, returning 64-byte raw
// X || Y twisted Edwards points for NoteCommitment, TypeCommitment, and ValueHash.
type pedersenSuite struct {
	es edwards.Suite
}

func (s pedersenSuite) FieldElement(b []byte) []byte {
	return s.es.FieldElement(b)
}

func (s pedersenSuite) RandomFieldElement() ([]byte, error) {
	return s.es.RandomScalar()
}

func (s pedersenSuite) EncodeTokenType(tokenType string) []byte {
	return s.es.FieldElement(poseidon2.TokenTypeBytes(tokenType))
}

func (s pedersenSuite) TypeCommitment(tokenType string, randomness []byte) ([]byte, error) {
	return s.es.TypeCommit(poseidon2.TokenTypeBytes(tokenType), randomness), nil
}

func (s pedersenSuite) NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error) {
	return s.es.NoteCommit(value, poseidon2.TokenTypeBytes(tokenType), randomness), nil
}

func (s pedersenSuite) ValueHash(value []byte, salt []byte) ([]byte, error) {
	return s.es.ValueCommit(value, salt), nil
}

func (s pedersenSuite) ValueHashUint64(value uint64, salt []byte) ([]byte, error) {
	return s.es.ValueCommitUint64(value, salt), nil
}

func (s pedersenSuite) ZeroValueHash() ([]byte, error) {
	return s.es.ZeroValueCommit(), nil
}
