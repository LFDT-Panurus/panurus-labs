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
//   - "sha256-compact": 1-block (<=55B) domain-separated SHA-256 over value(8B), low 26B of tokenType (208 bits, 104-bit collision resistance; top bits ignored), and low 20B of randomness/salt (160 bits), digest reduced mod r
//   - "sha256-binius": Corollary-56 97B/65B domain-separated SHA-256 with raw unreduced 32-byte digests for ProofSystem "binius64"
//   - "sha3": SHA3-256 over canonical 32-byte big-endian field elements, digest reduced mod r
//   - "keccak256": legacy Keccak-256 over canonical 32-byte big-endian field elements, digest reduced mod r
//
// Every Suite returned by For must match the corresponding in-circuit gadget
// in circuit/gadgets bit-for-bit.
package hash

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	stdhash "hash"
	"io"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381fr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	bls12381mimc "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254mimc "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
	"golang.org/x/crypto/sha3"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	biniusaction "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/action"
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

	if hf == params.CommitmentSHA256Binius {
		return sha256BiniusSuite{}, nil
	}

	if hf == params.CommitmentSHA256Compact {
		switch curve {
		case ecc.BLS12_381:
			return sha256CompactSuite[bls12381fr.Element, *bls12381fr.Element]{}, nil
		case ecc.BN254:
			return sha256CompactSuite[bn254fr.Element, *bn254fr.Element]{}, nil
		default:
			return nil, errors.Errorf("hash: unsupported curve %s", curve)
		}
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

// Compact 1-block SHA-256 domain separation tags and byte widths.
// Every commitment preimage fits in <= 55 bytes (1 SHA-256 block):
//   - NoteCommitment: 0x01 || value(8B BE) || tokenType_low26(26B BE) || randomness_low20(20B BE) = 55B
//   - TypeCommitment: 0x02 || tokenType_low26(26B BE) || randomness_low20(20B BE) = 47B
//   - ValueHash:      0x03 || value(8B BE) || salt_low20(20B BE) = 29B
//
// Security note: truncating tokenType to 208 bits provides 104-bit birthday
// collision resistance (below 128 bits) and ignores the upper 46 bits of the
// field element; within ActionCircuit a single shared TokenType wire binds all
// inputs, outputs, and TypeCommitment together. Randomness/salt is truncated
// to 160 bits (sufficient for 128-bit hiding).
const (
	compactTagNoteCommit byte = 0x01
	compactTagTypeCommit byte = 0x02
	compactTagValueHash  byte = 0x03

	compactTokenTypeBytes  = 26 // 208 bits (low 26 bytes of canonical 32-byte TokenType)
	compactRandomnessBytes = 20 // 160 bits (low 20 bytes of canonical 32-byte Randomness/Salt)
)

type sha256CompactSuite[E any, PE field[E]] struct{}

func (s sha256CompactSuite[E, PE]) element(b []byte) E {
	var e E
	PE(&e).SetBytes(b)

	return e
}

func (s sha256CompactSuite[E, PE]) hashDigest(msg []byte) []byte {
	sum := sha256.Sum256(msg)
	var out E
	PE(&out).SetBytes(sum[:])

	return PE(&out).Marshal()
}

func (s sha256CompactSuite[E, PE]) FieldElement(b []byte) []byte {
	e := s.element(b)

	return PE(&e).Marshal()
}

func (s sha256CompactSuite[E, PE]) RandomFieldElement() ([]byte, error) {
	var e E
	if _, err := PE(&e).SetRandom(); err != nil {
		return nil, errors.Wrap(err, "hash: randomness generation failed")
	}

	return PE(&e).Marshal(), nil
}

func (s sha256CompactSuite[E, PE]) EncodeTokenType(tokenType string) []byte {
	return s.FieldElement(poseidon2.TokenTypeBytes(tokenType))
}

func (s sha256CompactSuite[E, PE]) TypeCommitment(tokenType string, randomness []byte) ([]byte, error) {
	tt := s.element(poseidon2.TokenTypeBytes(tokenType))
	r := s.element(randomness)
	ttBytes := PE(&tt).Marshal()
	rBytes := PE(&r).Marshal()

	var buf [1 + compactTokenTypeBytes + compactRandomnessBytes]byte
	buf[0] = compactTagTypeCommit
	copy(buf[1:1+compactTokenTypeBytes], ttBytes[32-compactTokenTypeBytes:])
	copy(buf[1+compactTokenTypeBytes:], rBytes[32-compactRandomnessBytes:])

	return s.hashDigest(buf[:]), nil
}

func (s sha256CompactSuite[E, PE]) NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error) {
	tt := s.element(poseidon2.TokenTypeBytes(tokenType))
	r := s.element(randomness)
	ttBytes := PE(&tt).Marshal()
	rBytes := PE(&r).Marshal()

	var buf [1 + 8 + compactTokenTypeBytes + compactRandomnessBytes]byte
	buf[0] = compactTagNoteCommit
	binary.BigEndian.PutUint64(buf[1:9], value)
	copy(buf[9:9+compactTokenTypeBytes], ttBytes[32-compactTokenTypeBytes:])
	copy(buf[9+compactTokenTypeBytes:], rBytes[32-compactRandomnessBytes:])

	return s.hashDigest(buf[:]), nil
}

func (s sha256CompactSuite[E, PE]) ValueHash(value []byte, salt []byte) ([]byte, error) {
	v := s.element(value)
	sl := s.element(salt)
	vBytes := PE(&v).Marshal()
	for _, b := range vBytes[:24] {
		if b != 0 {
			return nil, errors.New("hash: sha256-compact ValueHash value exceeds 64 bits")
		}
	}
	slBytes := PE(&sl).Marshal()

	var buf [1 + 8 + compactRandomnessBytes]byte
	buf[0] = compactTagValueHash
	copy(buf[1:9], vBytes[24:32])
	copy(buf[9:], slBytes[32-compactRandomnessBytes:])

	return s.hashDigest(buf[:]), nil
}

func (s sha256CompactSuite[E, PE]) ValueHashUint64(value uint64, salt []byte) ([]byte, error) {
	sl := s.element(salt)
	slBytes := PE(&sl).Marshal()

	var buf [1 + 8 + compactRandomnessBytes]byte
	buf[0] = compactTagValueHash
	binary.BigEndian.PutUint64(buf[1:9], value)
	copy(buf[9:], slBytes[32-compactRandomnessBytes:])

	return s.hashDigest(buf[:]), nil
}

func (s sha256CompactSuite[E, PE]) ZeroValueHash() ([]byte, error) {
	var buf [1 + 8 + compactRandomnessBytes]byte
	buf[0] = compactTagValueHash

	return s.hashDigest(buf[:]), nil
}

// sha256BiniusSuite implements Suite for CommitmentSHA256Binius ("sha256-binius"):
// raw unreduced 32-byte SHA-256 commitments matching Binius64+1 ActionCircuit
// (Corollary-56 97-byte NoteCommitment and 65-byte TypeCommitment).
type sha256BiniusSuite struct{}

func toRaw32(b []byte) [32]byte {
	var out [32]byte
	switch {
	case len(b) == 32:
		copy(out[:], b)
	case len(b) < 32:
		copy(out[32-len(b):], b)
	default:
		out = sha256.Sum256(b)
	}

	return out
}

func (sha256BiniusSuite) FieldElement(b []byte) []byte {
	raw := toRaw32(b)

	return raw[:]
}

func (sha256BiniusSuite) RandomFieldElement() ([]byte, error) {
	out := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, out); err != nil {
		return nil, errors.Wrap(err, "hash: binius64 randomness generation failed")
	}

	return out, nil
}

func (sha256BiniusSuite) EncodeTokenType(tokenType string) []byte {
	raw := toRaw32(poseidon2.TokenTypeBytes(tokenType))

	return raw[:]
}

func (sha256BiniusSuite) TypeCommitment(tokenType string, randomness []byte) ([]byte, error) {
	d := biniusaction.TypeCommitmentBytes(toRaw32(poseidon2.TokenTypeBytes(tokenType)), toRaw32(randomness))

	return d[:], nil
}

func (sha256BiniusSuite) NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error) {
	d := biniusaction.NoteCommitmentBytes(value, toRaw32(poseidon2.TokenTypeBytes(tokenType)), toRaw32(randomness))

	return d[:], nil
}

func (sha256BiniusSuite) ValueHash(value []byte, salt []byte) ([]byte, error) {
	h := sha256.New()
	_, _ = h.Write([]byte{0x13})
	v := toRaw32(value)
	sl := toRaw32(salt)
	_, _ = h.Write(v[:])
	_, _ = h.Write(sl[:])

	return h.Sum(nil), nil
}

func (sha256BiniusSuite) ValueHashUint64(value uint64, salt []byte) ([]byte, error) {
	var v [32]byte
	binary.BigEndian.PutUint64(v[24:32], value)

	return (sha256BiniusSuite{}).ValueHash(v[:], salt)
}

func (sha256BiniusSuite) ZeroValueHash() ([]byte, error) {
	return (sha256BiniusSuite{}).ValueHashUint64(0, nil)
}
