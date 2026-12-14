/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package poseidon2

import (
	"crypto/sha256"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381fr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	poseidon2bn254 "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2/bn254"
)

// tokenTypeDomain separates the token-type encoding from every other use of
// SHA-256 in the protocol.
const tokenTypeDomain = "zkatsnark/token-type/v1" //nolint:gosec // G101: domain separation tag, not a credential

// TokenTypeEncodingLen is the byte length of the token-type encoding: 248 bits,
// strictly below the scalar-field modulus of every supported curve (BN254 and
// BLS12-381 both have moduli above 2^253), so the encoding is always canonical
// and never reduced.
const TokenTypeEncodingLen = 31

// Spec-recommended Poseidon2 parameters (ePrint 2023/323, Table 1) for
// 254–255-bit prime fields at 128-bit security with S-box d=5:
// rF=8 (includes +2 full-round margin), rP=56 (includes +7.5% partial-round margin).
const (
	CompressWidth         = 2
	NoteCompressWidth     = 3
	CompressFullRounds    = 8
	CompressPartialRounds = 56
)

// DomainValueHashShift returns (1 << 251) | (1 << 64) as a fresh *big.Int.
// Adding this constant to a 64-bit Value packs the domain tag into the upper
// bits of the scalar field element at zero extra circuit constraints, keeping
// ValueHash inputs strictly disjoint from TokenType (< 2^248) and from
// NoteCommitment (which uses DomainNoteCommitShift).
func DomainValueHashShift() *big.Int {
	return new(big.Int).Or(
		new(big.Int).Lsh(big.NewInt(1), 251),
		new(big.Int).Lsh(big.NewInt(1), 64),
	)
}

// DomainNoteCommitShift returns (1 << 251) | (2 << 64) as a fresh *big.Int.
// Adding this constant to a 64-bit Value domain-separates NoteCommitment from
// ValueHash and TypeCommitment at zero extra circuit constraints.
func DomainNoteCommitShift() *big.Int {
	return new(big.Int).Or(
		new(big.Int).Lsh(big.NewInt(1), 251),
		new(big.Int).Lsh(big.NewInt(2), 64),
	)
}

// TokenTypeBytes maps a token type string to the TokenTypeEncodingLen-byte
// big-endian integer that represents it in note and type commitments.
func TokenTypeBytes(tokenType string) []byte {
	h := sha256.New()
	h.Write([]byte(tokenTypeDomain))
	h.Write([]byte(tokenType))

	return h.Sum(nil)[:TokenTypeEncodingLen]
}

// Suite is the curve-independent, byte-oriented view of the scalar-field
// operations needed to build note, type, and value commitments.
type Suite interface {
	// FieldElement reduces arbitrary-length big-endian bytes into the scalar
	// field and returns the canonical 32-byte big-endian encoding.
	FieldElement(b []byte) []byte
	// RandomFieldElement returns a uniform random field element.
	RandomFieldElement() ([]byte, error)
	// EncodeTokenType maps a token type string to a field element via TokenTypeBytes.
	EncodeTokenType(tokenType string) []byte
	// TypeCommitment returns Compress(EncodeTokenType(tokenType), randomness).
	TypeCommitment(tokenType string, randomness []byte) ([]byte, error)
	// NoteCommitment returns NoteCompress(value + DomainNoteCommitShift, EncodeTokenType(tokenType), randomness).
	NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error)
	// ValueHash returns Compress(value + DomainValueHashShift, salt).
	ValueHash(value []byte, salt []byte) ([]byte, error)
	// ValueHashUint64 returns Compress(value + DomainValueHashShift, salt) for a uint64 leaf value.
	ValueHashUint64(value uint64, salt []byte) ([]byte, error)
	// ZeroValueHash returns Compress(DomainValueHashShift, 0).
	ZeroValueHash() ([]byte, error)
}

type field[E any] interface {
	*E
	SetUint64(uint64) *E
	SetBytes([]byte) *E
	SetBigInt(*big.Int) *E
	Add(*E, *E) *E
	SetRandom() (*E, error)
	Marshal() []byte
}

// ForCurve returns the Suite of the given pairing curve's scalar field.
//
//nolint:ireturn // callers must stay curve-agnostic; the concrete types differ per curve
func ForCurve(id ecc.ID) (Suite, error) {
	switch id {
	case ecc.BLS12_381:
		return newSuite[bls12381fr.Element, *bls12381fr.Element](Compress, NoteCompress), nil
	case ecc.BN254:
		return newSuite[bn254fr.Element, *bn254fr.Element](poseidon2bn254.Compress, poseidon2bn254.NoteCompress), nil
	default:
		return nil, errors.Errorf("poseidon2: unsupported curve %s", id)
	}
}

type suite[E any, PE field[E]] struct {
	compress     func(E, E) E
	noteCompress func(E, E, E) E
	domVH        E
	domNC        E
}

func newSuite[E any, PE field[E]](compress func(E, E) E, noteCompress func(E, E, E) E) suite[E, PE] {
	var domVH, domNC E
	PE(&domVH).SetBigInt(DomainValueHashShift())
	PE(&domNC).SetBigInt(DomainNoteCommitShift())

	return suite[E, PE]{
		compress:     compress,
		noteCompress: noteCompress,
		domVH:        domVH,
		domNC:        domNC,
	}
}

func (s suite[E, PE]) element(b []byte) E {
	var e E
	PE(&e).SetBytes(b)

	return e
}

// FieldElement implements Suite.
func (s suite[E, PE]) FieldElement(b []byte) []byte {
	e := s.element(b)

	return PE(&e).Marshal()
}

// RandomFieldElement implements Suite.
func (s suite[E, PE]) RandomFieldElement() ([]byte, error) {
	var e E
	if _, err := PE(&e).SetRandom(); err != nil {
		return nil, errors.Wrapf(err, "poseidon2: randomness generation failed")
	}

	return PE(&e).Marshal(), nil
}

// EncodeTokenType implements Suite.
func (s suite[E, PE]) EncodeTokenType(tokenType string) []byte {
	return s.FieldElement(TokenTypeBytes(tokenType))
}

// TypeCommitment implements Suite.
func (s suite[E, PE]) TypeCommitment(tokenType string, randomness []byte) ([]byte, error) {
	h := s.compress(s.element(TokenTypeBytes(tokenType)), s.element(randomness))

	return PE(&h).Marshal(), nil
}

// NoteCommitment implements Suite.
func (s suite[E, PE]) NoteCommitment(value uint64, tokenType string, randomness []byte) ([]byte, error) {
	var v, tagged E
	PE(&v).SetUint64(value)
	PE(&tagged).Add(&v, &s.domNC)
	h := s.noteCompress(tagged, s.element(TokenTypeBytes(tokenType)), s.element(randomness))

	return PE(&h).Marshal(), nil
}

// ValueHash implements Suite.
func (s suite[E, PE]) ValueHash(value []byte, salt []byte) ([]byte, error) {
	v := s.element(value)
	var tagged E
	PE(&tagged).Add(&v, &s.domVH)
	h := s.compress(tagged, s.element(salt))

	return PE(&h).Marshal(), nil
}

// ValueHashUint64 implements Suite.
func (s suite[E, PE]) ValueHashUint64(value uint64, salt []byte) ([]byte, error) {
	var v, tagged E
	PE(&v).SetUint64(value)
	PE(&tagged).Add(&v, &s.domVH)
	h := s.compress(tagged, s.element(salt))

	return PE(&h).Marshal(), nil
}

// ZeroValueHash implements Suite.
func (s suite[E, PE]) ZeroValueHash() ([]byte, error) {
	var zero E
	h := s.compress(s.domVH, zero)

	return PE(&h).Marshal(), nil
}
