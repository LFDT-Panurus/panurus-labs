/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package ephem provides ephemeral post-quantum digital signatures (ML-DSA-65
// and ML-DSA-44) for pqidemix spend authorization. All sign and verify entry
// points pre-hash messages with a domain-separated SHA-256 digest
// ("pqidemix/ephem/sha256-prehash/v1" || SHA-256(msg)) before invoking ML-DSA
// (non-standard wire format relative to raw FIPS 204 / HashML-DSA).
package ephem

import (
	"bytes"
	"crypto/rand"
	"runtime"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// AlgMLDSA65 identifies FIPS 204 ML-DSA-65 (NIST Level 3, recommended default).
	AlgMLDSA65 uint8 = 0x01
	// AlgMLDSA44 identifies FIPS 204 ML-DSA-44 (NIST Level 2, optional).
	AlgMLDSA44 uint8 = 0x02

	// MaxContextLen is the maximum FIPS 204 ML-DSA context length in bytes.
	MaxContextLen = 255
)

var (
	// ErrUnsupportedAlg is returned when an algorithm identifier is not recognized.
	ErrUnsupportedAlg = errors.New("ephem: unsupported algorithm")
	// ErrInvalidKey is returned when a seed or public key has an invalid length.
	ErrInvalidKey = errors.New("ephem: invalid key")
	// ErrInvalidSignature is returned when a signature has an invalid length or fails verification.
	ErrInvalidSignature = errors.New("ephem: invalid signature")
	// ErrInvalidContext is returned when a context string exceeds MaxContextLen bytes.
	ErrInvalidContext = errors.New("ephem: context too long")
	// ErrClosed is returned when a Signer is used after Close.
	ErrClosed = errors.New("ephem: signer closed")
)

// ValidateAlgID reports whether id is a supported ephemeral signature algorithm.
func ValidateAlgID(id uint8) error {
	switch id {
	case AlgMLDSA65, AlgMLDSA44:
		return nil
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", id)
	}
}

// PubKeyLen returns the serialized public key length in bytes for algorithm id.
func PubKeyLen(id uint8) (int, error) {
	switch id {
	case AlgMLDSA65:
		return mldsa65.PublicKeySize, nil
	case AlgMLDSA44:
		return mldsa44.PublicKeySize, nil
	default:
		return 0, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", id)
	}
}

// SigLen returns the serialized signature length in bytes for algorithm id.
func SigLen(id uint8) (int, error) {
	switch id {
	case AlgMLDSA65:
		return mldsa65.SignatureSize, nil
	case AlgMLDSA44:
		return mldsa44.SignatureSize, nil
	default:
		return 0, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", id)
	}
}

// SeedLen returns the private seed length in bytes for algorithm id (32 bytes
// for both ML-DSA-65 and ML-DSA-44).
func SeedLen(id uint8) (int, error) {
	switch id {
	case AlgMLDSA65:
		return mldsa65.SeedSize, nil
	case AlgMLDSA44:
		return mldsa44.SeedSize, nil
	default:
		return 0, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", id)
	}
}

// KeyGen generates a fresh 32-byte random seed and derives the corresponding
// ML-DSA public key for algID.
func KeyGen(algID uint8) (seed []byte, epk []byte, err error) {
	seedLen, err := SeedLen(algID)
	if err != nil {
		return nil, nil, err
	}
	seed = make([]byte, seedLen)
	if _, err := rand.Read(seed); err != nil {
		wipeBytes(seed)

		return nil, nil, errors.Wrap(err, "ephem: failed to read random seed")
	}
	epk, err = PublicKeyFromSeed(algID, seed)
	if err != nil {
		wipeBytes(seed)

		return nil, nil, err
	}

	return seed, epk, nil
}

// KeyGenWithSigner generates a fresh 32-byte random seed and expands it once
// into both the serialized public key and a ready-to-use Signer. The caller
// remains responsible for wiping seed and closing the returned Signer.
func KeyGenWithSigner(algID uint8) (seed []byte, epk []byte, signer *Signer, err error) {
	seedLen, err := SeedLen(algID)
	if err != nil {
		return nil, nil, nil, err
	}
	seed = make([]byte, seedLen)
	if _, err := rand.Read(seed); err != nil {
		wipeBytes(seed)

		return nil, nil, nil, errors.Wrap(err, "ephem: failed to read random seed")
	}
	switch algID {
	case AlgMLDSA65:
		pk, sk, err := mldsa65ExpandKeyPair(seed)
		if err != nil {
			wipeBytes(seed)

			return nil, nil, nil, err
		}

		return seed, pk, &Signer{algID: algID, sk65: sk}, nil
	case AlgMLDSA44:
		pk, sk, err := mldsa44ExpandKeyPair(seed)
		if err != nil {
			wipeBytes(seed)

			return nil, nil, nil, err
		}

		return seed, pk, &Signer{algID: algID, sk44: sk}, nil
	default:
		wipeBytes(seed)

		return nil, nil, nil, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// NewSignerChecked expands seed once, verifies that the derived public key
// matches expectedEPK, and returns a Signer. If the public key does not match,
// the expanded private key is wiped and ErrInvalidKey is returned.
func NewSignerChecked(algID uint8, seed, expectedEPK []byte) (*Signer, error) {
	switch algID {
	case AlgMLDSA65:
		sk, err := mldsa65ExpandKeyPairCheck(seed, expectedEPK)
		if err != nil {
			return nil, err
		}

		return &Signer{algID: algID, sk65: sk}, nil
	case AlgMLDSA44:
		sk, err := mldsa44ExpandKeyPairCheck(seed, expectedEPK)
		if err != nil {
			return nil, err
		}

		return &Signer{algID: algID, sk44: sk}, nil
	default:
		return nil, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// SignCheckedTo expands seed once, verifies that the derived public key matches
// expectedEPK, writes a hedged ML-DSA signature over the domain-separated
// SHA-256 pre-hash of msg with context ctx directly into dst, and wipes the
// expanded private key before returning.
func SignCheckedTo(algID uint8, seed, expectedEPK, ctx, msg, dst []byte) error {
	if len(ctx) > MaxContextLen {
		return errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}
	switch algID {
	case AlgMLDSA65:
		sk, err := mldsa65ExpandKeyPairCheck(seed, expectedEPK)
		if err != nil {
			return err
		}
		defer wipeMLDSA65Key(sk)

		return mldsa65SignWithKeyTo(sk, ctx, msg, dst)
	case AlgMLDSA44:
		sk, err := mldsa44ExpandKeyPairCheck(seed, expectedEPK)
		if err != nil {
			return err
		}
		defer wipeMLDSA44Key(sk)

		return mldsa44SignWithKeyTo(sk, ctx, msg, dst)
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// ParsedPublicKey holds an immutable unpacked ML-DSA public key (public data
// only, no secrets) safe for concurrent Verify calls without per-call matrix
// expansion.
type ParsedPublicKey struct {
	algID uint8
	raw   []byte
	pk65  *mldsa65.PublicKey
	pk44  *mldsa44.PublicKey
}

// ParsePublicKey unpacks a serialized ML-DSA public key for repeated concurrent
// verification.
func ParsePublicKey(algID uint8, epk []byte) (*ParsedPublicKey, error) {
	switch algID {
	case AlgMLDSA65:
		if len(epk) != mldsa65.PublicKeySize {
			return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-65 public key length %d != %d", len(epk), mldsa65.PublicKeySize)
		}
		var pkBuf [mldsa65.PublicKeySize]byte
		copy(pkBuf[:], epk)
		pk := new(mldsa65.PublicKey)
		pk.Unpack(&pkBuf)
		clearAVXState()

		return &ParsedPublicKey{algID: algID, raw: bytes.Clone(epk), pk65: pk}, nil
	case AlgMLDSA44:
		if len(epk) != mldsa44.PublicKeySize {
			return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-44 public key length %d != %d", len(epk), mldsa44.PublicKeySize)
		}
		var pkBuf [mldsa44.PublicKeySize]byte
		copy(pkBuf[:], epk)
		pk := new(mldsa44.PublicKey)
		pk.Unpack(&pkBuf)
		clearAVXState()

		return &ParsedPublicKey{algID: algID, raw: bytes.Clone(epk), pk44: pk}, nil
	default:
		return nil, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// Matches reports whether p was parsed from the exact algorithm ID and bytes.
func (p *ParsedPublicKey) Matches(algID uint8, epk []byte) bool {
	return p != nil && p.algID == algID && bytes.Equal(p.raw, epk)
}

// Verify checks sig over the domain-separated SHA-256 pre-hash of msg with
// context ctx under the parsed key.
func (p *ParsedPublicKey) Verify(ctx, msg, sig []byte) error {
	if p == nil {
		return errors.Wrap(ErrInvalidKey, "ephem: nil parsed public key")
	}
	if len(ctx) > MaxContextLen {
		return errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}
	switch p.algID {
	case AlgMLDSA65:
		if len(sig) != mldsa65.SignatureSize {
			return errors.Wrapf(ErrInvalidSignature, "ML-DSA-65 signature length %d != %d", len(sig), mldsa65.SignatureSize)
		}
		ph := prehashMsg(msg)
		ok := mldsa65.Verify(p.pk65, ph[:], ctx, sig)
		clearAVXState()
		if !ok {
			return errors.Wrap(ErrInvalidSignature, "ML-DSA-65 verification failed")
		}

		return nil
	case AlgMLDSA44:
		if len(sig) != mldsa44.SignatureSize {
			return errors.Wrapf(ErrInvalidSignature, "ML-DSA-44 signature length %d != %d", len(sig), mldsa44.SignatureSize)
		}
		ph := prehashMsg(msg)
		ok := mldsa44.Verify(p.pk44, ph[:], ctx, sig)
		clearAVXState()
		if !ok {
			return errors.Wrap(ErrInvalidSignature, "ML-DSA-44 verification failed")
		}

		return nil
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", p.algID)
	}
}

// PublicKeyFromSeed deterministically derives the serialized public key from a
// 32-byte ML-DSA seed.
func PublicKeyFromSeed(algID uint8, seed []byte) ([]byte, error) {
	switch algID {
	case AlgMLDSA65:
		return mldsa65PubKeyFromSeed(seed)
	case AlgMLDSA44:
		return mldsa44PubKeyFromSeed(seed)
	default:
		return nil, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// Sign expands seed, signs the domain-separated SHA-256 pre-hash of msg with
// context ctx, and wipes the expanded key before returning.
func Sign(algID uint8, seed []byte, ctx, msg []byte) ([]byte, error) {
	if len(ctx) > MaxContextLen {
		return nil, errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}
	switch algID {
	case AlgMLDSA65:
		return mldsa65Sign(seed, ctx, msg)
	case AlgMLDSA44:
		return mldsa44Sign(seed, ctx, msg)
	default:
		return nil, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// Verify checks that sig is a valid signature over the domain-separated SHA-256
// pre-hash of msg with context ctx under public key epk for algorithm algID.
func Verify(algID uint8, epk, ctx, msg, sig []byte) error {
	if len(ctx) > MaxContextLen {
		return errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}
	switch algID {
	case AlgMLDSA65:
		return mldsa65Verify(epk, ctx, msg, sig)
	case AlgMLDSA44:
		return mldsa44Verify(epk, ctx, msg, sig)
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// Signer holds a cached expanded ML-DSA private key for fast repeated signing.
// Sign may be called concurrently; Close wipes the expanded key material and
// waits for in-flight Sign calls to finish.
type Signer struct {
	mu     sync.RWMutex
	algID  uint8
	sk65   *mldsa65.PrivateKey
	sk44   *mldsa44.PrivateKey
	closed bool
}

// NewSigner expands seed into a Signer for algID. The caller remains
// responsible for wiping seed after NewSigner returns.
func NewSigner(algID uint8, seed []byte) (*Signer, error) {
	switch algID {
	case AlgMLDSA65:
		sk, err := mldsa65ExpandPrivateKey(seed)
		if err != nil {
			return nil, err
		}

		return &Signer{algID: algID, sk65: sk}, nil
	case AlgMLDSA44:
		sk, err := mldsa44ExpandPrivateKey(seed)
		if err != nil {
			return nil, err
		}

		return &Signer{algID: algID, sk44: sk}, nil
	default:
		return nil, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

// SignTo signs the domain-separated SHA-256 pre-hash of msg with context ctx
// using the cached expanded key, writing the signature directly into dst
// (which must have length SigLen(algID)).
func (s *Signer) SignTo(ctx, msg, dst []byte) error {
	if s == nil {
		return ErrClosed
	}
	if len(ctx) > MaxContextLen {
		return errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	switch s.algID {
	case AlgMLDSA65:
		return mldsa65SignWithKeyTo(s.sk65, ctx, msg, dst)
	case AlgMLDSA44:
		return mldsa44SignWithKeyTo(s.sk44, ctx, msg, dst)
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", s.algID)
	}
}

// Sign signs the domain-separated SHA-256 pre-hash of msg with context ctx
// using the cached expanded key.
func (s *Signer) Sign(ctx, msg []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrClosed
	}
	if len(ctx) > MaxContextLen {
		return nil, errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrClosed
	}
	switch s.algID {
	case AlgMLDSA65:
		return mldsa65SignWithKey(s.sk65, ctx, msg)
	case AlgMLDSA44:
		return mldsa44SignWithKey(s.sk44, ctx, msg)
	default:
		return nil, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", s.algID)
	}
}

// Close wipes the cached expanded private key and marks the Signer closed.
// It is idempotent and safe to call on a nil Signer.
func (s *Signer) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	wipeMLDSA65Key(s.sk65)
	s.sk65 = nil
	wipeMLDSA44Key(s.sk44)
	s.sk44 = nil
	s.closed = true
}

func wipeBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
