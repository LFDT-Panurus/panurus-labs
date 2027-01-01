/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package ephem provides ephemeral post-quantum digital signatures (ML-DSA-65
// and ML-DSA-44) for pqidemix spend authorization. By default it uses
// cloudflare/circl (AVX2-accelerated on amd64); build with -tags stdlib_mldsa
// to use Go 1.27's standard library crypto/mldsa instead (zero circl runtime
// code and zero >32 KB public-key unpack allocations). All sign and verify entry
// points pre-hash messages with a domain-separated SHA-256 digest
// ("pqidemix/ephem/sha256-prehash/v1" || SHA-256(msg)) before invoking ML-DSA
// (non-standard wire format relative to raw FIPS 204 / HashML-DSA).
package ephem

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"runtime"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

const (
	// AlgMLDSA65 identifies FIPS 204 ML-DSA-65 (NIST Level 3, recommended default).
	AlgMLDSA65 uint8 = 0x01
	// AlgMLDSA44 identifies FIPS 204 ML-DSA-44 (NIST Level 2, optional).
	AlgMLDSA44 uint8 = 0x02

	// MaxContextLen is the maximum FIPS 204 ML-DSA context length in bytes.
	MaxContextLen = 255

	// prehashDomain domain-separates SHA-256 pre-hashed messages passed into
	// ML-DSA-65 / ML-DSA-44. Pre-hashing with SHA-256 leverages hardware
	// SHA-NI / ARMv8 SHA2 (~10x faster than scalar SHAKE256 on ~400 KiB
	// TokenRequests) while keeping the ML-DSA input fixed at 64 bytes.
	prehashDomain = "pqidemix/ephem/sha256-prehash/v1"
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

func prehashMsg(msg []byte) [len(prehashDomain) + sha256.Size]byte {
	// Clear dirty AVX/AVX-512 upper register state (e.g. from circl's
	// pk.Unpack) before entering Go's legacy-SSE SHA-NI block routine,
	// avoiding AVX-to-SSE transition stalls on Intel x86-64 CPUs.
	clearAVXState()
	var out [len(prehashDomain) + sha256.Size]byte
	copy(out[:], prehashDomain)
	sum := sha256.Sum256(msg)
	copy(out[len(prehashDomain):], sum[:])

	return out
}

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
	return backendPubKeyLen(id)
}

// SigLen returns the serialized signature length in bytes for algorithm id.
func SigLen(id uint8) (int, error) {
	return backendSigLen(id)
}

// SeedLen returns the private seed length in bytes for algorithm id (32 bytes
// for both ML-DSA-65 and ML-DSA-44).
func SeedLen(id uint8) (int, error) {
	return backendSeedLen(id)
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
	pk, sk, err := backendExpandKeyPair(algID, seed)
	if err != nil {
		wipeBytes(seed)

		return nil, nil, nil, err
	}

	return seed, pk, &Signer{algID: algID, sk: sk}, nil
}

// NewSignerChecked expands seed once, verifies that the derived public key
// matches expectedEPK, and returns a Signer. If the public key does not match,
// the expanded private key is wiped and ErrInvalidKey is returned.
func NewSignerChecked(algID uint8, seed, expectedEPK []byte) (*Signer, error) {
	sk, err := backendExpandKeyPairCheck(algID, seed, expectedEPK)
	if err != nil {
		return nil, err
	}

	return &Signer{algID: algID, sk: sk}, nil
}

// SignCheckedTo expands seed once, verifies that the derived public key matches
// expectedEPK, writes a hedged ML-DSA signature over the domain-separated
// SHA-256 pre-hash of msg with context ctx directly into dst, and wipes the
// expanded private key before returning.
func SignCheckedTo(algID uint8, seed, expectedEPK, ctx, msg, dst []byte) error {
	if len(ctx) > MaxContextLen {
		return errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}
	sk, err := backendExpandKeyPairCheck(algID, seed, expectedEPK)
	if err != nil {
		return err
	}
	defer backendWipeKey(sk)

	return backendSignWithKeyTo(sk, ctx, msg, dst)
}

// ParsedPublicKey holds an immutable unpacked ML-DSA public key (public data
// only, no secrets) safe for concurrent Verify calls without per-call decoding.
type ParsedPublicKey struct {
	algID uint8
	raw   []byte
	pk    backendPublicKey
}

// ParsePublicKey unpacks a serialized ML-DSA public key for repeated concurrent
// verification.
func ParsePublicKey(algID uint8, epk []byte) (*ParsedPublicKey, error) {
	pk, err := backendParsePublicKey(algID, epk)
	if err != nil {
		return nil, err
	}

	return &ParsedPublicKey{algID: algID, raw: bytes.Clone(epk), pk: pk}, nil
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

	return backendVerifyParsed(p.algID, p.pk, ctx, msg, sig)
}

// PublicKeyFromSeed deterministically derives the serialized public key from a
// 32-byte ML-DSA seed.
func PublicKeyFromSeed(algID uint8, seed []byte) ([]byte, error) {
	return backendPubKeyFromSeed(algID, seed)
}

// Sign expands seed, signs the domain-separated SHA-256 pre-hash of msg with
// context ctx, and wipes the expanded key before returning.
func Sign(algID uint8, seed []byte, ctx, msg []byte) ([]byte, error) {
	if len(ctx) > MaxContextLen {
		return nil, errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}

	return backendSign(algID, seed, ctx, msg)
}

// Verify checks that sig is a valid signature over the domain-separated SHA-256
// pre-hash of msg with context ctx under public key epk for algorithm algID.
func Verify(algID uint8, epk, ctx, msg, sig []byte) error {
	if len(ctx) > MaxContextLen {
		return errors.Wrapf(ErrInvalidContext, "len(ctx)=%d > %d", len(ctx), MaxContextLen)
	}

	return backendVerify(algID, epk, ctx, msg, sig)
}

// Signer holds a cached expanded ML-DSA private key for fast repeated signing.
// Sign may be called concurrently; Close wipes the expanded key material and
// waits for in-flight Sign calls to finish.
type Signer struct {
	mu     sync.RWMutex
	algID  uint8
	sk     backendPrivateKey
	closed bool
}

// NewSigner expands seed into a Signer for algID. The caller remains
// responsible for wiping seed after NewSigner returns.
func NewSigner(algID uint8, seed []byte) (*Signer, error) {
	sk, err := backendExpandPrivateKey(algID, seed)
	if err != nil {
		return nil, err
	}

	return &Signer{algID: algID, sk: sk}, nil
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

	return backendSignWithKeyTo(s.sk, ctx, msg, dst)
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

	return backendSignWithKey(s.sk, ctx, msg)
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
	backendWipeKey(s.sk)
	s.sk = backendPrivateKey{}
	s.closed = true
}

func wipeBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
