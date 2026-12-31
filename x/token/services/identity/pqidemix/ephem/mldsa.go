/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ephem

import (
	"bytes"
	"crypto/sha256"
	"runtime"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Bounded free-lists for unpacked public key structs (public data only, zero
// secrets) to avoid ~10 KB/op outer struct allocations in circl's
// PublicKey.Unpack under heavy parallel verification.
var (
	mldsa65PKPool = make(chan *mldsa65.PublicKey, 128)
	mldsa44PKPool = make(chan *mldsa44.PublicKey, 128)
)

func getMLDSA65PK() *mldsa65.PublicKey {
	select {
	case pk := <-mldsa65PKPool:
		return pk
	default:
		return new(mldsa65.PublicKey)
	}
}

func putMLDSA65PK(pk *mldsa65.PublicKey) {
	select {
	case mldsa65PKPool <- pk:
	default:
	}
}

func getMLDSA44PK() *mldsa44.PublicKey {
	select {
	case pk := <-mldsa44PKPool:
		return pk
	default:
		return new(mldsa44.PublicKey)
	}
}

func putMLDSA44PK(pk *mldsa44.PublicKey) {
	select {
	case mldsa44PKPool <- pk:
	default:
	}
}

func mldsa65ExpandKeyPair(seed []byte) ([]byte, *mldsa65.PrivateKey, error) {
	if len(seed) != mldsa65.SeedSize {
		return nil, nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-65 seed length %d != %d", len(seed), mldsa65.SeedSize)
	}
	var seedBuf [mldsa65.SeedSize]byte
	copy(seedBuf[:], seed)
	pk, sk := mldsa65.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])

	return pk.Bytes(), sk, nil
}

func mldsa44ExpandKeyPair(seed []byte) ([]byte, *mldsa44.PrivateKey, error) {
	if len(seed) != mldsa44.SeedSize {
		return nil, nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-44 seed length %d != %d", len(seed), mldsa44.SeedSize)
	}
	var seedBuf [mldsa44.SeedSize]byte
	copy(seedBuf[:], seed)
	pk, sk := mldsa44.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])

	return pk.Bytes(), sk, nil
}

func mldsa65ExpandKeyPairCheck(seed, expectedEPK []byte) (*mldsa65.PrivateKey, error) {
	if len(seed) != mldsa65.SeedSize {
		return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-65 seed length %d != %d", len(seed), mldsa65.SeedSize)
	}
	var seedBuf [mldsa65.SeedSize]byte
	copy(seedBuf[:], seed)
	pk, sk := mldsa65.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])
	var pkBuf [mldsa65.PublicKeySize]byte
	pk.Pack(&pkBuf)
	if !bytes.Equal(pkBuf[:], expectedEPK) {
		wipeMLDSA65Key(sk)

		return nil, errors.Wrap(ErrInvalidKey, "ephem: derived ML-DSA-65 public key mismatch")
	}

	return sk, nil
}

func mldsa44ExpandKeyPairCheck(seed, expectedEPK []byte) (*mldsa44.PrivateKey, error) {
	if len(seed) != mldsa44.SeedSize {
		return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-44 seed length %d != %d", len(seed), mldsa44.SeedSize)
	}
	var seedBuf [mldsa44.SeedSize]byte
	copy(seedBuf[:], seed)
	pk, sk := mldsa44.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])
	var pkBuf [mldsa44.PublicKeySize]byte
	pk.Pack(&pkBuf)
	if !bytes.Equal(pkBuf[:], expectedEPK) {
		wipeMLDSA44Key(sk)

		return nil, errors.Wrap(ErrInvalidKey, "ephem: derived ML-DSA-44 public key mismatch")
	}

	return sk, nil
}

func mldsa65ExpandPrivateKey(seed []byte) (*mldsa65.PrivateKey, error) {
	if len(seed) != mldsa65.SeedSize {
		return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-65 seed length %d != %d", len(seed), mldsa65.SeedSize)
	}
	var seedBuf [mldsa65.SeedSize]byte
	copy(seedBuf[:], seed)
	_, sk := mldsa65.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])

	return sk, nil
}

func mldsa44ExpandPrivateKey(seed []byte) (*mldsa44.PrivateKey, error) {
	if len(seed) != mldsa44.SeedSize {
		return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-44 seed length %d != %d", len(seed), mldsa44.SeedSize)
	}
	var seedBuf [mldsa44.SeedSize]byte
	copy(seedBuf[:], seed)
	_, sk := mldsa44.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])

	return sk, nil
}

func mldsa65PubKeyFromSeed(seed []byte) ([]byte, error) {
	if len(seed) != mldsa65.SeedSize {
		return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-65 seed length %d != %d", len(seed), mldsa65.SeedSize)
	}
	var seedBuf [mldsa65.SeedSize]byte
	copy(seedBuf[:], seed)
	pk, sk := mldsa65.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])
	wipeMLDSA65Key(sk)

	return pk.Bytes(), nil
}

func mldsa44PubKeyFromSeed(seed []byte) ([]byte, error) {
	if len(seed) != mldsa44.SeedSize {
		return nil, errors.Wrapf(ErrInvalidKey, "ML-DSA-44 seed length %d != %d", len(seed), mldsa44.SeedSize)
	}
	var seedBuf [mldsa44.SeedSize]byte
	copy(seedBuf[:], seed)
	pk, sk := mldsa44.NewKeyFromSeed(&seedBuf)
	clearAVXState()
	wipeBytes(seedBuf[:])
	wipeMLDSA44Key(sk)

	return pk.Bytes(), nil
}

// prehashDomain domain-separates SHA-256 pre-hashed messages passed into
// ML-DSA-65 / ML-DSA-44. Pre-hashing with SHA-256 leverages hardware SHA-NI /
// ARMv8 SHA2 (~10x faster than scalar SHAKE256 on ~400 KiB TokenRequests) while
// keeping the ML-DSA input fixed at 64 bytes (zero heap allocations).
const prehashDomain = "pqidemix/ephem/sha256-prehash/v1"

func prehashMsg(msg []byte) [len(prehashDomain) + sha256.Size]byte {
	// Clear dirty AVX/AVX-512 upper register state (e.g. from circl's
	// pk.Unpack or whir) before entering Go's legacy-SSE SHA-NI block
	// routine, avoiding catastrophic AVX-to-SSE transition stalls on
	// Intel x86-64 CPUs.
	clearAVXState()
	var out [len(prehashDomain) + sha256.Size]byte
	copy(out[:], prehashDomain)
	sum := sha256.Sum256(msg)
	copy(out[len(prehashDomain):], sum[:])

	return out
}

func mldsa65SignWithKeyTo(sk *mldsa65.PrivateKey, ctx, msg, dst []byte) error {
	if len(dst) != mldsa65.SignatureSize {
		return errors.Wrapf(ErrInvalidSignature, "ML-DSA-65 dst length %d != %d", len(dst), mldsa65.SignatureSize)
	}
	ph := prehashMsg(msg)
	err := mldsa65.SignTo(sk, ph[:], ctx, true, dst)
	clearAVXState()
	if err != nil {
		return errors.Wrap(err, "ephem: ML-DSA-65 sign failed")
	}

	return nil
}

func mldsa44SignWithKeyTo(sk *mldsa44.PrivateKey, ctx, msg, dst []byte) error {
	if len(dst) != mldsa44.SignatureSize {
		return errors.Wrapf(ErrInvalidSignature, "ML-DSA-44 dst length %d != %d", len(dst), mldsa44.SignatureSize)
	}
	ph := prehashMsg(msg)
	err := mldsa44.SignTo(sk, ph[:], ctx, true, dst)
	clearAVXState()
	if err != nil {
		return errors.Wrap(err, "ephem: ML-DSA-44 sign failed")
	}

	return nil
}

func mldsa65SignWithKey(sk *mldsa65.PrivateKey, ctx, msg []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65SignWithKeyTo(sk, ctx, msg, sig); err != nil {
		return nil, err
	}

	return sig, nil
}

func mldsa44SignWithKey(sk *mldsa44.PrivateKey, ctx, msg []byte) ([]byte, error) {
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44SignWithKeyTo(sk, ctx, msg, sig); err != nil {
		return nil, err
	}

	return sig, nil
}

func mldsa65Sign(seed, ctx, msg []byte) ([]byte, error) {
	sk, err := mldsa65ExpandPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	defer wipeMLDSA65Key(sk)

	return mldsa65SignWithKey(sk, ctx, msg)
}

func mldsa44Sign(seed, ctx, msg []byte) ([]byte, error) {
	sk, err := mldsa44ExpandPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	defer wipeMLDSA44Key(sk)

	return mldsa44SignWithKey(sk, ctx, msg)
}

func mldsa65Verify(epk, ctx, msg, sig []byte) error {
	if len(epk) != mldsa65.PublicKeySize {
		return errors.Wrapf(ErrInvalidKey, "ML-DSA-65 public key length %d != %d", len(epk), mldsa65.PublicKeySize)
	}
	if len(sig) != mldsa65.SignatureSize {
		return errors.Wrapf(ErrInvalidSignature, "ML-DSA-65 signature length %d != %d", len(sig), mldsa65.SignatureSize)
	}
	var pkBuf [mldsa65.PublicKeySize]byte
	copy(pkBuf[:], epk)
	pk := getMLDSA65PK()
	defer putMLDSA65PK(pk)
	pk.Unpack(&pkBuf)
	ph := prehashMsg(msg)
	ok := mldsa65.Verify(pk, ph[:], ctx, sig)
	clearAVXState()
	if !ok {
		return errors.Wrap(ErrInvalidSignature, "ML-DSA-65 verification failed")
	}

	return nil
}

func mldsa44Verify(epk, ctx, msg, sig []byte) error {
	if len(epk) != mldsa44.PublicKeySize {
		return errors.Wrapf(ErrInvalidKey, "ML-DSA-44 public key length %d != %d", len(epk), mldsa44.PublicKeySize)
	}
	if len(sig) != mldsa44.SignatureSize {
		return errors.Wrapf(ErrInvalidSignature, "ML-DSA-44 signature length %d != %d", len(sig), mldsa44.SignatureSize)
	}
	var pkBuf [mldsa44.PublicKeySize]byte
	copy(pkBuf[:], epk)
	pk := getMLDSA44PK()
	defer putMLDSA44PK(pk)
	pk.Unpack(&pkBuf)
	ph := prehashMsg(msg)
	ok := mldsa44.Verify(pk, ph[:], ctx, sig)
	clearAVXState()
	if !ok {
		return errors.Wrap(ErrInvalidSignature, "ML-DSA-44 verification failed")
	}

	return nil
}

func wipeMLDSA65Key(sk *mldsa65.PrivateKey) {
	if sk == nil {
		return
	}
	*sk = mldsa65.PrivateKey{}
	runtime.KeepAlive(sk)
}

func wipeMLDSA44Key(sk *mldsa44.PrivateKey) {
	if sk == nil {
		return
	}
	*sk = mldsa44.PrivateKey{}
	runtime.KeepAlive(sk)
}
