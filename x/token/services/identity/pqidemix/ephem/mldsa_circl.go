//go:build !stdlib_mldsa

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ephem

import (
	"bytes"
	"runtime"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

type backendPrivateKey struct {
	algID uint8
	sk65  *mldsa65.PrivateKey
	sk44  *mldsa44.PrivateKey
}

type backendPublicKey struct {
	pk65 *mldsa65.PublicKey
	pk44 *mldsa44.PublicKey
}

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

func backendPubKeyLen(id uint8) (int, error) {
	switch id {
	case AlgMLDSA65:
		return mldsa65.PublicKeySize, nil
	case AlgMLDSA44:
		return mldsa44.PublicKeySize, nil
	default:
		return 0, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", id)
	}
}

func backendSigLen(id uint8) (int, error) {
	switch id {
	case AlgMLDSA65:
		return mldsa65.SignatureSize, nil
	case AlgMLDSA44:
		return mldsa44.SignatureSize, nil
	default:
		return 0, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", id)
	}
}

func backendSeedLen(id uint8) (int, error) {
	switch id {
	case AlgMLDSA65:
		return mldsa65.SeedSize, nil
	case AlgMLDSA44:
		return mldsa44.SeedSize, nil
	default:
		return 0, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", id)
	}
}

func backendExpandKeyPair(algID uint8, seed []byte) ([]byte, backendPrivateKey, error) {
	switch algID {
	case AlgMLDSA65:
		if len(seed) != mldsa65.SeedSize {
			return nil, backendPrivateKey{}, errors.Wrapf(ErrInvalidKey, "ML-DSA-65 seed length %d != %d", len(seed), mldsa65.SeedSize)
		}
		var seedBuf [mldsa65.SeedSize]byte
		copy(seedBuf[:], seed)
		pk, sk := mldsa65.NewKeyFromSeed(&seedBuf)
		clearAVXState()
		wipeBytes(seedBuf[:])

		return pk.Bytes(), backendPrivateKey{algID: algID, sk65: sk}, nil
	case AlgMLDSA44:
		if len(seed) != mldsa44.SeedSize {
			return nil, backendPrivateKey{}, errors.Wrapf(ErrInvalidKey, "ML-DSA-44 seed length %d != %d", len(seed), mldsa44.SeedSize)
		}
		var seedBuf [mldsa44.SeedSize]byte
		copy(seedBuf[:], seed)
		pk, sk := mldsa44.NewKeyFromSeed(&seedBuf)
		clearAVXState()
		wipeBytes(seedBuf[:])

		return pk.Bytes(), backendPrivateKey{algID: algID, sk44: sk}, nil
	default:
		return nil, backendPrivateKey{}, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

func backendExpandKeyPairCheck(algID uint8, seed, expectedEPK []byte) (backendPrivateKey, error) {
	pk, sk, err := backendExpandKeyPair(algID, seed)
	if err != nil {
		return backendPrivateKey{}, err
	}
	if !bytes.Equal(pk, expectedEPK) {
		backendWipeKey(sk)

		return backendPrivateKey{}, errors.Wrap(ErrInvalidKey, "ephem: derived ML-DSA public key mismatch")
	}

	return sk, nil
}

func backendExpandPrivateKey(algID uint8, seed []byte) (backendPrivateKey, error) {
	_, sk, err := backendExpandKeyPair(algID, seed)

	return sk, err
}

func backendPubKeyFromSeed(algID uint8, seed []byte) ([]byte, error) {
	pk, sk, err := backendExpandKeyPair(algID, seed)
	if err != nil {
		return nil, err
	}
	backendWipeKey(sk)

	return pk, nil
}

func backendParsePublicKey(algID uint8, epk []byte) (backendPublicKey, error) {
	switch algID {
	case AlgMLDSA65:
		if len(epk) != mldsa65.PublicKeySize {
			return backendPublicKey{}, errors.Wrapf(ErrInvalidKey, "ML-DSA-65 public key length %d != %d", len(epk), mldsa65.PublicKeySize)
		}
		var pkBuf [mldsa65.PublicKeySize]byte
		copy(pkBuf[:], epk)
		pk := new(mldsa65.PublicKey)
		pk.Unpack(&pkBuf)
		clearAVXState()

		return backendPublicKey{pk65: pk}, nil
	case AlgMLDSA44:
		if len(epk) != mldsa44.PublicKeySize {
			return backendPublicKey{}, errors.Wrapf(ErrInvalidKey, "ML-DSA-44 public key length %d != %d", len(epk), mldsa44.PublicKeySize)
		}
		var pkBuf [mldsa44.PublicKeySize]byte
		copy(pkBuf[:], epk)
		pk := new(mldsa44.PublicKey)
		pk.Unpack(&pkBuf)
		clearAVXState()

		return backendPublicKey{pk44: pk}, nil
	default:
		return backendPublicKey{}, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

func backendVerifyParsed(algID uint8, pk backendPublicKey, ctx, msg, sig []byte) error {
	switch algID {
	case AlgMLDSA65:
		if len(sig) != mldsa65.SignatureSize {
			return errors.Wrapf(ErrInvalidSignature, "ML-DSA-65 signature length %d != %d", len(sig), mldsa65.SignatureSize)
		}
		ph := prehashMsg(msg)
		ok := mldsa65.Verify(pk.pk65, ph[:], ctx, sig)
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
		ok := mldsa44.Verify(pk.pk44, ph[:], ctx, sig)
		clearAVXState()
		if !ok {
			return errors.Wrap(ErrInvalidSignature, "ML-DSA-44 verification failed")
		}

		return nil
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

func backendSignWithKeyTo(sk backendPrivateKey, ctx, msg, dst []byte) error {
	switch sk.algID {
	case AlgMLDSA65:
		if len(dst) != mldsa65.SignatureSize {
			return errors.Wrapf(ErrInvalidSignature, "ML-DSA-65 dst length %d != %d", len(dst), mldsa65.SignatureSize)
		}
		ph := prehashMsg(msg)
		err := mldsa65.SignTo(sk.sk65, ph[:], ctx, true, dst)
		clearAVXState()
		if err != nil {
			return errors.Wrap(err, "ephem: ML-DSA-65 sign failed")
		}

		return nil
	case AlgMLDSA44:
		if len(dst) != mldsa44.SignatureSize {
			return errors.Wrapf(ErrInvalidSignature, "ML-DSA-44 dst length %d != %d", len(dst), mldsa44.SignatureSize)
		}
		ph := prehashMsg(msg)
		err := mldsa44.SignTo(sk.sk44, ph[:], ctx, true, dst)
		clearAVXState()
		if err != nil {
			return errors.Wrap(err, "ephem: ML-DSA-44 sign failed")
		}

		return nil
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", sk.algID)
	}
}

func backendSignWithKey(sk backendPrivateKey, ctx, msg []byte) ([]byte, error) {
	sigLen, err := backendSigLen(sk.algID)
	if err != nil {
		return nil, err
	}
	sig := make([]byte, sigLen)
	if err := backendSignWithKeyTo(sk, ctx, msg, sig); err != nil {
		return nil, err
	}

	return sig, nil
}

func backendSign(algID uint8, seed, ctx, msg []byte) ([]byte, error) {
	sk, err := backendExpandPrivateKey(algID, seed)
	if err != nil {
		return nil, err
	}
	defer backendWipeKey(sk)

	return backendSignWithKey(sk, ctx, msg)
}

func backendVerify(algID uint8, epk, ctx, msg, sig []byte) error {
	switch algID {
	case AlgMLDSA65:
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
	case AlgMLDSA44:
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
	default:
		return errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

func backendWipeKey(sk backendPrivateKey) {
	if sk.sk65 != nil {
		*sk.sk65 = mldsa65.PrivateKey{}
		runtime.KeepAlive(sk.sk65)
	}
	if sk.sk44 != nil {
		*sk.sk44 = mldsa44.PrivateKey{}
		runtime.KeepAlive(sk.sk44)
	}
}
