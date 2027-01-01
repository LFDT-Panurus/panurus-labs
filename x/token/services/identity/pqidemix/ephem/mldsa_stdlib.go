//go:build stdlib_mldsa

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ephem

import (
	"bytes"
	"crypto/mldsa"
	"runtime"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

type backendPrivateKey struct {
	params mldsa.Parameters
	sk     *mldsa.PrivateKey
}

type backendPublicKey struct {
	params mldsa.Parameters
	pk     *mldsa.PublicKey
}

func mldsaParams(algID uint8) (mldsa.Parameters, error) {
	switch algID {
	case AlgMLDSA65:
		return mldsa.MLDSA65(), nil
	case AlgMLDSA44:
		return mldsa.MLDSA44(), nil
	default:
		return mldsa.Parameters{}, errors.Wrapf(ErrUnsupportedAlg, "algID=0x%02x", algID)
	}
}

func backendPubKeyLen(id uint8) (int, error) {
	p, err := mldsaParams(id)
	if err != nil {
		return 0, err
	}

	return p.PublicKeySize(), nil
}

func backendSigLen(id uint8) (int, error) {
	p, err := mldsaParams(id)
	if err != nil {
		return 0, err
	}

	return p.SignatureSize(), nil
}

func backendSeedLen(id uint8) (int, error) {
	if _, err := mldsaParams(id); err != nil {
		return 0, err
	}

	return mldsa.PrivateKeySize, nil
}

func backendExpandKeyPair(algID uint8, seed []byte) ([]byte, backendPrivateKey, error) {
	params, err := mldsaParams(algID)
	if err != nil {
		return nil, backendPrivateKey{}, err
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, backendPrivateKey{}, errors.Wrapf(ErrInvalidKey, "%s seed length %d != %d", params, len(seed), mldsa.PrivateKeySize)
	}
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, backendPrivateKey{}, errors.Wrapf(ErrInvalidKey, "%s key expansion failed: %v", params, err)
	}

	return sk.PublicKey().Bytes(), backendPrivateKey{params: params, sk: sk}, nil
}

func backendExpandKeyPairCheck(algID uint8, seed, expectedEPK []byte) (backendPrivateKey, error) {
	pk, sk, err := backendExpandKeyPair(algID, seed)
	if err != nil {
		return backendPrivateKey{}, err
	}
	if !bytes.Equal(pk, expectedEPK) {
		backendWipeKey(sk)

		return backendPrivateKey{}, errors.Wrapf(ErrInvalidKey, "ephem: derived %s public key mismatch", sk.params)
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
	params, err := mldsaParams(algID)
	if err != nil {
		return backendPublicKey{}, err
	}
	if len(epk) != params.PublicKeySize() {
		return backendPublicKey{}, errors.Wrapf(ErrInvalidKey, "%s public key length %d != %d", params, len(epk), params.PublicKeySize())
	}
	pk, err := mldsa.NewPublicKey(params, epk)
	if err != nil {
		return backendPublicKey{}, errors.Wrapf(ErrInvalidKey, "%s public key decode failed: %v", params, err)
	}

	return backendPublicKey{params: params, pk: pk}, nil
}

func backendVerifyParsed(_ uint8, pk backendPublicKey, ctx, msg, sig []byte) error {
	if pk.pk == nil {
		return errors.Wrap(ErrInvalidKey, "ephem: uninitialized parsed public key")
	}
	if len(sig) != pk.params.SignatureSize() {
		return errors.Wrapf(ErrInvalidSignature, "%s signature length %d != %d", pk.params, len(sig), pk.params.SignatureSize())
	}
	ph := prehashMsg(msg)
	if err := mldsa.Verify(pk.pk, ph[:], sig, &mldsa.Options{Context: string(ctx)}); err != nil {
		return errors.Wrapf(ErrInvalidSignature, "%s verification failed", pk.params)
	}

	return nil
}

func backendSignWithKey(sk backendPrivateKey, ctx, msg []byte) ([]byte, error) {
	if sk.sk == nil {
		return nil, ErrClosed
	}
	ph := prehashMsg(msg)
	sig, err := sk.sk.Sign(nil, ph[:], &mldsa.Options{Context: string(ctx)})
	if err != nil {
		return nil, errors.Wrap(err, "ephem: ML-DSA sign failed")
	}

	return sig, nil
}

func backendSignWithKeyTo(sk backendPrivateKey, ctx, msg, dst []byte) error {
	if sk.sk == nil {
		return ErrClosed
	}
	if len(dst) != sk.params.SignatureSize() {
		return errors.Wrapf(ErrInvalidSignature, "%s dst length %d != %d", sk.params, len(dst), sk.params.SignatureSize())
	}
	sig, err := backendSignWithKey(sk, ctx, msg)
	if err != nil {
		return err
	}
	copy(dst, sig)

	return nil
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
	pk, err := backendParsePublicKey(algID, epk)
	if err != nil {
		return err
	}

	return backendVerifyParsed(algID, pk, ctx, msg, sig)
}

func backendWipeKey(sk backendPrivateKey) {
	if sk.sk == nil {
		return
	}
	*sk.sk = mldsa.PrivateKey{}
	runtime.KeepAlive(sk.sk)
}
