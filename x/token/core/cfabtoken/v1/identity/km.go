/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"bytes"
	"context"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/driver"
	idriver "github.com/LFDT-Panurus/panurus/token/services/identity/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/membership"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

var _ membership.KeyManager = (*KeyManager)(nil)

// SignerInfoStore returns the signer info stored for an identity.
type SignerInfoStore interface {
	GetSignerInfo(ctx context.Context, identity []byte) ([]byte, error)
}

// KeyManager wraps an x509 key manager. Each identity it generates commits to the
// enrollment ID with fresh randomness. Identity returns the commitment payload:
// the membership layer wraps it with IdentityType.
type KeyManager struct {
	inner membership.KeyManager
	curve *math.Curve
	gens  []*math.G1
	store SignerInfoStore
}

// NewKeyManager wraps the x509 key manager inner. store is used by DeserializeSigner and may be nil.
func NewKeyManager(inner membership.KeyManager, curve *math.Curve, gens []*math.G1, store SignerInfoStore) (*KeyManager, error) {
	if inner == nil {
		return nil, errors.New("nil key manager")
	}
	if err := CheckGenerators(curve, gens); err != nil {
		return nil, err
	}

	return &KeyManager{inner: inner, curve: curve, gens: gens, store: store}, nil
}

// Identity returns a fresh committed-EID identity. The audit info and the signer info are the
// serialized AuditInfo; the reference audit info is ignored (every identity draws a fresh R).
func (k *KeyManager) Identity(ctx context.Context, _ []byte) (*idriver.IdentityDescriptor, error) {
	if k.inner.IsRemote() {
		return nil, errors.New("remote key manager cannot generate identities")
	}
	base, err := k.inner.Identity(ctx, nil)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get the x509 identity")
	}
	cert := []byte(base.Identity)
	eid := k.inner.EnrollmentID()
	rng, err := k.curve.Rand()
	if err != nil {
		return nil, errors.Wrap(err, "failed to get randomness")
	}
	r := k.curve.NewRandomZr(rng)
	e, err := Commit(k.curve, k.gens, eid, r)
	if err != nil {
		return nil, err
	}
	ai := &AuditInfo{EID: eid, R: r.Bytes(), Cert: cert}
	aiRaw, err := ai.Bytes()
	if err != nil {
		return nil, err
	}
	signer, err := NewSigner(base.Signer, cert, ai.R)
	if err != nil {
		return nil, err
	}

	return &idriver.IdentityDescriptor{
		Identity:   e.Bytes(),
		AuditInfo:  aiRaw,
		Signer:     signer,
		SignerInfo: aiRaw,
	}, nil
}

// DeserializeVerifier is not supported: use a Deserializer, which holds the owner CAs.
func (k *KeyManager) DeserializeVerifier(context.Context, []byte) (driver.Verifier, error) {
	return nil, errors.New("not supported, use the committed-EID deserializer")
}

// DeserializeSigner rebuilds the signer of the identity raw from its stored signer info.
func (k *KeyManager) DeserializeSigner(ctx context.Context, raw []byte) (driver.Signer, error) {
	if k.inner.IsRemote() {
		return nil, errors.New("no local wallet secret for this key manager")
	}
	if k.store == nil {
		return nil, errors.New("no signer info store")
	}
	raw = bytes.Clone(raw)
	siRaw, err := k.store.GetSignerInfo(ctx, raw)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get signer info")
	}
	ai, err := DeserializeAuditInfo(siRaw)
	if err != nil {
		return nil, errors.Wrap(err, "invalid signer info")
	}
	r, err := parseR(k.curve, ai.R)
	if err != nil {
		return nil, err
	}
	e, err := Commit(k.curve, k.gens, ai.EID, r)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(e.Bytes(), raw) {
		return nil, errors.New("signer info does not match the identity")
	}
	inner, err := k.inner.DeserializeSigner(ctx, ai.Cert)
	if err != nil {
		return nil, errors.Wrap(err, "failed to deserialize the x509 signer")
	}

	return NewSigner(inner, ai.Cert, ai.R)
}

// EnrollmentID returns the enrollment ID of the wallet.
func (k *KeyManager) EnrollmentID() string { return k.inner.EnrollmentID() }

// IsRemote returns whether the wallet cannot sign.
func (k *KeyManager) IsRemote() bool { return k.inner.IsRemote() }

// Anonymous returns true: every call of Identity returns a fresh identity.
func (k *KeyManager) Anonymous() bool { return true }

// IdentityType returns IdentityType.
func (k *KeyManager) IdentityType() idriver.IdentityType { return IdentityType }
