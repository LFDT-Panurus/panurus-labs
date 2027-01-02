/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package testutils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"

	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	ix509 "github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	crypto2 "github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// OwnerIdentity represents the owner identity used by tests and benchmarks. It
// contains the wrapped identity, the audit information, and a signing identity
// capable of producing proofs for the owner.
type OwnerIdentity struct {
	ID        driver.Identity
	AuditInfo []byte
	Signer    driver.SigningIdentity
}

// Signer wraps an ECDSA private key and a driver.Signer implementation. It is
// used to produce signatures and to serialize the corresponding public key as
// an identity when wiring up public parameters for tests and benchmarks.
type Signer struct {
	SK     *ecdsa.PrivateKey
	Signer driver.Signer

	ID        driver.Identity
	AuditInfo []byte
}

// PrepareECDSASigner creates a new ephemeral ECDSA signer and populates its
// AuditInfo with the enrollment ID and revocation handle extracted from the
// signer's serialized identity.
func PrepareECDSASigner() (*Signer, error) {
	signer, err := NewECDSASigner()
	if err != nil {
		return nil, err
	}

	wrappedIdentity, err := signer.Serialize()
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize signer")
	}

	typedIdentity, err := identity.UnmarshalTypedIdentity(wrappedIdentity)
	if err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal typed identity")
	}

	eid, err := crypto2.GetEnrollmentID(typedIdentity.Identity)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get enrollment ID")
	}

	rh, err := crypto2.GetRevocationHandle(typedIdentity.Identity)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get revocation handle")
	}

	auditInfo := &ix509.AuditInfo{
		EID: eid,
		RH:  rh,
	}

	auditInfoBytes, err := auditInfo.Bytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize audit info")
	}

	signer.AuditInfo = auditInfoBytes

	return signer, nil
}

// NewECDSASigner generates a new ephemeral P-256 ECDSA key pair and returns a
// Signer that uses that key. The private key is kept in-memory only.
func NewECDSASigner() (*Signer, error) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "benchmark-signer",
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &sk.PublicKey, sk)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create self-signed certificate")
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	if certPEM == nil {
		return nil, errors.New("failed to encode certificate to PEM")
	}

	wrap, err := identity.WrapWithType(ix509.IdentityType, certPEM)
	if err != nil {
		return nil, errors.Wrap(err, "failed wrapping identity")
	}

	return &Signer{
		SK:     sk,
		Signer: crypto2.NewEcdsaSigner(sk),
		ID:     wrap,
	}, nil
}

// Sign signs the provided message using the underlying driver.Signer.
func (d *Signer) Sign(message []byte) ([]byte, error) {
	return d.Signer.Sign(message)
}

// Serialize returns a wrapped x509 identity containing a self-signed certificate
// with the signer's public key.
func (d *Signer) Serialize() ([]byte, error) {
	return d.ID, nil
}
