/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"bytes"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/marshal"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	maxCertLen  = 64 * 1024
	maxSigmaLen = 16 * 1024
	maxRLen     = hashcomm.RandomnessSize
)

// Sig is a signature of a committed-EID identity.
type Sig struct {
	// Cert is the PEM encoded x509 certificate of the signer.
	Cert []byte
	// R is the commitment randomness, RandomnessSize bytes.
	R []byte
	// Sigma is the x509 signature of the message under the key of Cert.
	Sigma []byte
}

// Serialize returns the canonical DER encoding of the signature.
func (s *Sig) Serialize() ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}

	return marshalDER(*s)
}

// DeserializeSig strictly decodes a signature.
// It rejects trailing bytes, non-canonical encodings, and empty, oversized or wrong-length fields.
func DeserializeSig(raw []byte) (*Sig, error) {
	if len(raw) > maxCertLen+maxSigmaLen+maxRLen+64 {
		return nil, errors.New("signature too large")
	}
	s := &Sig{}
	if err := marshal.UnmarshalCanonicalDER(raw, s); err != nil {
		return nil, errors.Wrap(err, "invalid signature encoding")
	}
	if err := s.check(); err != nil {
		return nil, err
	}

	return s, nil
}

func (s *Sig) check() error {
	if s == nil {
		return errors.New("nil signature")
	}
	if len(s.Cert) == 0 || len(s.Cert) > maxCertLen {
		return errors.Errorf("invalid certificate length [%d]", len(s.Cert))
	}
	if err := checkR(s.R); err != nil {
		return err
	}
	if len(s.Sigma) == 0 || len(s.Sigma) > maxSigmaLen {
		return errors.Errorf("invalid signature value length [%d]", len(s.Sigma))
	}

	return nil
}

// Signer signs with the x509 signer of the wallet and attaches the certificate and R.
type Signer struct {
	inner driver.Signer
	cert  []byte
	r     []byte
}

// NewSigner returns a signer that wraps the x509 signer inner.
// cert is the PEM certificate of inner and r the commitment randomness.
func NewSigner(inner driver.Signer, cert, r []byte) (*Signer, error) {
	if inner == nil {
		return nil, errors.New("nil signer")
	}
	s := &Signer{inner: inner, cert: bytes.Clone(cert), r: bytes.Clone(r)}
	if err := (&Sig{Cert: cert, R: r, Sigma: []byte{0}}).check(); err != nil {
		return nil, err
	}

	return s, nil
}

// Sign returns the serialized Sig over msg.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	sigma, err := s.inner.Sign(msg)
	if err != nil {
		return nil, errors.Wrap(err, "x509 signing failed")
	}

	return (&Sig{Cert: s.cert, R: s.r, Sigma: sigma}).Serialize()
}
