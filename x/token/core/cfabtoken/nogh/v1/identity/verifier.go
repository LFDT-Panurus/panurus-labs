/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"bytes"
	"crypto/x509"

	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Verifier verifies the signatures of one committed-EID identity.
type Verifier struct {
	e   []byte
	cas *crypto.OwnerCAs
}

// NewVerifier returns the verifier of the identity whose payload is owner (the encoded commitment).
// Certificates must chain to cas, which is required.
func NewVerifier(owner []byte, cas *crypto.OwnerCAs) (*Verifier, error) {
	if cas == nil {
		return nil, errors.New("no x509 owner CAs")
	}
	e, err := ParseCommitment(owner)
	if err != nil {
		return nil, err
	}

	return &Verifier{e: bytes.Clone(e), cas: cas}, nil
}

// Verify checks that raw is a valid Sig over msg:
// the certificate chains to the owner CAs, Com(eid, R) is the committed identity,
// and the x509 signature is valid.
func (v *Verifier) Verify(msg, raw []byte) error {
	sig, err := DeserializeSig(raw)
	if err != nil {
		return err
	}
	cert, err := checkCert(v.cas, sig.Cert)
	if err != nil {
		return err
	}
	eid := crypto.EnrollmentIDFromCert(cert)
	if err := checkOpening(v.e, eid, sig.R); err != nil {
		return err
	}
	xv, err := crypto.DeserializeVerifier(sig.Cert)
	if err != nil {
		return errors.Wrap(err, "failed to deserialize x509 verifier")
	}
	if err := xv.Verify(msg, sig.Sigma); err != nil {
		return errors.Wrap(err, "invalid x509 signature")
	}

	return nil
}

// checkCert strictly parses a PEM certificate, checks its chain, and requires an enrollment ID.
func checkCert(cas *crypto.OwnerCAs, pemCert []byte) (*x509.Certificate, error) {
	cert, err := crypto.ParseOwnerCertificate(pemCert)
	if err != nil {
		return nil, errors.Wrap(err, "invalid certificate")
	}
	if err := cas.VerifyOwner(cert); err != nil {
		return nil, errors.Wrap(err, "untrusted certificate")
	}
	if crypto.EnrollmentIDFromCert(cert) == "" {
		return nil, errors.New("certificate has no enrollment id")
	}

	return cert, nil
}

func checkOpening(e []byte, eid string, r []byte) error {
	c, err := Commit(eid, r)
	if err != nil {
		return err
	}
	if !bytes.Equal(c, e) {
		return errors.New("commitment does not open to the certificate enrollment id")
	}

	return nil
}
