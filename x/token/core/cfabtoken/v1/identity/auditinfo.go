/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"github.com/LFDT-Panurus/panurus/token/services/identity/marshal"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// AuditInfo is the opening of a committed-EID identity plus the certificate.
// It implements idriver.AuditInfo.
type AuditInfo struct {
	// EID is the enrollment ID.
	EID string
	// R is the canonical encoding of the commitment randomness.
	R []byte
	// Cert is the PEM x509 certificate of the owner.
	Cert []byte
}

type auditInfoASN1 struct {
	EID  []byte
	R    []byte
	Cert []byte
}

// Bytes returns the canonical DER encoding of the audit info.
func (a *AuditInfo) Bytes() ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}

	return marshalDER(auditInfoASN1{EID: []byte(a.EID), R: a.R, Cert: a.Cert})
}

// DeserializeAuditInfo strictly decodes an audit info.
func DeserializeAuditInfo(raw []byte) (*AuditInfo, error) {
	if len(raw) > maxCertLen+maxRLen+MaxEIDLength+64 {
		return nil, errors.New("audit info too large")
	}
	var x auditInfoASN1
	if err := marshal.UnmarshalCanonicalDER(raw, &x); err != nil {
		return nil, errors.Wrap(err, "invalid audit info encoding")
	}
	a := &AuditInfo{EID: string(x.EID), R: x.R, Cert: x.Cert}
	if err := a.check(); err != nil {
		return nil, err
	}

	return a, nil
}

func (a *AuditInfo) check() error {
	if a == nil {
		return errors.New("nil audit info")
	}
	if err := checkEID(a.EID); err != nil {
		return err
	}
	if len(a.R) == 0 || len(a.R) > maxRLen {
		return errors.Errorf("invalid randomness length [%d]", len(a.R))
	}
	if len(a.Cert) == 0 || len(a.Cert) > maxCertLen {
		return errors.Errorf("invalid certificate length [%d]", len(a.Cert))
	}

	return nil
}

// EnrollmentID returns the enrollment ID.
func (a *AuditInfo) EnrollmentID() string { return a.EID }

// RevocationHandle returns the empty string: committed-EID identities have none.
func (a *AuditInfo) RevocationHandle() string { return "" }
