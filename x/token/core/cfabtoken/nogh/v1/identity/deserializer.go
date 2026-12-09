/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"context"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	idriver "github.com/LFDT-Panurus/panurus/token/services/identity/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

var (
	_ htlc.Deserializer                 = (*Deserializer)(nil)
	_ idriver.TypedVerifierDeserializer = (*TypedDeserializer)(nil)
	_ idriver.AuditInfoDeserializer     = (*AuditInfoDeserializer)(nil)
	_ idriver.AuditInfoDeserializer     = (*Deserializer)(nil)
	_ driver.Matcher                    = (*Matcher)(nil)
	_ idriver.AuditInfo                 = (*AuditInfo)(nil)
	_ driver.Verifier                   = (*Verifier)(nil)
	_ driver.Signer                     = (*Signer)(nil)
)

// Deserializer deserializes committed-EID identities, verifiers, and matchers.
// Identities may be passed either as payloads (the encoded commitment) or as typed identities.
// It satisfies the inner Deserializer of the HTLC typed-identity deserializer.
type Deserializer struct {
	curve    *math.Curve
	gens     []*math.G1
	cas      *crypto.OwnerCAs
	pointLen int
}

// NewDeserializer returns a deserializer. cas holds the x509 owner CAs and is required.
func NewDeserializer(curve *math.Curve, gens []*math.G1, cas *crypto.OwnerCAs) (*Deserializer, error) {
	if err := CheckGenerators(curve, gens); err != nil {
		return nil, err
	}
	if cas == nil {
		return nil, errors.New("no x509 owner CAs")
	}

	return &Deserializer{curve: curve, gens: gens, cas: cas, pointLen: len(gens[0].Bytes())}, nil
}

// payload returns the commitment bytes of id, a payload or a typed identity of type IdentityType.
// The two forms cannot be confused: the typed encoding wraps the point, so it is longer than pointLen.
func (d *Deserializer) payload(id []byte) ([]byte, error) {
	if len(id) == d.pointLen {
		return id, nil
	}
	ti, err := identity.UnmarshalTypedIdentity(id)
	if err != nil {
		return nil, errors.Wrap(err, "invalid identity")
	}
	if ti.Type != IdentityType {
		return nil, errors.Errorf("invalid identity type [%d], expected [%d]", ti.Type, IdentityType)
	}

	return ti.Identity, nil
}

// DeserializeVerifier returns the verifier of the identity id.
func (d *Deserializer) DeserializeVerifier(_ context.Context, id driver.Identity) (driver.Verifier, error) {
	p, err := d.payload(id)
	if err != nil {
		return nil, err
	}

	return NewVerifier(d.curve, d.gens, p, d.cas)
}

// GetAuditInfoMatcher returns the matcher of the passed audit info.
func (d *Deserializer) GetAuditInfoMatcher(_ context.Context, _ driver.Identity, auditInfo []byte) (driver.Matcher, error) {
	ai, err := DeserializeAuditInfo(auditInfo)
	if err != nil {
		return nil, err
	}

	return &Matcher{ai: ai, d: d}, nil
}

// MatchIdentity checks that the audit info ai opens the identity id.
func (d *Deserializer) MatchIdentity(ctx context.Context, id driver.Identity, ai []byte) error {
	m, err := d.GetAuditInfoMatcher(ctx, id, ai)
	if err != nil {
		return err
	}

	return m.Match(ctx, id)
}

// DeserializeAuditInfo decodes raw. If identity is not empty, the audit info must match it.
func (d *Deserializer) DeserializeAuditInfo(ctx context.Context, id driver.Identity, raw []byte) (idriver.AuditInfo, error) {
	ai, err := DeserializeAuditInfo(raw)
	if err != nil {
		return nil, err
	}
	if len(id) != 0 {
		if err := (&Matcher{ai: ai, d: d}).Match(ctx, id); err != nil {
			return nil, err
		}
	}

	return ai, nil
}

// Matcher matches an identity against an audit info.
type Matcher struct {
	ai *AuditInfo
	d  *Deserializer
}

// Match checks that Com(EID, R) is the identity, that the certificate chains to the owner CAs,
// and that the enrollment ID of the certificate is EID.
func (m *Matcher) Match(_ context.Context, id []byte) error {
	p, err := m.d.payload(id)
	if err != nil {
		return err
	}
	e, err := ParseCommitment(m.d.curve, p)
	if err != nil {
		return err
	}
	r, err := parseR(m.d.curve, m.ai.R)
	if err != nil {
		return err
	}
	if err := checkOpening(m.d.curve, m.d.gens, e, m.ai.EID, r); err != nil {
		return err
	}
	cert, err := checkCert(m.d.cas, m.ai.Cert)
	if err != nil {
		return err
	}
	if got := crypto.EnrollmentIDFromCert(cert); got != m.ai.EID {
		return errors.Errorf("certificate enrollment id [%s] differs from audit info [%s]", got, m.ai.EID)
	}

	return nil
}

// TypedDeserializer is the typed-identity verifier deserializer of committed-EID identities.
type TypedDeserializer struct {
	d *Deserializer
}

// NewTypedDeserializer wraps d.
func NewTypedDeserializer(d *Deserializer) *TypedDeserializer {
	return &TypedDeserializer{d: d}
}

func checkType(typ idriver.IdentityType) error {
	if typ != IdentityType {
		return errors.Errorf("invalid identity type [%d], expected [%d]", typ, IdentityType)
	}

	return nil
}

// DeserializeVerifier returns the verifier of the payload raw.
func (t *TypedDeserializer) DeserializeVerifier(_ context.Context, typ idriver.IdentityType, raw []byte) (driver.Verifier, error) {
	if err := checkType(typ); err != nil {
		return nil, err
	}

	return NewVerifier(t.d.curve, t.d.gens, raw, t.d.cas)
}

// Recipients returns id itself.
func (t *TypedDeserializer) Recipients(id driver.Identity, typ idriver.IdentityType, _ []byte) ([]driver.Identity, error) {
	if err := checkType(typ); err != nil {
		return nil, err
	}

	return []driver.Identity{id}, nil
}

// GetAuditInfo asks p for the audit info of id.
func (t *TypedDeserializer) GetAuditInfo(ctx context.Context, id driver.Identity, typ idriver.IdentityType, _ []byte, p driver.AuditInfoProvider) ([]byte, error) {
	if err := checkType(typ); err != nil {
		return nil, err
	}
	ai, err := p.GetAuditInfo(ctx, id)
	if err != nil {
		return nil, errors.Wrapf(err, "failed getting audit info for [%s]", id)
	}

	return ai, nil
}

// GetAuditInfoMatcher returns the matcher of the passed audit info.
func (t *TypedDeserializer) GetAuditInfoMatcher(ctx context.Context, owner driver.Identity, auditInfo []byte) (driver.Matcher, error) {
	return t.d.GetAuditInfoMatcher(ctx, owner, auditInfo)
}

// AuditInfoDeserializer decodes audit infos without checking them against an identity.
type AuditInfoDeserializer struct{}

// DeserializeAuditInfo strictly decodes raw.
func (*AuditInfoDeserializer) DeserializeAuditInfo(_ context.Context, _ driver.Identity, raw []byte) (idriver.AuditInfo, error) {
	return DeserializeAuditInfo(raw)
}
