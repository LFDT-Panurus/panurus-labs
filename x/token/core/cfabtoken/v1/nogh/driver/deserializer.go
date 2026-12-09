/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/setup"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/deserializer"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	htlc2 "github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Deserializer deserializes verifiers associated with issuers, owners, and auditors for cfabtoken.
type Deserializer struct {
	*common.Deserializer
}

// NewDeserializer returns the cfabtoken deserializer. Owners are committed-EID identities
// (type 8) or HTLC scripts over them. Issuers and auditors are x509 identities. Owner
// certificates are checked against cas.
func NewDeserializer(pp *setup.PublicParams, cas *crypto.OwnerCAs) (*Deserializer, error) {
	if pp == nil {
		return nil, errors.New("nil public parameters")
	}
	ownerDes, err := identity.NewDeserializer(pp.Curve(), pp.EIDGenerators(), cas)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create the committed-EID deserializer")
	}
	des := deserializer.NewTypedVerifierDeserializerMultiplex()
	des.AddTypedVerifierDeserializer(identity.IdentityType, identity.NewTypedDeserializer(ownerDes))
	des.AddTypedVerifierDeserializer(htlc2.ScriptType, htlc.NewTypedIdentityDeserializer(ownerDes))
	des.AddTypedVerifierDeserializer(x509.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(&x509.IdentityDeserializer{}, &x509.AuditMatcherDeserializer{}))

	return &Deserializer{Deserializer: common.NewDeserializer(des, des, des, des, des)}, nil
}

// EIDRHDeserializer returns enrollment ID and revocation handle behind the owners of token.
type EIDRHDeserializer = deserializer.EIDRHDeserializer

// NewEIDRHDeserializer returns the audit-info deserializer of cfabtoken: committed-EID
// identities and HTLC scripts over them, plus x509 for issuers and auditors.
func NewEIDRHDeserializer() *EIDRHDeserializer {
	d := deserializer.NewEIDRHDeserializer()
	d.AddDeserializer(identity.IdentityType, &identity.AuditInfoDeserializer{})
	d.AddDeserializer(htlc2.ScriptType, htlc.NewAuditDeserializer(d))
	d.AddDeserializer(x509.IdentityType, &x509.AuditInfoDeserializer{})

	return d
}

// PublicParamsDeserializer deserializes cfabtoken public parameters.
type PublicParamsDeserializer struct{}

// DeserializePublicParams deserializes the passed bytes into cfabtoken public parameters.
func (p *PublicParamsDeserializer) DeserializePublicParams(raw []byte, name driver.TokenDriverName, version driver.TokenDriverVersion) (*setup.PublicParams, error) {
	return setup.NewPublicParamsFromBytes(raw, name, version)
}

// PublicParametersDeserializer contains the logic to deserialize public parameters.
type PublicParametersDeserializer struct{}

// PublicParametersFromBytes unmarshals the passed bytes into cfabtoken public parameters.
func (d PublicParametersDeserializer) PublicParametersFromBytes(params []byte) (driver.PublicParameters, error) {
	pp, err := setup.NewPublicParamsFromBytes(params, setup.DriverName, setup.ProtocolV1)
	if err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal public parameters")
	}

	return pp, nil
}
