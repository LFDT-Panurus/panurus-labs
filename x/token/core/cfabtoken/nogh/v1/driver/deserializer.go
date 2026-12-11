/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/boolpolicy"
	"github.com/LFDT-Panurus/panurus/token/services/identity/deserializer"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemix"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/multisig"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	htlc2 "github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Deserializer deserializes verifiers associated with issuers, owners, and auditors for cfabtoken.
type Deserializer struct {
	*common.Deserializer
}

// NewDeserializer returns the cfabtoken deserializer. Native owners are committed-EID
// identities (type 8) or HTLC scripts over them; legacy x509, idemix, idemixnym,
// multisig, and boolpolicy deserializers are also registered so legacy inputs can be
// verified. Issuers and auditors are x509 identities. Owner certificates are checked against cas.
func NewDeserializer(pp *setup.PublicParams, cas *crypto.OwnerCAs) (*Deserializer, error) {
	if pp == nil {
		return nil, errors.New("nil public parameters")
	}
	ownerDes, err := identity.NewDeserializer(cas)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create the committed-EID deserializer")
	}
	x509Typed := deserializer.NewTypedIdentityVerifierDeserializer(&x509.IdentityDeserializer{}, &x509.AuditMatcherDeserializer{})
	x509Mux := deserializer.NewTypedVerifierDeserializerMultiplex()
	x509Mux.AddTypedVerifierDeserializer(x509.IdentityType, x509Typed)

	// Panurus's SignatureService.OwnerVerifier calls GetOwnerVerifier for all transfer signers,
	// including the x509 issuer signing a redeem and legacy fabtoken/comm input owners (x509,
	// idemix, idemixnym, htlc, multisig, boolpolicy). New token output ownership is still
	// restricted to committed-EID and HTLC scripts over committed-EID by checkOwner.
	ownerMux := deserializer.NewTypedVerifierDeserializerMultiplex()
	ownerMux.AddTypedVerifierDeserializer(identity.IdentityType, identity.NewTypedDeserializer(ownerDes))
	ownerMux.AddTypedVerifierDeserializer(x509.IdentityType, x509Typed)

	if legacy, err := pp.LegacyDLog(); err == nil {
		for _, key := range legacy.PP.IdemixIssuerPublicKeys {
			idemixDes, err := idemix.NewDeserializer(key.PublicKey, key.Curve)
			if err != nil {
				return nil, errors.Wrapf(err, "failed getting idemix deserializer for curve [%d]", key.Curve)
			}
			ownerMux.AddTypedVerifierDeserializer(idemix.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixDes, idemixDes))

			idemixNymDes := idemixnym.NewDeserializer(idemixDes)
			ownerMux.AddTypedVerifierDeserializer(idemixnym.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixNymDes, idemixNymDes))
		}
	} else if !errors.Is(err, setup.ErrNoLegacyDLog) {
		return nil, errors.Wrap(err, "failed parsing legacy ZKAT-DLOG public parameters")
	}

	ownerMux.AddTypedVerifierDeserializer(htlc2.ScriptType, htlc.NewTypedIdentityDeserializer(ownerMux))
	ownerMux.AddTypedVerifierDeserializer(multisig.Multisig, multisig.NewTypedIdentityDeserializer(ownerMux, ownerMux))
	ownerMux.AddTypedVerifierDeserializer(boolpolicy.Policy, boolpolicy.NewTypedIdentityDeserializer(ownerMux, ownerMux))

	return &Deserializer{Deserializer: common.NewDeserializer(x509Mux, ownerMux, x509Mux, ownerMux, ownerMux)}, nil
}

// EIDRHDeserializer returns enrollment ID and revocation handle behind the owners of token.
type EIDRHDeserializer = deserializer.EIDRHDeserializer

// NewEIDRHDeserializer returns the audit-info deserializer of cfabtoken: committed-EID
// identities, legacy x509/idemix/idemixnym identities, and composite script/multisig/policy identities.
func NewEIDRHDeserializer() *EIDRHDeserializer {
	d := deserializer.NewEIDRHDeserializer()
	d.AddDeserializer(identity.IdentityType, &identity.AuditInfoDeserializer{})
	d.AddDeserializer(x509.IdentityType, &x509.AuditInfoDeserializer{})
	d.AddDeserializer(idemix.IdentityType, &idemix.AuditInfoDeserializer{})
	d.AddDeserializer(idemixnym.IdentityType, &idemixnym.AuditInfoDeserializer{})
	d.AddDeserializer(htlc2.ScriptType, htlc.NewAuditDeserializer(d))
	d.AddDeserializer(multisig.Multisig, multisig.NewAuditInfoDeserializer(d))
	d.AddDeserializer(boolpolicy.Policy, boolpolicy.NewAuditInfoDeserializer(d))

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
