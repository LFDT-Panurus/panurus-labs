/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"context"
	"crypto/ecdsa"
	"encoding/asn1"
	"sync"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/internal/fastsha256"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/boolpolicy"
	"github.com/LFDT-Panurus/panurus/token/services/identity/deserializer"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemix"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/multisig"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	x509crypto "github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	htlc2 "github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Deserializer deserializes verifiers associated with issuers, owners, and auditors.
type Deserializer struct {
	*common.Deserializer
}

// NewDeserializer returns a new zkatsnark deserializer.
func NewDeserializer(ppp *pp.PublicParams) (*Deserializer, error) {
	if ppp == nil {
		return nil, errors.New("failed to get deserializer: nil public parameters")
	}

	des := deserializer.NewTypedVerifierDeserializerMultiplex()

	if len(ppp.PQIdemixIssuerPublicKeys) != 0 {
		issuers := newPQIdemixIssuers()
		for i, key := range ppp.PQIdemixIssuerPublicKeys {
			if key == nil {
				return nil, errors.Errorf("nil pqidemix issuer public key at index [%d]", i)
			}
			pqidemixDes, err := pqidemix.NewDeserializer(key.PublicKey)
			if err != nil {
				return nil, errors.Wrapf(err, "failed getting pqidemix deserializer for issuer public key at index [%d]", i)
			}
			issuers.deserializers = append(issuers.deserializers, pqidemixDes)
		}
		des.AddTypedVerifierDeserializer(pqidemix.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(issuers, issuers))
	}

	// Register legacy classical idemix/idemixnym deserializers ONLY when
	// ZKAT-DLOG migration is configured, deriving keys from the embedded
	// ZKAT-DLOG public parameters so existing ZKAT-DLOG owners can upgrade.
	if len(ppp.LegacyDLogPublicParams) != 0 {
		legacy, err := ppp.LegacyDLog()
		if err != nil {
			return nil, errors.Wrap(err, "failed parsing legacy ZKAT-DLOG public parameters")
		}
		for i, key := range legacy.PP.IdemixIssuerPublicKeys {
			if key == nil {
				return nil, errors.Errorf("nil legacy idemix issuer public key at index [%d]", i)
			}
			idemixDes, err := idemix.NewDeserializer(key.PublicKey, key.Curve)
			if err != nil {
				return nil, errors.Wrapf(err, "failed getting legacy idemix deserializer for curve [%d]", key.Curve)
			}
			des.AddTypedVerifierDeserializer(idemix.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixDes, idemixDes))
			idemixNymDes := idemixnym.NewDeserializer(idemixDes)
			des.AddTypedVerifierDeserializer(idemixnym.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixNymDes, idemixNymDes))
		}
	}

	x509Des := newCachedX509Deserializer()
	des.AddTypedVerifierDeserializer(x509.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(x509Des, &x509.AuditMatcherDeserializer{}))
	des.AddTypedVerifierDeserializer(htlc2.ScriptType, htlc.NewTypedIdentityDeserializer(des))
	des.AddTypedVerifierDeserializer(multisig.Multisig, multisig.NewTypedIdentityDeserializer(des, des))
	des.AddTypedVerifierDeserializer(boolpolicy.Policy, boolpolicy.NewTypedIdentityDeserializer(des, des))

	return &Deserializer{Deserializer: common.NewDeserializer(des, des, des, des, des)}, nil
}

// PublicParamsDeserializer deserializes zkatsnark public parameters.
type PublicParamsDeserializer struct{}

// DeserializePublicParams deserializes the passed bytes into zkatsnark public parameters.
func (p *PublicParamsDeserializer) DeserializePublicParams(raw []byte, name driver.TokenDriverName, version driver.TokenDriverVersion) (*pp.PublicParams, error) {
	return pp.DeserializePublicParams(raw)
}

// EIDRHDeserializer returns enrollment ID and revocation handle behind the owners of token.
type EIDRHDeserializer = deserializer.EIDRHDeserializer

// NewEIDRHDeserializer returns a new zkatsnark EIDRHDeserializer.
func NewEIDRHDeserializer() *EIDRHDeserializer {
	d := deserializer.NewEIDRHDeserializer()
	d.AddDeserializer(pqidemix.IdentityType, &pqidemix.AuditInfoDeserializer{})
	d.AddDeserializer(idemix.IdentityType, &idemix.AuditInfoDeserializer{})
	d.AddDeserializer(idemixnym.IdentityType, &idemixnym.AuditInfoDeserializer{})
	d.AddDeserializer(x509.IdentityType, &x509.AuditInfoDeserializer{})
	d.AddDeserializer(htlc2.ScriptType, htlc.NewAuditDeserializer(d))
	d.AddDeserializer(multisig.Multisig, &multisig.AuditInfoDeserializer{})
	d.AddDeserializer(boolpolicy.Policy, boolpolicy.NewAuditInfoDeserializer(d))

	return d
}

// PublicParametersDeserializer contains the logic to deserialize public parameters
type PublicParametersDeserializer struct{}

// PublicParametersFromBytes unmarshals the passed bytes into zkatsnark public parameters.
func (d PublicParametersDeserializer) PublicParametersFromBytes(params []byte) (driver.PublicParameters, error) {
	ppp, err := pp.DeserializePublicParams(params)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to unmarshal public parameters")
	}

	return ppp, nil
}

const maxCachedX509Verifiers = 1024

// fastECDSAVerifier verifies low-S ECDSA-SHA256 signatures using fastsha256
// (pure-SSE SHA-NI with entry VZEROUPPER on amd64).
type fastECDSAVerifier struct {
	pk *ecdsa.PublicKey
}

func (v *fastECDSAVerifier) Verify(message, sigma []byte) error {
	var signature x509crypto.ECDSASignature
	if _, err := asn1.Unmarshal(sigma, &signature); err != nil {
		return err
	}
	digest := fastsha256.Sum256(message)
	lowS, err := x509crypto.IsLowS(v.pk, signature.S)
	if err != nil {
		return err
	}
	if !lowS {
		return errors.New("signature is not in lowS")
	}
	if !ecdsa.Verify(v.pk, digest[:], signature.R, signature.S) {
		return errors.New("signature not valid")
	}

	return nil
}

// cachedX509Deserializer caches parsed immutable X.509 verifiers keyed by raw
// certificate bytes to avoid repeated PEM + ASN.1 X.509 parsing on every
// verification.
type cachedX509Deserializer struct {
	inner   x509.IdentityDeserializer
	mu      sync.RWMutex
	entries map[string]driver.Verifier
}

func newCachedX509Deserializer() *cachedX509Deserializer {
	return &cachedX509Deserializer{
		entries: make(map[string]driver.Verifier, 16),
	}
}

func (c *cachedX509Deserializer) DeserializeVerifier(ctx context.Context, id driver.Identity) (driver.Verifier, error) {
	key := string(id)
	c.mu.RLock()
	v, ok := c.entries[key]
	c.mu.RUnlock()
	if ok {
		return v, nil
	}
	var err error
	if genericKey, kErr := x509crypto.PemDecodeKey(id); kErr == nil {
		if pk, isECDSA := genericKey.(*ecdsa.PublicKey); isECDSA {
			v = &fastECDSAVerifier{pk: pk}
		}
	}
	if v == nil {
		v, err = c.inner.DeserializeVerifier(ctx, id)
		if err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	if len(c.entries) >= maxCachedX509Verifiers {
		clear(c.entries)
	}
	c.entries[key] = v
	c.mu.Unlock()

	return v, nil
}
