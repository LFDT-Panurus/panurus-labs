/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"context"
	"encoding/asn1"
	"encoding/binary"
	"sync"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/boolpolicy"
	"github.com/LFDT-Panurus/panurus/token/services/identity/deserializer"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemix"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym/nym"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/multisig"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	htlc2 "github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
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

	for i, idemixIssuerPublicKey := range ppp.IdemixIssuerPublicKeys {
		if idemixIssuerPublicKey == nil {
			return nil, errors.Errorf("nil idemix issuer public key at index [%d]", i)
		}
		idemixDes, err := idemix.NewDeserializer(idemixIssuerPublicKey.PublicKey, idemixIssuerPublicKey.Curve)
		if err != nil {
			return nil, errors.Wrapf(err, "failed getting idemix deserializer for curve [%d]", idemixIssuerPublicKey.Curve)
		}
		des.AddTypedVerifierDeserializer(idemix.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixDes, idemixDes))

		idemixNymDes := &dedupNymDeserializer{
			Deserializer: idemixnym.NewDeserializer(idemixDes),
			backend:      idemixDes,
		}
		des.AddTypedVerifierDeserializer(idemixnym.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixNymDes, idemixNymDes))
	}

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
	d.AddDeserializer(idemix.IdentityType, &idemix.AuditInfoDeserializer{})
	d.AddDeserializer(idemixnym.IdentityType, &idemixnym.AuditInfoDeserializer{})
	d.AddDeserializer(pqidemix.IdentityType, &pqidemix.AuditInfoDeserializer{})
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

// dedupNymDeserializer wraps idemixnym.Deserializer so returned verifiers
// support ephemeral intra-transaction deduplication of deterministic
// DeserializeAgainstNymEID / id.Validate() credential proofs when multiple
// inputs in the same transfer share identical (NymEID, sig.Creator).
type dedupNymDeserializer struct {
	*idemixnym.Deserializer
	backend *idemix.Deserializer
}

func (d *dedupNymDeserializer) DeserializeVerifier(_ context.Context, id driver.Identity) (driver.Verifier, error) {
	return &dedupNymVerifier{
		nymEID:  id,
		backend: d.backend,
	}, nil
}

type dedupNymVerifier struct {
	nymEID  []byte
	backend *idemix.Deserializer
}

func (v *dedupNymVerifier) Verify(message, sigma []byte) error {
	return v.VerifyWithNymCache(message, sigma, nil)
}

// VerifyWithNymCache verifies an idemixnym signature, reusing a previously
// validated identity from cache (scoped to a single transaction) when
// (NymEID, sig.Creator) matches byte-for-byte. Every signature is still
// individually verified via id.Verify(message, sig.Signature).
func (v *dedupNymVerifier) VerifyWithNymCache(message, sigma []byte, cache map[string]driver.Verifier) error {
	sig := &nym.Signature{}
	if _, err := asn1.Unmarshal(sigma, sig); err != nil {
		return errors.Wrapf(
			err,
			"failed to verify idemix-plus signature [len=%d][%s]",
			len(sigma),
			utils.Hashable(sigma),
		)
	}

	var key string
	if cache != nil {
		// Unambiguous length-prefixed key: len(nymEID) || nymEID || sig.Creator.
		buf := make([]byte, 0, 8+len(v.nymEID)+len(sig.Creator))
		buf = binary.AppendUvarint(buf, uint64(len(v.nymEID)))
		buf = append(buf, v.nymEID...)
		buf = append(buf, sig.Creator...)
		key = string(buf)
		if cached, ok := cache[key]; ok {
			return cached.Verify(message, sig.Signature)
		}
	}

	id, err := v.backend.DeserializeAgainstNymEID(sig.Creator, v.nymEID)
	if err != nil {
		return errors.Wrapf(err, "failed to get idemix deserializer")
	}
	if cache != nil {
		cache[key] = id.Identity
	}

	return id.Identity.Verify(message, sig.Signature)
}

const maxCachedX509Verifiers = 1024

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
	v, err := c.inner.DeserializeVerifier(ctx, id)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if len(c.entries) >= maxCachedX509Verifiers {
		clear(c.entries)
	}
	c.entries[key] = v
	c.mu.Unlock()

	return v, nil
}
