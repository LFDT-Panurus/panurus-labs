/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"context"

	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
)

// pqidemixIssuers deserializes pqidemix identities issued by any of several issuers.
// A pqidemix deserializer checks an identity only syntactically: the issuer public
// key is used when a signature or an audit info is checked. So the first
// deserializer registered for the type would shadow the others, and the
// verifiers and matchers it returns try every issuer.
type pqidemixIssuers struct {
	deserializers []*pqidemix.Deserializer
}

// DeserializeVerifier returns a verifier that accepts a signature valid under any issuer.
func (p *pqidemixIssuers) DeserializeVerifier(ctx context.Context, id driver.Identity) (driver.Verifier, error) {
	verifiers := make([]driver.Verifier, 0, len(p.deserializers))
	for _, d := range p.deserializers {
		v, err := d.DeserializeVerifier(ctx, id)
		if err != nil {
			return nil, err
		}
		verifiers = append(verifiers, v)
	}

	return anyVerifier(verifiers), nil
}

// GetAuditInfoMatcher returns a matcher that accepts an identity matching the audit info under any issuer.
func (p *pqidemixIssuers) GetAuditInfoMatcher(ctx context.Context, owner driver.Identity, auditInfo []byte) (driver.Matcher, error) {
	matchers := make([]driver.Matcher, 0, len(p.deserializers))
	for _, d := range p.deserializers {
		m, err := d.GetAuditInfoMatcher(ctx, owner, auditInfo)
		if err != nil {
			return nil, err
		}
		matchers = append(matchers, m)
	}

	return anyMatcher(matchers), nil
}

type anyVerifier []driver.Verifier

// Verify returns nil if one of the verifiers accepts the signature.
func (a anyVerifier) Verify(message, sigma []byte) error {
	if len(a) == 0 {
		return errors.New("signature not valid: no pqidemix issuer verifiers configured")
	}
	var errs []error
	for _, v := range a {
		err := v.Verify(message, sigma)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}

	return errors.Wrap(errors.Join(errs...), "signature not valid under any pqidemix issuer")
}

type anyMatcher []driver.Matcher

// Match returns nil if one of the matchers accepts the identity.
func (a anyMatcher) Match(ctx context.Context, id []byte) error {
	if len(a) == 0 {
		return errors.New("identity does not match: no pqidemix issuer matchers configured")
	}
	var errs []error
	for _, m := range a {
		err := m.Match(ctx, id)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}

	return errors.Wrap(errors.Join(errs...), "identity does not match under any pqidemix issuer")
}
