/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"context"

	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/membership"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

var _ membership.KeyManagerProvider = (*KeyManagerProvider)(nil)

// KeyManagerProvider builds committed-EID key managers on top of an x509 provider.
type KeyManagerProvider struct {
	inner membership.KeyManagerProvider
	store SignerInfoStore
}

// NewKeyManagerProvider wraps the x509 provider inner. store may be nil.
func NewKeyManagerProvider(inner membership.KeyManagerProvider, store SignerInfoStore) (*KeyManagerProvider, error) {
	if inner == nil {
		return nil, errors.New("nil key manager provider")
	}

	return &KeyManagerProvider{inner: inner, store: store}, nil
}

// Get returns the committed-EID key manager of the configuration.
func (p *KeyManagerProvider) Get(ctx context.Context, cfg *driver.IdentityConfiguration) (membership.KeyManager, error) {
	km, err := p.inner.Get(ctx, cfg)
	if err != nil {
		return nil, err
	}

	return NewKeyManager(km, p.store)
}
