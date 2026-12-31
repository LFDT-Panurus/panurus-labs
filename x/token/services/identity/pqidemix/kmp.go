/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"bytes"
	"context"

	"github.com/LFDT-Panurus/panurus/token/driver"
	idriver "github.com/LFDT-Panurus/panurus/token/services/identity/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/membership"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// KeyManagerProvider creates pqidemix key managers from identity configurations.
type KeyManagerProvider struct {
	issuerPublicKey []byte
	keystore        idriver.Keystore
	identityStore   IdentityStoreService
	config          idriver.Config

	// ignoreVerifyOnlyWallet when set to true, for each wallet the service will force the load of the secrets
	ignoreVerifyOnlyWallet bool

	// keyManagerOptions are passed to every key manager; the first one shares
	// a prover limiter among all of them
	keyManagerOptions []KeyManagerOption
}

// NewKeyManagerProvider returns a provider for the given issuer public key.
// The key managers it creates share one ProverLimiter of DefaultProverLimit,
// so the number of presentations generated at the same time, and the memory
// they take while they run, does not grow with the number of wallets. opts are
// applied to every key manager after that, e.g. WithProverLimiter to set
// another limit.
func NewKeyManagerProvider(
	issuerPublicKey []byte,
	keystore idriver.Keystore,
	identityStore IdentityStoreService,
	config idriver.Config,
	ignoreVerifyOnlyWallet bool,
	opts ...KeyManagerOption,
) *KeyManagerProvider {
	return &KeyManagerProvider{
		keyManagerOptions:      append([]KeyManagerOption{WithProverLimiter(NewProverLimiter(0))}, opts...),
		issuerPublicKey:        bytes.Clone(issuerPublicKey),
		keystore:               keystore,
		identityStore:          identityStore,
		config:                 config,
		ignoreVerifyOnlyWallet: ignoreVerifyOnlyWallet,
	}
}

// Get returns the key manager for the passed identity configuration. The wallet
// secret is moved to the keystore and removed from identityConfig.Raw.
func (p *KeyManagerProvider) Get(ctx context.Context, identityConfig *driver.IdentityConfiguration) (membership.KeyManager, error) {
	var conf *Config
	var err error
	if len(identityConfig.Raw) != 0 {
		logger.Infof("load the config directly from identityConfig.Raw [%s][%s]", identityConfig.ID, utils.Hashable(identityConfig.Raw))
		conf, err = NewConfigFromRaw(p.issuerPublicKey, identityConfig.Raw)
	} else {
		logger.Infof("load the config from identityConfig.URL [%s][%s]", identityConfig.ID, identityConfig.URL)
		conf, err = NewConfigWithIPK(p.issuerPublicKey, p.config.TranslatePath(identityConfig.URL), p.ignoreVerifyOnlyWallet)
	}
	if err != nil {
		return nil, err
	}
	// Always clear any wallet secret loaded into conf, even if NewKeyManager fails.
	defer func() {
		if conf.Signer != nil {
			wipeBytes(conf.Signer.Sk)
			conf.Signer.Sk = nil
		}
	}()

	keyManager, err := NewKeyManager(conf, p.keystore, p.identityStore, p.keyManagerOptions...)
	if err != nil {
		return nil, errors.Wrapf(err, "failed instantiating pqidemix key manager from [%s]", identityConfig.URL)
	}

	// finalize identity configuration: keep only the SKI, never the secret
	if conf.Signer != nil {
		wipeBytes(conf.Signer.Sk)
		conf.Signer.Sk = nil
	}
	raw, err := conf.Marshal()
	if err != nil {
		keyManager.Close()

		return nil, errors.WithMessagef(err, "failed to marshal identity configuration")
	}
	identityConfig.Raw = raw

	return &WrappedKeyManager{KeyManager: keyManager, id: identityConfig.ID}, nil
}

// WrappedKeyManager is the key manager of a wallet. Core Panurus pre-generates
// recipient identities in its RecipientDataCache, so it adds no cache of its own.
type WrappedKeyManager struct {
	*KeyManager
	id string
}

// Identity returns a fresh pseudonym. It fails for a remote wallet and after Close.
func (k *WrappedKeyManager) Identity(ctx context.Context, auditInfo []byte) (*idriver.IdentityDescriptor, error) {
	if k.IsRemote() {
		return nil, errors.Errorf("cannot invoke this function, remote must register pseudonyms on wallet [%v]", k.id)
	}

	return k.KeyManager.Identity(ctx, auditInfo)
}

var (
	_ membership.KeyManager               = (*WrappedKeyManager)(nil)
	_ idriver.ProbeFreeSignerDeserializer = (*WrappedKeyManager)(nil)
)
