/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	cfab "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/core"
	"github.com/LFDT-Panurus/panurus/token/core/common/metrics"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/identity/config"
	"github.com/LFDT-Panurus/panurus/token/services/identity/deserializer"
	"github.com/LFDT-Panurus/panurus/token/services/identity/membership"
	"github.com/LFDT-Panurus/panurus/token/services/identity/role"
	"github.com/LFDT-Panurus/panurus/token/services/identity/wallet"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/observability"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/platform/view/services/metrics/disabled"
)

// BaseWalletServiceFactory builds cfabtoken wallet services.
type BaseWalletServiceFactory struct {
	PublicParametersDeserializer
}

// newWalletService returns a new wallet service for the passed configuration and parameters.
// The owner role generates committed-EID identities over x509 wallets. The other roles are x509.
func (d BaseWalletServiceFactory) newWalletService(
	tmsConfig core.Config,
	binder identity.NetworkBinderService,
	storageProvider identity.StorageProvider,
	qe driver.QueryEngine,
	logger logging.Logger,
	fscIdentity driver.Identity,
	networkDefaultIdentity driver.Identity,
	pp driver.PublicParameters,
	ignoreRemote bool,
	metricsProvider metrics.Provider,
) (*wallet.Service, error) {
	ppp, ok := pp.(*setup.PublicParams)
	if !ok || ppp == nil {
		return nil, errors.Errorf("invalid public parameters type [%T]", pp)
	}
	cas, err := OwnerCAsFromPP(ppp)
	if err != nil {
		return nil, err
	}
	tmsID := tmsConfig.ID()
	deserializerManager := deserializer.NewTypedSignerDeserializerMultiplex()
	identityDB, err := storageProvider.IdentityStore(tmsID)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to open identity db for tms [%s]", tmsID)
	}
	baseKeyStore, err := storageProvider.Keystore(tmsID)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to open keystore for tms [%s]", tmsID)
	}
	identityMetrics := identity.NewMetrics(metricsProvider)
	signerRouter := identity.NewSignerRouter(identityMetrics)
	identityConfig, err := config.NewIdentityConfig(tmsConfig)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create identity config")
	}
	identityProvider := identity.NewProvider(
		logger.Named("identity"), identityDB, deserializerManager, binder, NewEIDRHDeserializer(), identityMetrics,
	)
	identityProvider.SetSignerRouter(signerRouter)

	roleFactory := membership.NewRoleFactory(
		logger,
		tmsID,
		identityConfig,
		fscIdentity,
		networkDefaultIdentity,
		identityProvider,
		storageProvider,
		deserializerManager,
	)
	roleFactory.SetSignerRouter(signerRouter)

	keyStore := x509.NewKeyStore(baseKeyStore)
	x509KMP := x509.NewKeyManagerProvider(identityConfig, keyStore, ignoreRemote)
	ownerKMP, err := cfab.NewKeyManagerProvider(x509KMP, ppp.Curve(), ppp.EIDGenerators(), identityDB)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create the owner key manager provider")
	}

	roles := role.NewRoles()
	newRole, err := roleFactory.NewRole(identity.OwnerRole, true, nil, ownerKMP)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create owner role")
	}
	roles.Register(identity.OwnerRole, newRole)
	newRole, err = roleFactory.NewRole(identity.IssuerRole, false, ppp.Issuers(), x509KMP)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create issuer role")
	}
	roles.Register(identity.IssuerRole, newRole)
	newRole, err = roleFactory.NewRole(identity.AuditorRole, false, ppp.Auditors(), x509KMP)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create auditor role")
	}
	roles.Register(identity.AuditorRole, newRole)
	newRole, err = roleFactory.NewRole(identity.CertifierRole, false, nil, x509KMP)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create certifier role")
	}
	roles.Register(identity.CertifierRole, newRole)

	walletDB, err := storageProvider.WalletStore(tmsID)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to get identity storage provider")
	}
	signerRouter.SetConfIDResolver(walletDB)
	des, err := NewDeserializer(ppp, cas)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to instantiate the deserializer")
	}

	return wallet.NewService(
		logger,
		identityProvider,
		des,
		wallet.Convert(roles.Registries(logger, walletDB, role.NewDefaultFactory(logger, identityProvider, qe, identityConfig, des, metricsProvider))),
	), nil
}

// WalletServiceFactory is a factory for cfabtoken wallet services.
type WalletServiceFactory struct {
	BaseWalletServiceFactory
	storageProvider identity.StorageProvider
}

// NewWalletServiceFactory returns a new factory for cfabtoken wallet services.
func NewWalletServiceFactory(storageProvider identity.StorageProvider) core.NamedFactory[driver.WalletServiceFactory] {
	return core.NamedFactory[driver.WalletServiceFactory]{
		Name:   core.DriverIdentifier(setup.DriverName, setup.ProtocolV1),
		Driver: &WalletServiceFactory{storageProvider: storageProvider},
	}
}

// NewWalletService returns a new cfabtoken wallet service for the passed configuration and parameters.
func (d *WalletServiceFactory) NewWalletService(tmsConfig driver.Configuration, params driver.PublicParameters) (driver.WalletService, error) {
	tmsID := tmsConfig.ID()
	logger := logging.DriverLogger("panurus.driver.cfabtoken", tmsID.Network, tmsID.Channel, tmsID.Namespace)
	ws, err := d.newWalletService(
		tmsConfig,
		&membership.NoBinder{},
		d.storageProvider,
		nil,
		logger,
		nil,
		nil,
		params,
		true,
		&disabled.Provider{},
	)
	if err != nil {
		return nil, err
	}
	cbConfig := observability.LoadCircuitBreakerConfig(tmsConfig)

	return observability.NewWalletServiceDecoratorWithConfig(ws, &disabled.Provider{}, cbConfig), nil
}
