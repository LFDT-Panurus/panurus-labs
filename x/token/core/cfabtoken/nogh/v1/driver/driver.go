/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	v1 "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	cdriver "github.com/LFDT-Panurus/panurus/token/core/common/driver"
	"github.com/LFDT-Panurus/panurus/token/core/common/metrics"
	"github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/crypto/upgrade"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/observability"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Driver contains the non-static logic of the cfabtoken driver (including services).
type Driver struct {
	BaseWalletServiceFactory
	metricsProvider        cdriver.MetricsProvider
	tracerProvider         cdriver.TracerProvider
	configService          cdriver.ConfigService
	storageProvider        cdriver.StorageProvider
	identityProvider       cdriver.IdentityProvider
	endpointService        cdriver.NetworkBinderService
	networkProvider        cdriver.NetworkProvider
	vaultProvider          cdriver.VaultProvider
	resourceLimitsProvider utils.ResourceLimitsProvider
}

// NewTokenDriver returns a new factory for the cfabtoken driver.
func NewTokenDriver(
	metricsProvider cdriver.MetricsProvider,
	tracerProvider cdriver.TracerProvider,
	configService cdriver.ConfigService,
	storageProvider cdriver.StorageProvider,
	identityProvider cdriver.IdentityProvider,
	endpointService cdriver.NetworkBinderService,
	networkProvider cdriver.NetworkProvider,
	vaultProvider cdriver.VaultProvider,
	resourceLimitsProvider utils.ResourceLimitsProvider,
) core.NamedFactory[driver.Driver] {
	return core.NamedFactory[driver.Driver]{
		Name: core.DriverIdentifier(setup.DriverName, setup.ProtocolV1),
		Driver: &Driver{
			metricsProvider:        metricsProvider,
			tracerProvider:         tracerProvider,
			configService:          configService,
			storageProvider:        storageProvider,
			identityProvider:       identityProvider,
			endpointService:        endpointService,
			networkProvider:        networkProvider,
			vaultProvider:          vaultProvider,
			resourceLimitsProvider: resourceLimitsProvider,
		},
	}
}

// NewTokenService returns a new cfabtoken token manager service for the passed TMS ID and public parameters.
func (d *Driver) NewTokenService(tmsID driver.TMSID, publicParams []byte) (driver.TokenManagerService, error) {
	logger := logging.DriverLogger("panurus.driver.cfabtoken", tmsID.Network, tmsID.Channel, tmsID.Namespace)
	logger.Debugf("creating new token service with public parameters [%s]", utils.Hashable(publicParams))
	if len(publicParams) == 0 {
		return nil, errors.Errorf("empty public parameters")
	}

	n, err := d.networkProvider.GetNetwork(tmsID.Network, tmsID.Channel)
	if err != nil {
		return nil, errors.Wrap(err, "failed getting network")
	}
	vault, err := d.vaultProvider.Vault(tmsID.Network, tmsID.Channel, tmsID.Namespace)
	if err != nil {
		return nil, errors.Wrap(err, "failed getting vault")
	}
	tmsConfig, err := d.configService.ConfigurationFor(tmsID.Network, tmsID.Channel, tmsID.Namespace)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to get config for token service for [%s:%s:%s]", tmsID.Network, tmsID.Channel, tmsID.Namespace)
	}

	ppm, err := common.NewPublicParamsManager[*setup.PublicParams](
		&PublicParamsDeserializer{},
		setup.DriverName,
		setup.ProtocolV1,
		publicParams,
	)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to initialize public params manager")
	}
	pp := ppm.PublicParams()
	logger.Infof("new token driver for tms id [%s] with label and version [%s:%s]", tmsID, pp.TokenDriverName(), pp.TokenDriverVersion())

	qe := vault.QueryEngine()
	metricsProvider := metrics.NewTMSProvider(tmsConfig.ID(), d.metricsProvider)
	ws, err := d.newWalletService(
		tmsConfig,
		d.endpointService,
		d.storageProvider,
		qe,
		logger,
		d.identityProvider.DefaultIdentity(),
		driver.Identity(n.LocalMembership().DefaultIdentity()),
		pp,
		false,
		metricsProvider,
	)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to initialize wallet service for [%s:%s]", tmsID.Network, tmsID.Namespace)
	}
	deserializer := ws.Deserializer
	ip := ws.IdentityProvider

	cbConfig := observability.LoadCircuitBreakerConfig(tmsConfig)
	decoratedWS := observability.NewWalletServiceDecoratorWithConfig(ws, metricsProvider, cbConfig)
	authorization := common.NewStandardAuthorization(logger, pp, decoratedWS)

	tokensService, err := v1.NewTokensService(pp, deserializer)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to initialize tokens service for [%s:%s]", tmsID.Network, tmsID.Namespace)
	}
	var legacyResolver upgrade.PublicParamsResolver
	if legacy, err := pp.LegacyDLog(); err == nil {
		legacyResolver, err = ctoken.NewLegacyDLogResolver(legacy)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to initialize legacy ZKAT-DLOG resolver for [%s:%s]", tmsID.Network, tmsID.Namespace)
		}
	} else if !errors.Is(err, setup.ErrNoLegacyDLog) {
		return nil, errors.Wrapf(err, "invalid legacy ZKAT-DLOG public parameters for [%s:%s]", tmsID.Network, tmsID.Namespace)
	}
	tokensUpgradeService, err := v1.NewTokensUpgradeService(
		logger,
		deserializer,
		ip,
		tokensService.SupportedTokenFormats(),
		legacyResolver,
	)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to initialize tokens upgrade service for [%s:%s]", tmsID.Network, tmsID.Namespace)
	}
	limits, err := d.resourceLimitsProvider.ResourceLimits()
	if err != nil {
		return nil, errors.Wrapf(err, "failed resolving validator resource limits")
	}
	val, err := NewValidator(logger, pp, limits)
	if err != nil {
		return nil, errors.Wrap(err, "failed to instantiate validator")
	}

	issueService := v1.NewIssueService(ppm, decoratedWS, deserializer)
	issueService.TokensUpgradeService = tokensUpgradeService
	issueService.MaxOutputs = limits.MaxOutputs

	service, err := v1.NewService(
		logger,
		decoratedWS,
		ppm,
		ip,
		deserializer,
		tmsConfig,
		metrics.NewIssueService(issueService, metricsProvider),
		metrics.NewTransferService(v1.NewTransferService(logger, ppm, decoratedWS, NewVaultTokenLoader(qe), deserializer), metricsProvider),
		metrics.NewAuditorService(v1.NewAuditorService(logger, ppm, deserializer, qe, d.tracerProvider, common.LoadAuditRetryConfig(tmsConfig), limits), metricsProvider),
		metrics.NewTokensService(tokensService, metricsProvider),
		metrics.NewTokensUpgradeService(tokensUpgradeService, metricsProvider),
		authorization,
		val,
	)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create token service")
	}

	return service, nil
}
