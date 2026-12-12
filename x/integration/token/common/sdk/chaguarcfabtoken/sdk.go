/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package chaguarcfabtoken is the FSC SDK of a node that runs the cfabtoken driver on the
// Chaguar (fabric-x) backend. It is the labs counterpart of Panurus chaguardlog.
package chaguarcfabtoken

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	cfabtoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/driver"
	fabtoken "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1/driver"
	zkatdlog "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus/token/sdk"
	tokensdk "github.com/LFDT-Panurus/panurus/token/sdk/dig"
	"github.com/LFDT-Panurus/panurus/token/services/network/chaguar"
	"github.com/LFDT-Panurus/panurus/token/services/network/chaguar/pp"
	"github.com/LFDT-Panurus/panurus/token/services/network/chaguar/tms"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc/support/libp2p"
	common "github.com/hyperledger-labs/fabric-smart-client/platform/common/sdk/dig"
	digutils "github.com/hyperledger-labs/fabric-smart-client/platform/common/utils/dig"
	"github.com/hyperledger-labs/fabric-smart-client/platform/fabric/services/state"
	chaguarsdk "github.com/hyperledger-labs/fabric-smart-client/platform/fabricx/sdk/dig"
	"github.com/hyperledger-labs/fabric-smart-client/platform/view/services"
	"go.uber.org/dig"
)

// SDK wraps the Chaguar SDK and registers the cfabtoken drivers.
type SDK struct {
	common.SDK
}

// NewSDK returns an SDK built on the passed service registry.
func NewSDK(registry services.Registry) *SDK {
	return &SDK{SDK: libp2p.NewFrom(tokensdk.NewFrom(chaguarsdk.NewSDK(registry)))}
}

// NewFrom wraps the passed SDK.
func NewFrom(sdk common.SDK) *SDK {
	return &SDK{SDK: libp2p.NewFrom(sdk)}
}

// FabricEnabled reports whether the Fabric backend is enabled in the node configuration.
func (p *SDK) FabricEnabled() bool {
	return p.ConfigService().GetBool("fabric.enabled")
}

// Install registers the cfabtoken, fabtoken, and zkatdlog token and validator drivers and the
// Chaguar network services, then installs the wrapped SDK. The fabtoken and zkatdlog drivers
// are needed by the legacy-token upgrade scenarios, whose network starts with fabtoken or
// zkatdlog public parameters. The public parameters select the driver in use, so the extra
// drivers are inert otherwise.
func (p *SDK) Install() error {
	if !p.FabricEnabled() {
		return p.SDK.Install()
	}

	err := errors.Join(
		// token drivers
		sdk.RegisterTokenDriverDependencies(p.Container()),
		p.Container().Provide(cfabtoken.NewTokenDriver, dig.Group("token-drivers")),
		p.Container().Provide(cfabtoken.NewValidatorDriver, dig.Group("validator-drivers")),
		p.Container().Provide(fabtoken.NewTokenDriver, dig.Group("token-drivers")),
		p.Container().Provide(fabtoken.NewValidatorDriver, dig.Group("validator-drivers")),
		p.Container().Provide(zkatdlog.NewTokenDriver, dig.Group("token-drivers")),
		p.Container().Provide(zkatdlog.NewValidatorDriver, dig.Group("validator-drivers")),

		// Chaguar
		p.Container().Provide(chaguar.NewDriver, dig.Group("network-drivers")),
		p.Container().Provide(tms.NewSubmitterFromFNS, dig.As(new(tms.Submitter))),
		p.Container().Provide(tms.NewTMSDeployerService, dig.As(new(tms.DeployerService))),
		p.Container().Provide(pp.NewPublicParametersService),
		p.Container().Provide(digutils.Identity[*pp.PublicParametersService](), dig.As(new(pp.Loader))),
	)
	if err != nil {
		return err
	}

	if err := p.SDK.Install(); err != nil {
		return err
	}

	return errors.Join(
		digutils.Register[state.VaultService](p.Container()),
		digutils.Register[tms.DeployerService](p.Container()),
		digutils.Register[pp.Loader](p.Container()),
	)
}
