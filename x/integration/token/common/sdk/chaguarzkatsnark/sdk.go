/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package chaguarzkatsnark is the FSC SDK of a node that runs the ZKAT-SNARK driver on the
// Chaguar (fabric-x) backend. It is the labs counterpart of Panurus chaguardlog.
package chaguarzkatsnark

import (
	"context"
	"errors"

	zkatsnark "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/driver"
	fabtoken "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1/driver"
	zkatdlog "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus/token/sdk"
	tokensdk "github.com/LFDT-Panurus/panurus/token/sdk/dig"
	"github.com/LFDT-Panurus/panurus/token/services/network/chaguar"
	"github.com/LFDT-Panurus/panurus/token/services/network/chaguar/pp"
	"github.com/LFDT-Panurus/panurus/token/services/network/chaguar/tms"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc/support/libp2p"
	chaguarsdk "github.com/hyperledger-labs/fabric-smart-client/platform/chaguar/sdk"
	fabricsdk "github.com/hyperledger-labs/fabric-smart-client/platform/fabric/sdk"
	"github.com/hyperledger-labs/fabric-smart-client/platform/view/driver"
	viewsdk "github.com/hyperledger-labs/fabric-smart-client/platform/view/sdk"
	"go.uber.org/dig"
)

// SDK wraps the Chaguar SDK and registers the ZKAT-SNARK and fabtoken drivers.
type SDK struct {
	driver.SDK
}

// NewSDK returns an SDK built on the passed service registry.
func NewSDK(registry driver.Registry) *SDK {
	base := viewsdk.Compose(registry, &viewsdk.Module{}, &fabricsdk.Module{}, &chaguarsdk.Module{})

	return &SDK{SDK: viewsdk.Wrap(viewsdk.Wrap(tokensdk.NewFrom(base), libp2p.Module{}), &module{})}
}

type module struct{ enabled bool }

func (m *module) Install(c *dig.Container, cfg driver.ConfigService) error {
	// The Chaguar token services need the token platform's services, so they need both.
	m.enabled = cfg.GetBool("fabric.enabled") && cfg.GetBool("token.enabled")
	if !m.enabled {
		return nil
	}

	return provideChaguarZkatSnark(c)
}

func (m *module) Init(_ context.Context, c *dig.Container) error {
	if !m.enabled {
		return nil
	}

	return initChaguarZkatSnark(c)
}

func provideChaguarZkatSnark(c *dig.Container) error {
	return errors.Join(
		// token drivers: fabtoken and zkatdlog are needed by legacy-token upgrade scenarios;
		// public parameters select the driver in use, so the extra drivers are inert otherwise.
		sdk.RegisterTokenDriverDependencies(c),
		c.Provide(zkatsnark.NewTokenDriver, dig.Group("token-drivers")),
		c.Provide(zkatsnark.NewValidatorDriver, dig.Group("validator-drivers")),
		c.Provide(fabtoken.NewTokenDriver, dig.Group("token-drivers")),
		c.Provide(fabtoken.NewValidatorDriver, dig.Group("validator-drivers")),
		c.Provide(zkatdlog.NewTokenDriver, dig.Group("token-drivers")),
		c.Provide(zkatdlog.NewValidatorDriver, dig.Group("validator-drivers")),

		// Chaguar
		c.Provide(chaguar.NewDriver, dig.Group("network-drivers")),
		c.Provide(tms.NewSubmitterFromFNS, dig.As(new(tms.Submitter))),
		c.Provide(tms.NewTMSDeployerService, dig.As(new(tms.DeployerService))),
		c.Provide(pp.NewPublicParametersService),
		c.Provide(viewsdk.Identity[*pp.PublicParametersService](), dig.As(new(pp.Loader))),
	)
}

func initChaguarZkatSnark(c *dig.Container) error {
	return errors.Join(
		viewsdk.Register[tms.DeployerService](c),
		viewsdk.Register[pp.Loader](c),
	)
}
