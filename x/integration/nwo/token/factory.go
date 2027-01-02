/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package token is the labs token platform factory. It is the Panurus token platform factory,
// extended with the ZKAT-SNARK and cfabtoken drivers.
package token

import (
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/cfabtoken"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/chaguarzkatsnark"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/zkatsnark"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/chaguar"
	tevm "github.com/LFDT-Panurus/panurus/integration/nwo/token/evm"
	tfabric "github.com/LFDT-Panurus/panurus/integration/nwo/token/fabric"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/fabric/cc"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/api"
	fscchaguar "github.com/hyperledger-labs/fabric-smart-client/integration/nwo/chaguar"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fabric"
	"github.com/onsi/gomega"
)

// PlatformFactory builds the token platform with the ZKAT-SNARK and cfabtoken drivers enabled.
type PlatformFactory struct {
	// ClientProvider hands out the FSC node clients used to install the public parameters.
	ClientProvider chaguar.ClientProvider

	// chaguarBackends collects the chaguar backends created by New
	chaguarBackends []*chaguar.Backend
}

// NewPlatformFactory returns a PlatformFactory that uses the passed client provider.
func NewPlatformFactory(clientProvider chaguar.ClientProvider) *PlatformFactory {
	zkatsnark.Register()
	cfabtoken.Register()

	return &PlatformFactory{ClientProvider: clientProvider}
}

// Name returns the name of the platform.
func (p *PlatformFactory) Name() string {
	return "token"
}

// New builds the token platform.
func (p *PlatformFactory) New(ctx api.Context, t api.Topology, builder api.Builder) api.Platform {
	chaguarBackend := &chaguar.Backend{ClientProvider: p.ClientProvider}
	p.chaguarBackends = append(p.chaguarBackends, chaguarBackend)

	tp := token.NewPlatform(ctx, t, builder)
	zkatsnark.ConfigurePlatform(tp)
	cfabtoken.ConfigurePlatform(tp)

	fabricHandler := tfabric.NewNetworkHandler(tp, builder, cc.NewDefaultGenericBackend(tp))
	zkatsnark.ConfigureHandler(fabricHandler, tp, builder)
	cfabtoken.ConfigureHandler(fabricHandler, tp, builder)
	tp.AddNetworkHandler(fabric.TopologyName, fabricHandler)

	chaguarHandler := tfabric.NewNetworkHandler(tp, builder, chaguarzkatsnark.NewBackend(chaguarBackend))
	zkatsnark.ConfigureHandler(chaguarHandler, tp, builder)
	cfabtoken.ConfigureHandler(chaguarHandler, tp, builder)
	tp.AddNetworkHandler(fscchaguar.PlatformName, chaguarHandler)

	tp.AddNetworkHandler(tevm.TopologyName, tevm.NewNetworkHandler(tp, builder))

	return tp
}

// InstallPendingPublicParams installs the public parameters that the chaguar backends recorded
// while the network was starting. It must be called once the network is fully up, from the same
// goroutine that started it.
func (p *PlatformFactory) InstallPendingPublicParams() {
	for _, backend := range p.chaguarBackends {
		err := backend.InstallPendingPublicParams()
		gomega.Expect(err).ToNot(gomega.HaveOccurred(), "failed installing the pending public params")
	}
}
