/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package zkatsnark plugs the ZKAT-SNARK driver into the Panurus NWO token platform without
// patching Panurus. It registers the driver identifier, and adds the public parameters generator
// and the crypto material generator that the platform does not know about.
package zkatsnark

import (
	"slices"
	"sync"

	math3 "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/zkatsnarkv1"
	zkatsnarkgen "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/pp/zkatsnarkv1"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/common"
	tfabric "github.com/LFDT-Panurus/panurus/integration/nwo/token/fabric"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/api"
)

// TokenGenPath is the package of the labs tokengen, which knows the zkatsnarkv1 driver.
const TokenGenPath = "github.com/LFDT-Panurus/panurus-labs/x/integration/cmd/tokengen" //nolint:gosec // a package path, not a credential

var registerOnce sync.Once

// Register adds the ZKAT-SNARK driver identifier to the drivers that the token topology accepts.
// It is safe to call more than once.
func Register() {
	registerOnce.Do(func() {
		if !slices.Contains(token.Drivers, zkatsnarkv1.DriverIdentifier) {
			token.Drivers = append(token.Drivers, zkatsnarkv1.DriverIdentifier)
		}
	})
}

// ConfigurePlatform adds the ZKAT-SNARK public parameters generator to the platform and points it
// to the labs tokengen.
func ConfigurePlatform(p *token.Platform) {
	p.PublicParamsGenerators[zkatsnarkv1.DriverIdentifier] = zkatsnarkgen.NewZkatsnarkPublicParamsGenerator(driver.TokenDriverVersion(1), p)
	p.TokenGenPath = TokenGenPath
}

// ConfigureHandler adds the ZKAT-SNARK crypto material generator and the idemix CA support to the
// passed handler.
func ConfigureHandler(h *tfabric.NetworkHandler, tokenPlatform common.TokenPlatform, builder api.Builder) {
	h.CryptoMaterialGenerators[zkatsnarkv1.DriverIdentifier] = zkatsnarkv1.NewCryptoMaterialGenerator(tokenPlatform, math3.BN254, builder)
	h.CASupports[zkatsnarkv1.DriverIdentifier] = common.NewIdemixCASupport
}
