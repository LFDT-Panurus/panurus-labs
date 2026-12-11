/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package cfabtoken plugs the cfabtoken driver into the Panurus NWO token platform without patching
// Panurus. It registers the driver identifier, the public parameters generator and the crypto
// material generator.
package cfabtoken

import (
	"slices"
	"sync"

	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/cfabtokenv1"
	cfabtokengen "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/pp/cfabtokenv1"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/common"
	tfabric "github.com/LFDT-Panurus/panurus/integration/nwo/token/fabric"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/api"
)

// TokenGenPath is the package of the labs tokengen, which knows the cfabtokenv1 driver.
const TokenGenPath = "github.com/LFDT-Panurus/panurus-labs/x/integration/cmd/tokengen" //nolint:gosec // a package path, not a credential

var registerOnce sync.Once

// Register adds the cfabtoken driver identifier to the drivers that the token topology accepts.
// It is safe to call more than once.
func Register() {
	registerOnce.Do(func() {
		if !slices.Contains(token.Drivers, cfabtokenv1.DriverIdentifier) {
			token.Drivers = append(token.Drivers, cfabtokenv1.DriverIdentifier)
		}
	})
}

// ConfigurePlatform adds the cfabtoken public parameters generator to the platform and points it
// to the labs tokengen.
func ConfigurePlatform(p *token.Platform) {
	p.PublicParamsGenerators[cfabtokenv1.DriverIdentifier] = cfabtokengen.NewPublicParamsGenerator(driver.TokenDriverVersion(1))
	p.TokenGenPath = TokenGenPath
}

// ConfigureHandler adds the cfabtoken crypto material generator to the passed handler. cfabtoken has
// no idemix CA, so no CA support is registered.
func ConfigureHandler(h *tfabric.NetworkHandler, tokenPlatform common.TokenPlatform, builder api.Builder) {
	h.CryptoMaterialGenerators[cfabtokenv1.DriverIdentifier] = cfabtokenv1.NewCryptoMaterialGenerator(tokenPlatform, builder)
}
