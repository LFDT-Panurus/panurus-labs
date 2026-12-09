/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package cfabtokenv1 generates the crypto material of the cfabtoken driver in the NWO token platform.
package cfabtokenv1

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators/crypto/fabtokenv1"
	"github.com/LFDT-Panurus/panurus/token/core"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/api"
)

// DriverIdentifier is the identifier of the cfabtoken v1 driver (cfabtoken.v1).
var DriverIdentifier = string(core.DriverIdentifier(setup.DriverName, setup.ProtocolV1))

// OwnerCACertFileName is the PEM file, in the directory returned by Setup, that holds the owner CA certificate.
const OwnerCACertFileName = fabtokenv1.OwnerCACertFileName

// CryptoMaterialGenerator generates the crypto material of cfabtoken. Issuers, auditors and owners are
// plain x509 wallets, as in fabtoken: the owners are issued by the owner CA of the TMS (returned by Setup),
// and the enrollment id of an owner is its wallet name. There is no idemix CA.
type CryptoMaterialGenerator struct {
	*fabtokenv1.CryptoMaterialGenerator
}

// NewCryptoMaterialGenerator returns a CryptoMaterialGenerator.
func NewCryptoMaterialGenerator(tokenPlatform generators.TokenPlatform, builder api.Builder) *CryptoMaterialGenerator {
	return &CryptoMaterialGenerator{CryptoMaterialGenerator: fabtokenv1.NewCryptoMaterialGenerator(tokenPlatform, builder)}
}
