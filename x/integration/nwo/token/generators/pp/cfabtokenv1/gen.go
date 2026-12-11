/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package cfabtokenv1 generates the public parameters of the cfabtoken driver in the NWO token platform.
package cfabtokenv1

import (
	"context"
	"os"
	"path/filepath"
	"strconv"

	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/cfabtokenv1"
	cdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/storage/db/kvs"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/platform/common/utils/collections"
)

// PublicParamsGenerator generates the cfabtoken public parameters.
type PublicParamsGenerator struct {
	DriverVersion driver.TokenDriverVersion
}

// NewPublicParamsGenerator returns a generator for the passed driver version.
func NewPublicParamsGenerator(version driver.TokenDriverVersion) *PublicParamsGenerator {
	return &PublicParamsGenerator{DriverVersion: version}
}

// Generate returns the serialized public parameters. The first argument is the owner CA directory
// that the crypto material generator returned, the second is the quantity precision. The owner CA
// certificate becomes the owner root of the public parameters: the driver fails closed without it.
func (g *PublicParamsGenerator) Generate(tms *topology.TMS, wallets *topology.Wallets, args ...any) ([]byte, error) {
	if len(args) != 2 {
		return nil, errors.Errorf("invalid number of arguments, expected 2, got %d", len(args))
	}
	caDir, ok := args[0].(string)
	if !ok || caDir == "" {
		return nil, errors.Errorf("invalid owner CA directory argument [%v]", args[0])
	}
	precisionStr, ok := args[1].(string)
	if !ok {
		return nil, errors.Errorf("invalid precision argument type [%T]", args[1])
	}
	precision, err := strconv.ParseUint(precisionStr, 10, 64)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to parse precision [%s]", precisionStr)
	}
	pp, err := setup.WithVersion(precision, g.DriverVersion)
	if err != nil {
		return nil, errors.Wrap(err, "failed to set up public parameters")
	}

	rootPEM, err := os.ReadFile(filepath.Join(caDir, cfabtokenv1.OwnerCACertFileName))
	if err != nil {
		return nil, errors.Wrapf(err, "failed to read owner CA certificate in [%s]", caDir)
	}
	if err := cdriver.SetOwnerCAs(pp, [][]byte{rootPEM}, nil); err != nil {
		return nil, errors.Wrap(err, "failed to set owner CAs")
	}

	keyStore := x509.NewKeyStore(kvs.NewTrackedMemory())
	if len(tms.Auditors) != 0 {
		if len(wallets.Auditors) == 0 {
			return nil, errors.Errorf("no auditor wallets provided")
		}
		for _, auditor := range wallets.Auditors {
			if tms.Auditors[0] != auditor.ID {
				continue
			}
			id, err := walletIdentity(auditor, keyStore)
			if err != nil {
				return nil, err
			}
			pp.AddAuditor(id)
		}
	}
	if len(tms.Issuers) != 0 {
		if len(wallets.Issuers) == 0 {
			return nil, errors.Errorf("no issuer wallets provided")
		}
		issuersSet := collections.NewSet(tms.Issuers...)
		for _, issuer := range wallets.Issuers {
			if !issuersSet.Contains(issuer.ID) {
				continue
			}
			id, err := walletIdentity(issuer, keyStore)
			if err != nil {
				return nil, err
			}
			pp.AddIssuer(id)
		}
	}

	if err := pp.Validate(); err != nil {
		return nil, errors.Wrap(err, "invalid public parameters")
	}
	raw, err := pp.Serialize()
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize public parameters")
	}
	tms.Wallets = wallets

	return raw, nil
}

// walletIdentity returns the typed x509 identity of a wallet.
func walletIdentity(w topology.Identity, keyStore crypto.KeyStore) (driver.Identity, error) {
	km, _, err := x509.NewKeyManager(w.Path, w.Opts, keyStore)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create x509 km for [%s]", w.ID)
	}
	d, err := km.Identity(context.Background(), nil)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to get identity of [%s]", w.ID)
	}
	wrapped, err := identity.WrapWithType(x509.IdentityType, d.Identity)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to create x509 identity for [%s]", w.ID)
	}

	return wrapped, nil
}
