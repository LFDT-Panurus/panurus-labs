/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnarkv1

import (
	"context"
	"os"
	"strconv"

	zkatsnarkcrypto "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/zkatsnarkv1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators/crypto/zkatdlognoghv1"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/storage/db/kvs"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/collections/sets"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

var logger = logging.MustGetLogger()

type ZkatsnarkPublicParamsGenerator struct {
	DriverVersion driver.TokenDriverVersion
	TokenPlatform *token.Platform
}

// NewZkatsnarkPublicParamsGenerator creates a new generator.
func NewZkatsnarkPublicParamsGenerator(version driver.TokenDriverVersion, tp *token.Platform) *ZkatsnarkPublicParamsGenerator {
	return &ZkatsnarkPublicParamsGenerator{
		DriverVersion: version,
		TokenPlatform: tp,
	}
}

func (d *ZkatsnarkPublicParamsGenerator) Generate(tms *topology.TMS, wallets *topology.Wallets, args ...any) ([]byte, error) {
	if len(args) != 2 {
		return nil, errors.Errorf("invalid number of arguments, expected 2, got %d", len(args))
	}
	// first argument is the idemix root path (used to locate the sibling pqidemix CA directory)
	idemixRootPath, ok := args[0].(string)
	if !ok {
		return nil, errors.Errorf("invalid argument type, expected string, got %T", args[0])
	}

	// second argument is the max bit length of token values
	baseArg, ok := args[1].(string)
	if !ok {
		return nil, errors.Errorf("invalid argument type, expected string, got %T", args[1])
	}
	bits, err := strconv.ParseUint(baseArg, 10, 32)
	if err != nil {
		return nil, err
	}

	var auditors, issuers []driver.Identity
	keyStore := x509.NewKeyStore(kvs.NewTrackedMemory())
	if len(tms.Auditors) != 0 {
		if len(wallets.Auditors) == 0 {
			return nil, errors.Errorf("no auditor wallets provided")
		}
		for _, auditor := range wallets.Auditors {
			// Build an MSP Identity
			km, _, err := x509.NewKeyManager(auditor.Path, auditor.Opts, keyStore)
			if err != nil {
				return nil, errors.WithMessagef(err, "failed to create x509 km")
			}
			identityDescriptor, err := km.Identity(context.Background(), nil)
			if err != nil {
				return nil, errors.WithMessagef(err, "failed to get identity")
			}
			if tms.Auditors[0] == auditor.ID {
				wrap, err := identity.WrapWithType(x509.IdentityType, identityDescriptor.Identity)
				if err != nil {
					return nil, errors.WithMessagef(err, "failed to create x509 identity for auditor [%v]", auditor)
				}
				auditors = append(auditors, wrap)
			}
		}
	}

	if len(tms.Issuers) != 0 {
		if len(wallets.Issuers) == 0 {
			return nil, errors.Errorf("no issuer wallets provided")
		}
		issuersSet := sets.New(tms.Issuers...)
		for _, issuer := range wallets.Issuers {
			// Build an MSP Identity
			km, _, err := x509.NewKeyManager(issuer.Path, issuer.Opts, keyStore)
			if err != nil {
				return nil, errors.WithMessagef(err, "failed to create x509 km")
			}
			identityDescriptor, err := km.Identity(context.Background(), nil)
			if err != nil {
				return nil, errors.WithMessagef(err, "failed to get identity")
			}
			if issuersSet.Contains(issuer.ID) {
				wrap, err := identity.WrapWithType(x509.IdentityType, identityDescriptor.Identity)
				if err != nil {
					return nil, errors.WithMessagef(err, "failed to create x509 identity for issuer [%v]", issuer)
				}
				issuers = append(issuers, wrap)
			}
		}
	}

	_, pqidemixIPK, err := pqidemix.ReadIssuerKeys(zkatsnarkcrypto.PQIdemixCADir(idemixRootPath))
	if err != nil {
		return nil, errors.Wrapf(err, "failed to read the pqidemix issuer keys")
	}
	pqidemixKeys := []*pp.PQIdemixIssuerPublicKey{{PublicKey: pqidemixIPK}}

	var legacyDLogRaw []byte
	if zkatsnarkcrypto.IsLegacyDLog(tms) {
		if d.TokenPlatform == nil {
			return nil, errors.New("token platform is required to locate legacy ZKAT-DLOG public parameters")
		}
		var dlogTMS *topology.TMS
		for _, candidate := range d.TokenPlatform.Topology.TMSs {
			if !candidate.Transient && candidate.Driver == zkatdlognoghv1.DriverIdentifier &&
				candidate.Network == tms.Network && candidate.Channel == tms.Channel && candidate.Namespace == tms.Namespace {
				dlogTMS = candidate

				break
			}
		}
		if dlogTMS == nil {
			return nil, errors.New("no non-transient ZKAT-DLOG TMS found for legacy migration")
		}
		legacyDLogRaw, err = os.ReadFile(d.TokenPlatform.PublicParametersFile(dlogTMS))
		if err != nil {
			return nil, errors.Wrapf(err, "failed reading legacy ZKAT-DLOG public parameters for TMS [%s]", dlogTMS.ID())
		}
	}

	// Build, validate and set up the public parameters (circuit keys included).
	params, err := setup.GeneratePublicParams(setup.GenerateOptions{
		Version:                  d.DriverVersion,
		ProofSystem:              zkatsnarkcrypto.ProofSystem(tms),
		CommitmentScheme:         zkatsnarkcrypto.CommitmentScheme(tms),
		WHIRLogInvRate:           zkatsnarkcrypto.WHIRLogInvRate(tms),
		MaxBits:                  int(bits),
		PQIdemixIssuerPublicKeys: pqidemixKeys,
		Issuers:                  issuers,
		Auditors:                 auditors,
	})
	if err != nil {
		return nil, errors.Wrapf(err, "failed to generate public parameters")
	}
	if len(legacyDLogRaw) != 0 {
		params.LegacyDLogPublicParams = legacyDLogRaw
		params, err = setup.SetupMigration(params)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to set up ZKAT-DLOG migration keys")
		}
	}
	if err := params.ValidateForDeployment(); err != nil {
		logger.Warnf("zkatsnark public parameters: %s", err)
	}

	// finalization
	ppRaw, err := params.Serialize()
	if err != nil {
		return nil, err
	}
	tms.Wallets = wallets

	return ppRaw, nil
}
