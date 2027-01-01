/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package testutils

import (
	"context"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils/dlogpp"
	nbenchmark "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/benchmark"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
)

// Signer and OwnerIdentity are the generic x509/ECDSA and owner identity
// helpers shared with the zkatdlog/nogh/v1 benchmark package: they carry no
// zkatdlog-specific logic, so this package reuses them directly instead of
// duplicating them.
type (
	Signer        = nbenchmark.Signer
	OwnerIdentity = nbenchmark.OwnerIdentity
)

// PrepareECDSASigner and NewECDSASigner are re-exported from
// zkatdlog/nogh/v1/benchmark for the same reason as Signer/OwnerIdentity above.
var (
	PrepareECDSASigner = nbenchmark.PrepareECDSASigner
	NewECDSASigner     = nbenchmark.NewECDSASigner
)

// SetupConfiguration holds the prepared public parameters and related
// identities/signers/orchestrator used by a single benchmark/test
// configuration, for a single (zkatsnark outer curve, proof system) pair.
//
// Fields:
//   - PP: public parameters produced by setup.SetupAll.
//   - OwnerIdentity: identity information for the owner used in fixtures.
//   - AuditorSigner / IssuerSigner: ephemeral ECDSA signers for the auditor and issuer.
//   - SecondAuditorSigner: a second ephemeral ECDSA signer also registered as an
//     auditor in PP (PP.AuditorIdentities has 2 entries). Since AuditingSignaturesValidate
//     implements a 1-of-N policy, fixtures signed only by AuditorSigner remain valid;
//     fixtures that want to exercise the "signed by a non-first auditor key" path
//     should sign with this signer instead.
//   - Orchestrator: the gnark prover orchestrator built from PP's proving keys.
//   - Verifier: the prepared verifier-role params built from PP's verifying
//     keys, shared by every test/env that needs a validator.NewValidator over
//     this configuration instead of re-preparing per call.
type SetupConfiguration struct {
	PP                  *pp.PublicParams
	OwnerIdentity       *OwnerIdentity
	AuditorSigner       *Signer
	SecondAuditorSigner *Signer
	IssuerSigner        *Signer
	Orchestrator        *prover.Orchestrator
	Verifier            *prepared.Verifier
	CurveID             ecc.ID
	ProofSystem         string
	// LegacyDLog are the embedded ZKAT-DLOG public parameters, nil unless
	// SetupParams.LegacyDLog was set.
	LegacyDLog *dlogsetup.PublicParams
}

// SetupConfigurations contains a set of named benchmark/test configurations,
// one per supported (zkatsnark outer curve, proof system) pair.
type SetupConfigurations struct {
	Configurations map[string]*SetupConfiguration
}

// SetupParams holds all parameters needed to create benchmark/test
// configurations.
type SetupParams struct {
	// CurveIDs lists the zkatsnark outer (SNARK) curves to build configurations for.
	CurveIDs []ecc.ID
	// ProofSystem selects the ZK proof system ("plonk", "plonkfri", "hyperplonk", ...). Empty
	// defaults to pp.DefaultPublicParams's "plonk".
	ProofSystem string
	// CommitmentScheme selects the in-circuit hash function ("poseidon2", "mimc",
	// "sha256", "sha3", or "keccak256"). Empty defaults to "poseidon2".
	CommitmentScheme string
	// UseLookups enables LogUp lookup tables (api.Commit / BSB22) for supported
	// in-circuit hash functions such as SHA-256.
	UseLookups bool
	// NativeLookups enables protocol-level native LogUp-GKR lookup tables for
	// supported in-circuit hash functions such as SHA-256 (hyperplonk and
	// hyperplonk-johnson only; mutually exclusive with UseLookups).
	NativeLookups bool
	// WHIRLogInvRate overrides the WHIR inverse rate log2(1/ρ) on hyperplonk
	// and hyperplonk-johnson (0 = default 3; supported: 1, 2, 3).
	WHIRLogInvRate int
	// MaxBits overrides the range-check bit width the circuits are compiled
	// with (pp.PublicParams.MaxBits). Zero keeps the default.
	MaxBits int
	// LegacyDLog embeds ZKAT-DLOG public parameters on dlogpp.DefaultCurve
	// (BLS12_381_BBS_GURVY) and sets up the migration keys, so that ZKAT-DLOG
	// outputs can be upgraded. BLS12-381 curves only; setting up the
	// migration circuit takes about a minute.
	LegacyDLog bool
}

// NewSetupConfigurations builds setup configurations for each of the provided
// curves using pqidemix owner identities, registering the issuer in the
// generated public parameters (closed issuer policy).
func NewSetupConfigurations(curveIDs []ecc.ID) (*SetupConfigurations, error) {
	return newSetupConfigurationsWithParams(SetupParams{
		CurveIDs: curveIDs,
	}, true)
}

// NewSetupConfigurationsWithParams loads test data and builds setup
// configurations for each of the provided curves, registering the issuer in
// the generated public parameters (closed issuer policy).
func NewSetupConfigurationsWithParams(params SetupParams) (*SetupConfigurations, error) {
	return newSetupConfigurationsWithParams(params, true)
}

// NewOpenIssuerPolicySetupConfigurations mirrors NewSetupConfigurationsWithParams
// except that the generated PublicParams never registers the issuer
// (PP.IssuerIdentities stays empty), so IssueSignatureValidate's and
// TransferSignatureValidate's open-issuer-policy branches can be exercised
// end-to-end. An IssuerSigner is still generated and returned in each
// SetupConfiguration so fixtures can sign issue/redeem actions with an
// issuer identity that is deliberately not a member of PP.Issuers().
func NewOpenIssuerPolicySetupConfigurations(params SetupParams) (*SetupConfigurations, error) {
	return newSetupConfigurationsWithParams(params, false)
}

func newSetupConfigurationsWithParams(params SetupParams, registerIssuer bool) (*SetupConfigurations, error) {
	proofSystem := params.ProofSystem
	if proofSystem == "" {
		proofSystem = pp.DefaultPublicParams().ProofSystem
	}
	hashFunction := params.CommitmentScheme
	if hashFunction == "" {
		hashFunction = pp.DefaultPublicParams().CommitmentScheme
	}

	configurations := map[string]*SetupConfiguration{}

	for _, curveID := range params.CurveIDs {
		if curveID != ecc.BN254 && curveID != ecc.BLS12_381 {
			return nil, errors.Errorf("testutils: unsupported curve %s", curveID)
		}

		oID, pqidemixIPK, err := LoadPQIdemixOwnerIdentity(context.Background())
		if err != nil {
			return nil, errors.Wrapf(err, "failed loading pqidemix owner identity for curve [%s]", curveID)
		}

		auditorSigner, err := PrepareECDSASigner()
		if err != nil {
			return nil, err
		}
		secondAuditorSigner, err := PrepareECDSASigner()
		if err != nil {
			return nil, err
		}
		issuerSigner, err := PrepareECDSASigner()
		if err != nil {
			return nil, err
		}

		p := pp.DefaultPublicParams()
		p.Curve = curveID
		p.ProofSystem = proofSystem
		p.CommitmentScheme = hashFunction
		p.UseLookups = params.UseLookups
		p.NativeLookups = params.NativeLookups
		p.WHIRLogInvRate = params.WHIRLogInvRate
		if params.MaxBits != 0 {
			p.MaxBits = params.MaxBits
		}
		p.PQIdemixIssuerPublicKeys = []*pp.PQIdemixIssuerPublicKey{{PublicKey: pqidemixIPK}}
		p, err = setup.SetupAll(p)
		if err != nil {
			return nil, errors.Wrapf(err, "failed running trusted setup for curve [%s], proof system [%s]", curveID, proofSystem)
		}

		var legacyDLog *dlogsetup.PublicParams
		if params.LegacyDLog {
			legacyDLog, err = dlogpp.Embed(p, dlogpp.DefaultCurve)
			if err != nil {
				return nil, err
			}
			p, err = setup.SetupMigration(p)
			if err != nil {
				return nil, errors.Wrapf(err, "failed running migration setup for curve [%s], proof system [%s]", curveID, proofSystem)
			}
		}

		if registerIssuer {
			issuerID, err := issuerSigner.Serialize()
			if err != nil {
				return nil, err
			}
			p.AddIssuer(issuerID)
		}
		auditorID, err := auditorSigner.Serialize()
		if err != nil {
			return nil, err
		}
		p.AddAuditor(auditorID)
		secondAuditorID, err := secondAuditorSigner.Serialize()
		if err != nil {
			return nil, err
		}
		p.AddAuditor(secondAuditorID)

		baseParams, err := prepared.NewParams(p)
		if err != nil {
			return nil, errors.Wrapf(err, "failed preparing public parameters for curve [%s], proof system [%s]", curveID, proofSystem)
		}

		orchestrator, err := newOrchestrator(baseParams)
		if err != nil {
			return nil, errors.Wrapf(err, "failed building orchestrator for curve [%s], proof system [%s]", curveID, proofSystem)
		}

		verifierParams, err := prepared.NewVerifierFrom(baseParams)
		if err != nil {
			return nil, errors.Wrapf(err, "failed preparing verifier for curve [%s], proof system [%s]", curveID, proofSystem)
		}

		configurations[key(curveID, proofSystem)] = &SetupConfiguration{
			PP:                  p,
			OwnerIdentity:       oID,
			AuditorSigner:       auditorSigner,
			SecondAuditorSigner: secondAuditorSigner,
			IssuerSigner:        issuerSigner,
			Orchestrator:        orchestrator,
			Verifier:            verifierParams,
			CurveID:             curveID,
			ProofSystem:         proofSystem,
			LegacyDLog:          legacyDLog,
		}
	}

	return &SetupConfigurations{Configurations: configurations}, nil
}

// newOrchestrator builds the gnark prover.Orchestrator for the given, already
// prepared base params (PKSpend/PKOutput deserialized from a PublicParams
// populated by setup.SetupAll).
func newOrchestrator(base *prepared.Params) (*prover.Orchestrator, error) {
	proverParams, err := prepared.NewProverFrom(base)
	if err != nil {
		return nil, errors.Wrap(err, "failed preparing public parameters for proving")
	}

	orchestrator := prover.NewOrchestrator(proverParams)
	if len(base.PP().LegacyDLogPublicParams) != 0 && len(base.PP().PKMigration) != 0 {
		migrationProver, err := prover.NewLazyMigrationProver(proverParams)
		if err != nil {
			return nil, errors.Wrap(err, "failed initializing lazy migration prover")
		}
		orchestrator.SetMigrationProver(migrationProver)
	}

	return orchestrator, nil
}

// GetSetupConfiguration returns the full SetupConfiguration for the provided
// curve, using the default proof system ("plonk"). It returns an error if
// the configuration is missing.
func (c *SetupConfigurations) GetSetupConfiguration(curveID ecc.ID) (*SetupConfiguration, error) {
	return c.GetSetupConfigurationFor(curveID, pp.DefaultPublicParams().ProofSystem)
}

// GetSetupConfigurationFor returns the full SetupConfiguration for the
// provided curve and proof system. It returns an error if the configuration
// is missing.
func (c *SetupConfigurations) GetSetupConfigurationFor(curveID ecc.ID, proofSystem string) (*SetupConfiguration, error) {
	configuration, ok := c.Configurations[key(curveID, proofSystem)]
	if !ok {
		return nil, errors.New("configuration not found")
	}

	return configuration, nil
}

func key(curveID ecc.ID, proofSystem string) string {
	return curveID.String() + "/" + proofSystem
}
