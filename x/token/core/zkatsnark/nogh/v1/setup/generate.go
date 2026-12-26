/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package setup

import (
	"maps"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus/token/driver"
)

// Supported proof system identifiers, as stored in pp.PublicParams.ProofSystem.
const (
	ProofSystemPlonk                        = "plonk"
	ProofSystemPlonkFRI                     = "plonkfri"
	ProofSystemHyperPlonk                   = "hyperplonk"
	ProofSystemHyperPlonkJohnson            = "hyperplonk-johnson"
	ProofSystemHyperPlonkCapacity           = "hyperplonk-capacity"
	ProofSystemHyperPlonkGoldilocks         = backend.SystemHyperPlonkGoldilocks
	ProofSystemHyperPlonkGoldilocksJohnson  = backend.SystemHyperPlonkGoldilocksJohnson
	ProofSystemHyperPlonkGoldilocksCapacity = backend.SystemHyperPlonkGoldilocksCapacity
)

// Supported commitment scheme identifiers, as stored in
// pp.PublicParams.CommitmentScheme.
const (
	CommitmentPoseidon2     = params.CommitmentPoseidon2
	CommitmentMiMC          = params.CommitmentMiMC
	CommitmentSHA256        = params.CommitmentSHA256
	CommitmentSHA256Compact = params.CommitmentSHA256Compact
	CommitmentSHA3          = params.CommitmentSHA3
	CommitmentKeccak256     = params.CommitmentKeccak256
	CommitmentPedersen      = params.CommitmentPedersen
)

// GenerateOptions configures GeneratePublicParams. Zero values fall back to
// the defaults of pp.DefaultPublicParams().
type GenerateOptions struct {
	// Version is the scheme version of the public parameters. Zero means 1.
	Version driver.TokenDriverVersion
	// ProofSystem is one of plonk, plonkfri, hyperplonk, hyperplonk-johnson. Empty means params.DefaultProofSystem.
	ProofSystem string
	// Curve is the outer SNARK curve (BN254 or BLS12-381). ecc.UNKNOWN means params.DefaultCurve.
	Curve ecc.ID
	// CommitmentScheme is one of poseidon2, mimc, sha256, sha256-compact, sha3, keccak256, pedersen. Empty means params.DefaultCommitmentScheme.
	CommitmentScheme string
	// UseLookups enables LogUp lookup tables (api.Commit / BSB22) for supported
	// in-circuit hash functions such as SHA-256. Supported by plonk, hyperplonk,
	// and hyperplonk-johnson; rejected by plonkfri.
	UseLookups bool
	// NativeLookups enables protocol-level native LogUp-GKR lookup tables for
	// supported in-circuit hash functions such as SHA-256. Supported only by
	// hyperplonk and hyperplonk-johnson; mutually exclusive with UseLookups.
	NativeLookups bool
	// WHIRLogInvRate overrides the WHIR inverse rate log2(1/ρ) on hyperplonk
	// and hyperplonk-johnson. Zero selects the default (3, ρ = 1/8).
	// Supported non-zero values: 1 (ρ = 1/2), 2 (ρ = 1/4), 3 (ρ = 1/8).
	WHIRLogInvRate int
	// MaxBits bounds the token value range inside the circuits. Zero means params.DefaultMaxBits.
	MaxBits int
	// Precision is the token quantity precision. Zero means MaxBits.
	// It must not exceed MaxBits, otherwise quantities accepted by the
	// token layer could not be proven by the circuits.
	Precision uint64
	// IdemixIssuerPublicKeys lists the idemix issuer public keys. At least one is required.
	IdemixIssuerPublicKeys []*pp.IdemixIssuerPublicKey
	// PQIdemixIssuerPublicKeys lists the pqidemix (post-quantum) issuer public keys. Optional.
	PQIdemixIssuerPublicKeys []*pp.PQIdemixIssuerPublicKey
	// Issuers lists the identities allowed to issue tokens. Empty means open-policy mode.
	Issuers []driver.Identity
	// Auditors lists the auditor identities.
	Auditors []driver.Identity
	// Extras carries additional driver-agnostic parameters.
	Extras driver.Extras
}

// GeneratePublicParams builds a fresh zkatsnark PublicParams from opts,
// validates it, and runs SetupAll so that the circuit proving and
// verification keys are populated. The result is ready to be serialized
// and deployed.
//
// SetupAll is a single-party setup: plonk uses an unsafe (test) KZG SRS unless
// PublicParams.PlonkSRS is pre-populated; plonkfri and hyperplonk are
// transparent and need no trusted setup.
func GeneratePublicParams(opts GenerateOptions) (*pp.PublicParams, error) {
	p := pp.DefaultPublicParams()
	if opts.Version != 0 {
		p.SchemeVersion = opts.Version
	}
	if opts.ProofSystem != "" {
		ps, err := ParseProofSystem(opts.ProofSystem)
		if err != nil {
			return nil, err
		}
		p.ProofSystem = ps
	}
	if opts.Curve != ecc.UNKNOWN {
		p.Curve = opts.Curve
	} else if backend.IsGoldilocksProofSystem(p.ProofSystem) {
		p.Curve = ecc.UNKNOWN
	}
	if opts.CommitmentScheme != "" {
		cs, err := ParseCommitmentScheme(opts.CommitmentScheme)
		if err != nil {
			return nil, err
		}
		p.CommitmentScheme = cs
	}
	p.UseLookups = opts.UseLookups
	p.NativeLookups = opts.NativeLookups
	p.WHIRLogInvRate = opts.WHIRLogInvRate
	if opts.MaxBits < 0 {
		return nil, errors.Errorf("setup: MaxBits must be positive, got %d", opts.MaxBits)
	}
	if opts.MaxBits != 0 {
		p.MaxBits = opts.MaxBits
	}
	if p.MaxBits > params.MaxAllowedBits {
		return nil, errors.Errorf("setup: MaxBits must be at most %d, got %d", params.MaxAllowedBits, p.MaxBits)
	}
	p.PrecisionValue = uint64(p.MaxBits) // #nosec G115 -- 0 < MaxBits <= 64
	if opts.Precision != 0 {
		if opts.Precision > uint64(p.MaxBits) { // #nosec G115
			return nil, errors.Errorf("setup: precision [%d] must not exceed MaxBits [%d]", opts.Precision, p.MaxBits)
		}
		p.PrecisionValue = opts.Precision
	}

	if len(opts.IdemixIssuerPublicKeys) == 0 {
		return nil, errors.New("setup: at least one idemix issuer public key is required")
	}
	p.IdemixIssuerPublicKeys = opts.IdemixIssuerPublicKeys
	p.PQIdemixIssuerPublicKeys = opts.PQIdemixIssuerPublicKeys
	p.IssuerIdentities = opts.Issuers
	p.AuditorIdentities = opts.Auditors
	p.ExtraParams = driver.Extras{}
	maps.Copy(p.ExtraParams, opts.Extras)

	if err := p.Validate(); err != nil {
		return nil, errors.Wrap(err, "setup: invalid public parameters")
	}
	if _, err := SetupAll(p); err != nil {
		return nil, errors.Wrapf(err, "setup: failed to set up %s circuits", p.ProofSystem)
	}

	return p, nil
}

// ParseProofSystem normalizes and validates a proof system name
// (plonk, plonkfri, hyperplonk, hyperplonk-johnson or hyperplonk-capacity, case-insensitive).
func ParseProofSystem(s string) (string, error) {
	ps := strings.ToLower(strings.TrimSpace(s))
	switch ps {
	case ProofSystemPlonk, ProofSystemPlonkFRI, ProofSystemHyperPlonk, ProofSystemHyperPlonkJohnson, ProofSystemHyperPlonkCapacity,
		ProofSystemHyperPlonkGoldilocks, ProofSystemHyperPlonkGoldilocksJohnson, ProofSystemHyperPlonkGoldilocksCapacity:
		return ps, nil
	default:
		return "", errors.Errorf(
			"setup: unsupported proof system [%s], expected one of plonk, plonkfri, hyperplonk, "+
				"hyperplonk-johnson, hyperplonk-capacity, hyperplonk-goldilocks, hyperplonk-goldilocks-johnson, hyperplonk-goldilocks-capacity",
			s,
		)
	}
}

// ParseCurve parses a SNARK curve name (bn254 or bls12_381, case-insensitive)
// and rejects curves the zkatsnark driver does not support.
func ParseCurve(s string) (ecc.ID, error) {
	id, err := ecc.IDFromString(strings.TrimSpace(s))
	if err != nil {
		return ecc.UNKNOWN, errors.Wrapf(err, "setup: invalid curve [%s]", s)
	}
	if id != ecc.BN254 && id != ecc.BLS12_381 {
		return ecc.UNKNOWN, errors.Errorf("setup: unsupported curve [%s], expected bn254 or bls12_381", s)
	}

	return id, nil
}

// ParseCommitmentScheme normalizes and validates a commitment scheme name
// (poseidon2, mimc, sha256, sha256-compact, sha3, keccak256, or pedersen, case-insensitive).
func ParseCommitmentScheme(s string) (string, error) {
	cs, err := params.ParseCommitmentScheme(s)
	if err != nil {
		return "", errors.Wrap(err, "setup")
	}

	return cs, nil
}
