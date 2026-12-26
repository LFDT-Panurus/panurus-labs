/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package setup provides circuit compilation, key generation, and
// serialization utilities for the zkatsnark driver's proof system.
//
// With the unified variable-arity ActionCircuit:
//   - For "plonk": SetupAll generates (or reuses) a canonical universal KZG
//     SRS in PublicParams.PlonkSRS. Provers and verifiers compile and index
//     ActionCircuit(snarkIn, migIn, out) on demand from PlonkSRS.
//   - For "plonkfri": SetupAll is transparent and needs no key material at all;
//     ActionCircuit(snarkIn, migIn, out) is compiled and indexed on demand.
//   - SetupMigration (optional) compiles MigrationCircuit and populates
//     PKMigration / VKMigration for deployments upgrading ZKAT-DLOG outputs.
package setup

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
)

// CircuitName identifies which circuit a proving/verification key belongs to.
type CircuitName string

const (
	CircuitMigration CircuitName = "migration"
)

// ErrMissingKey is returned when a requested proving or verification key is
// absent from the given PublicParams.
var ErrMissingKey = errors.New("setup: key missing from public parameters")

func checkSupportedCurve(curve ecc.ID) error {
	if curve != ecc.BLS12_381 && curve != ecc.BN254 {
		return errors.Errorf("setup: unsupported curve %s", curve)
	}

	return nil
}

// csBuilder returns the appropriate constraint system builder for the
// given proof system: scs.NewBuilder for plonk, plonkfri, hyperplonk,
// hyperplonk-johnson and hyperplonk-capacity.
func csBuilder(proofSystem string) (frontend.NewBuilder, error) {
	switch proofSystem {
	case ProofSystemPlonk, ProofSystemPlonkFRI, ProofSystemHyperPlonk, ProofSystemHyperPlonkJohnson, ProofSystemHyperPlonkCapacity:
		return scs.NewBuilder, nil
	default:
		return nil, errors.Errorf("setup: unsupported proof system %q", proofSystem)
	}
}

// ── Circuit compilation ────────────────────────────────────────────────────────

// CompileActionCircuit compiles circuit.ActionCircuit for the exact
// (snarkInArity, migInArity, outArity) shape under the curve, proof system,
// and MaxBits specified in p.
func CompileActionCircuit(p *pp.PublicParams, snarkInArity, migInArity, outArity int) (constraint.ConstraintSystem, error) {
	if snarkInArity < 0 || migInArity < 0 || outArity < 0 || snarkInArity+migInArity+outArity == 0 {
		return nil, errors.Errorf("setup: invalid ActionCircuit arity (%d, %d, %d): must be non-negative with at least one slot", snarkInArity, migInArity, outArity)
	}
	if p.MaxBits <= 0 {
		return nil, errors.Errorf("setup: cannot compile ActionCircuit: MaxBits must be positive, got %d", p.MaxBits)
	}
	if p.MaxBits > params.MaxAllowedBits {
		return nil, errors.Errorf("setup: cannot compile ActionCircuit: MaxBits must be at most %d, got %d", params.MaxAllowedBits, p.MaxBits)
	}
	if backend.IsGoldilocksProofSystem(p.ProofSystem) {
		if p.Curve != ecc.UNKNOWN {
			return nil, errors.Errorf("setup: Goldilocks proof system %q requires Curve %s, got %s", p.ProofSystem, ecc.UNKNOWN, p.Curve)
		}
		if migInArity > 0 {
			return nil, errors.Errorf("setup: ZKAT-DLOG migration inputs (%d) are not supported on Goldilocks", migInArity)
		}
		if p.UseLookups {
			return nil, errors.Errorf("setup: UseLookups (BSB22) is not supported on Goldilocks proof system %q", p.ProofSystem)
		}
		switch p.CommitmentScheme {
		case "", params.CommitmentPoseidon2:
			return backend.CompileGoldilocks(circuit.NewGoldilocksActionCircuit(snarkInArity, outArity, p.MaxBits))
		case params.CommitmentSHA256Compact, params.CommitmentSHA256:
			compact := p.CommitmentScheme == params.CommitmentSHA256Compact
			ac := circuit.NewGoldilocksSHA256ActionCircuit(snarkInArity, outArity, p.MaxBits, compact)
			var nativeCol *nativelookup.Collector
			if p.NativeLookups {
				nativeCol = nativelookup.NewCollector()
				ac.NativeLookup = nativeCol
			}
			gcs, err := backend.CompileGoldilocks(ac)
			if err != nil {
				return nil, err
			}
			if nativeCol != nil {
				spec, err := nativeCol.Spec()
				if err != nil {
					return nil, errors.Wrapf(err, "setup: Goldilocks ActionCircuit(%d, %d) native lookup spec", snarkInArity, outArity)
				}
				if len(spec.Queries) > 0 {
					return &nativelookup.ConstraintSystem{
						ConstraintSystem: gcs,
						Spec:             spec,
					}, nil
				}
			}

			return gcs, nil
		default:
			return nil, errors.Errorf("setup: Goldilocks proof system %q supports poseidon2, sha256-compact, or sha256; got %q", p.ProofSystem, p.CommitmentScheme)
		}
	}
	if err := checkSupportedCurve(p.Curve); err != nil {
		return nil, err
	}
	if p.UseLookups && p.NativeLookups {
		return nil, errors.New("setup: UseLookups and NativeLookups are mutually exclusive")
	}
	if p.UseLookups && p.ProofSystem == ProofSystemPlonkFRI {
		return nil, errors.New("setup: UseLookups is not supported by plonkfri")
	}
	if p.NativeLookups && p.ProofSystem != ProofSystemHyperPlonk && p.ProofSystem != ProofSystemHyperPlonkJohnson && p.ProofSystem != ProofSystemHyperPlonkCapacity {
		return nil, errors.Errorf("setup: NativeLookups is only supported by hyperplonk, hyperplonk-johnson, and hyperplonk-capacity (got %q)", p.ProofSystem)
	}
	builder, err := csBuilder(p.ProofSystem)
	if err != nil {
		return nil, err
	}

	var (
		tmpl      frontend.Circuit
		nativeCol *nativelookup.Collector
	)
	if params.IsPedersen(p.CommitmentScheme) {
		es, err := edwards.ForCurve(p.Curve)
		if err != nil {
			return nil, errors.Wrap(err, "setup: resolving Edwards curve for Pedersen ActionCircuit")
		}
		vx, vy, tx, ty, rx, ry := es.GeneratorsBigInt()
		pc := circuit.NewPedersenActionCircuit(snarkInArity, migInArity, outArity, p.MaxBits)
		pc.GenVX, pc.GenVY = vx, vy
		pc.GenTX, pc.GenTY = tx, ty
		pc.GenRX, pc.GenRY = rx, ry
		tmpl = pc
	} else {
		ac := circuit.NewActionCircuit(snarkInArity, migInArity, outArity, p.MaxBits, p.CommitmentScheme)
		ac.UseLookups = p.UseLookups
		if p.NativeLookups {
			nativeCol = nativelookup.NewCollector()
			ac.NativeLookup = nativeCol
		}
		tmpl = ac
	}

	cs, err := frontend.Compile(
		p.Curve.ScalarField(),
		builder,
		tmpl,
	)
	if err != nil {
		return nil, errors.Wrapf(err, "setup: ActionCircuit(%d, %d, %d) compilation failed", snarkInArity, migInArity, outArity)
	}

	if nativeCol != nil {
		spec, err := nativeCol.Spec()
		if err != nil {
			return nil, errors.Wrapf(err, "setup: ActionCircuit(%d, %d, %d) native lookup spec", snarkInArity, migInArity, outArity)
		}
		if len(spec.Queries) > 0 {
			return &nativelookup.ConstraintSystem{
				ConstraintSystem: cs,
				Spec:             spec,
			}, nil
		}
	}

	return cs, nil
}

// PedersenGeneratorCoords holds the affine coordinates of the three Pedersen
// generators of the ZKAT-DLOG deployment being upgraded.
// G0 is used natively outside MigrationCircuit to precompute
// AdjustedCommitment = CommitmentPedersen - TokenTypePed·G0; G1 and G2 are
// baked into MigrationCircuit as compile-time constants.
type PedersenGeneratorCoords struct {
	G0X, G0Y *big.Int
	G1X, G1Y *big.Int
	G2X, G2Y *big.Int
}

// PedersenGeneratorCoordsFromDLog returns the coordinates of the Pedersen
// generators of legacy, which must be three non-identity points of the
// BLS12-381 G1 prime-order subgroup.
func PedersenGeneratorCoordsFromDLog(legacy *dlogsetup.PublicParams) (PedersenGeneratorCoords, error) {
	if legacy == nil {
		return PedersenGeneratorCoords{}, errors.New("setup: nil ZKAT-DLOG public parameters")
	}
	if !pp.IsLegacyDLogCurve(legacy.Curve) {
		return PedersenGeneratorCoords{}, errors.Errorf("setup: ZKAT-DLOG curve [%d] is not BLS12-381", legacy.Curve)
	}
	if len(legacy.PedersenGenerators) != 3 {
		return PedersenGeneratorCoords{}, errors.Errorf("setup: expected 3 ZKAT-DLOG Pedersen generators, got %d", len(legacy.PedersenGenerators))
	}
	var coords [3]struct{ X, Y *big.Int }
	for i, g := range legacy.PedersenGenerators {
		if g == nil {
			return PedersenGeneratorCoords{}, errors.Errorf("setup: nil ZKAT-DLOG Pedersen generator %d", i)
		}
		var pt bls12381.G1Affine
		if _, err := pt.SetBytes(g.Bytes()); err != nil {
			return PedersenGeneratorCoords{}, errors.Wrapf(err, "setup: invalid ZKAT-DLOG Pedersen generator %d", i)
		}
		if pt.IsInfinity() || !pt.IsInSubGroup() {
			return PedersenGeneratorCoords{}, errors.Errorf("setup: ZKAT-DLOG Pedersen generator %d is not a non-identity subgroup point", i)
		}
		coords[i].X = pt.X.BigInt(new(big.Int))
		coords[i].Y = pt.Y.BigInt(new(big.Int))
	}

	return PedersenGeneratorCoords{
		G0X: coords[0].X, G0Y: coords[0].Y,
		G1X: coords[1].X, G1Y: coords[1].Y,
		G2X: coords[2].X, G2Y: coords[2].Y,
	}, nil
}

// MigrationGenerators returns the Pedersen generator coordinates of the
// ZKAT-DLOG public parameters embedded in p.
func MigrationGenerators(p *pp.PublicParams) (PedersenGeneratorCoords, error) {
	legacy, err := p.LegacyDLog()
	if err != nil {
		return PedersenGeneratorCoords{}, err
	}

	return PedersenGeneratorCoordsFromDLog(legacy.PP)
}

// CompileMigrationCircuit compiles circuit.MigrationCircuit for the curve
// and proof system specified in p, with the range-check bit-width from
// p.MaxBits and the Pedersen generator coordinates from gens.
//
// The migration circuit opens BLS12-381 G1 commitments with BLS12-381 scalars,
// so it is only sound over the BLS12-381 scalar field: any other curve is
// refused, as are plonkfri and hyperplonk, which the zkatsnark driver
// supports only on BN254.
//
// The Pedersen generators are compile-time constants baked into the
// constraint system. Two calls with different generators produce different
// circuits requiring separate keys.
func CompileMigrationCircuit(p *pp.PublicParams, gens PedersenGeneratorCoords) (constraint.ConstraintSystem, error) {
	if p.Curve != ecc.BLS12_381 {
		return nil, errors.Errorf("setup: cannot compile MigrationCircuit: Curve must be %s, got %s", ecc.BLS12_381, p.Curve)
	}
	if p.ProofSystem != ProofSystemPlonk {
		return nil, errors.Errorf("setup: cannot compile MigrationCircuit: unsupported proof system %q", p.ProofSystem)
	}
	if p.NativeLookups {
		return nil, errors.Errorf("setup: cannot compile MigrationCircuit: NativeLookups is not supported by ProofSystem %q", p.ProofSystem)
	}
	if p.MaxBits <= 0 {
		return nil, errors.Errorf("setup: cannot compile MigrationCircuit: MaxBits must be positive, got %d", p.MaxBits)
	}
	if p.MaxBits > params.MaxAllowedBits {
		return nil, errors.Errorf("setup: cannot compile MigrationCircuit: MaxBits must be at most %d, got %d", params.MaxAllowedBits, p.MaxBits)
	}
	if gens.G1X == nil || gens.G1Y == nil || gens.G2X == nil || gens.G2Y == nil {
		return nil, errors.New("setup: cannot compile MigrationCircuit: missing Pedersen generators")
	}

	builder, err := csBuilder(p.ProofSystem)
	if err != nil {
		return nil, err
	}

	var migTmpl frontend.Circuit
	if params.IsPedersen(p.CommitmentScheme) {
		es, err := edwards.ForCurve(p.Curve)
		if err != nil {
			return nil, errors.Wrap(err, "setup: resolving Edwards curve for Pedersen MigrationCircuit")
		}
		vx, vy, _, _, rx, ry := es.GeneratorsBigInt()
		migTmpl = &circuit.PedersenMigrationCircuit{
			MaxBits: p.MaxBits,
			PedG1X:  gens.G1X, PedG1Y: gens.G1Y,
			PedG2X: gens.G2X, PedG2Y: gens.G2Y,
			GenVX: vx, GenVY: vy,
			GenRX: rx, GenRY: ry,
		}
	} else {
		migTmpl = &circuit.MigrationCircuit{
			MaxBits: p.MaxBits,
			PedG1X:  gens.G1X, PedG1Y: gens.G1Y,
			PedG2X: gens.G2X, PedG2Y: gens.G2Y,
			CommitmentScheme: p.CommitmentScheme,
			UseLookups:       p.UseLookups,
		}
	}

	cs, err := frontend.Compile(
		p.Curve.ScalarField(),
		builder,
		migTmpl,
	)
	if err != nil {
		return nil, errors.Wrapf(err, "setup: MigrationCircuit compilation failed")
	}

	return cs, nil
}

// SetupMigration compiles MigrationCircuit for the ZKAT-DLOG public parameters
// embedded in p (p.LegacyDLogPublicParams) and runs setup via the proof system
// backend, populating p.PKMigration/VKMigration in place.
func SetupMigration(p *pp.PublicParams) (*pp.PublicParams, error) {
	gens, err := MigrationGenerators(p)
	if err != nil {
		return nil, errors.Wrap(err, "setup: SetupMigration")
	}

	b, err := backend.NewProofSystemBackendWithOptions(p.ProofSystem, p.Curve, backend.BackendOptions{
		WHIRLogInvRate: p.WHIRLogInvRate,
	})
	if err != nil {
		return nil, errors.Wrapf(err, "setup: SetupMigration backend creation")
	}

	migCS, err := CompileMigrationCircuit(p, gens)
	if err != nil {
		return nil, err
	}

	pkBytes, vkBytes, err := b.Setup(migCS)
	if err != nil {
		return nil, errors.Wrapf(err, "setup: MigrationCircuit setup failed")
	}

	p.PKMigration = pkBytes
	p.VKMigration = vkBytes

	if err := p.Validate(); err != nil {
		return nil, errors.Wrapf(err, "setup: resulting public params failed validation")
	}

	return p, nil
}

// ── Trusted setup ───────────────────────────────────────────────────────────────

// SetupAll populates p's proof-system material in place:
//   - For "plonk": generates (or reuses an existing) universal KZG SRS in
//     p.PlonkSRS; variable-arity ActionCircuits are compiled and indexed on
//     demand from p.PlonkSRS.
//   - For "plonkfri": setup is transparent and needs no key material at all;
//     variable-arity ActionCircuits are compiled and indexed transparently on
//     demand.
func SetupAll(p *pp.PublicParams) (*pp.PublicParams, error) {
	if _, err := backend.NewProofSystemBackendWithOptions(p.ProofSystem, p.Curve, backend.BackendOptions{
		WHIRLogInvRate: p.WHIRLogInvRate,
	}); err != nil {
		return nil, errors.Wrapf(err, "setup: SetupAll backend creation")
	}
	if p.MaxBits <= 0 {
		return nil, errors.Errorf("setup: MaxBits must be positive, got %d", p.MaxBits)
	}
	if p.MaxBits > params.MaxAllowedBits {
		return nil, errors.Errorf("setup: MaxBits must be at most %d, got %d", params.MaxAllowedBits, p.MaxBits)
	}

	switch p.ProofSystem {
	case ProofSystemPlonk:
		if len(p.PlonkSRS) == 0 {
			srsBytes, err := backend.GenerateUniversalSRS(p.Curve, params.DefaultPlonkSRSDomainSizeForScheme(p.CommitmentScheme))
			if err != nil {
				return nil, errors.Wrapf(err, "setup: universal PLONK SRS generation failed")
			}
			p.PlonkSRS = srsBytes
		}
		if _, err := backend.NewUniversalSRS(p.Curve, p.PlonkSRS); err != nil {
			return nil, errors.Wrapf(err, "setup: universal PLONK SRS load failed")
		}

	case ProofSystemPlonkFRI, ProofSystemHyperPlonk, ProofSystemHyperPlonkJohnson, ProofSystemHyperPlonkCapacity,
		ProofSystemHyperPlonkGoldilocks, ProofSystemHyperPlonkGoldilocksJohnson, ProofSystemHyperPlonkGoldilocksCapacity:
		// Transparent setup: nothing to generate.

	default:
		return nil, errors.Errorf("setup: unsupported proof system %q", p.ProofSystem)
	}

	if err := p.Validate(); err != nil {
		return nil, errors.Wrapf(err, "setup: resulting public params failed validation")
	}

	return p, nil
}

// ── Key loading by circuit type ───────────────────────────────────────────────

// LoadProvingKeyBytes retrieves the serialized proving key bytes for the
// named circuit from p.
func LoadProvingKeyBytes(p *pp.PublicParams, circuitName CircuitName) ([]byte, error) {
	var raw []byte
	switch circuitName {
	case CircuitMigration:
		raw = p.PKMigration
	default:
		return nil, errors.Errorf("setup: unknown circuit name %q", circuitName)
	}
	if len(raw) == 0 {
		return nil, errors.Wrapf(ErrMissingKey, "no proving key for circuit %q", circuitName)
	}

	return raw, nil
}

// LoadVerifyingKeyBytes retrieves the serialized verification key bytes for
// the named circuit from p.
func LoadVerifyingKeyBytes(p *pp.PublicParams, circuitName CircuitName) ([]byte, error) {
	var raw []byte
	switch circuitName {
	case CircuitMigration:
		raw = p.VKMigration
	default:
		return nil, errors.Errorf("setup: unknown circuit name %q", circuitName)
	}
	if len(raw) == 0 {
		return nil, errors.Wrapf(ErrMissingKey, "no verifying key for circuit %q", circuitName)
	}

	return raw, nil
}
