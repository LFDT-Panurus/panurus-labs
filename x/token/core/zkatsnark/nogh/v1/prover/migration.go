/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"math/big"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/legacy"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

// MigrationWitnessResult bundles a MigrationCircuit assignment with the public
// data of the redeemed ZKAT-DLOG token it proves, and the value salt the
// action's sum/balance proofs need.
type MigrationWitnessResult struct {
	Assignment frontend.Circuit
	Value      uint64
	ValueSalt  []byte // 32 bytes
	ValueHash  []byte // 32 bytes (hash) or 64 bytes (pedersen X || Y)
	// PedersenXY is the uncompressed Pedersen commitment X || Y of the
	// redeemed token, 96 bytes. It stands for the input's Commitment in the
	// action hash.
	PedersenXY []byte
}

// BuildMigrationWitness constructs a MigrationCircuit assignment proving the
// opening of a ZKAT-DLOG commitment, together with a fresh value commitment to
// its value. It creates no note: the minted notes are ordinary outputs.
func BuildMigrationWitness(opening *snarktoken.DLogOpening, publicParams *pp.PublicParams) (*MigrationWitnessResult, error) {
	if opening == nil {
		return nil, errors.New("prover: nil ZKAT-DLOG opening")
	}
	if publicParams.Curve != ecc.BLS12_381 {
		return nil, errors.Errorf("prover: ZKAT-DLOG upgrades require curve %s, got %s", ecc.BLS12_381, publicParams.Curve)
	}
	if len(opening.Type) == 0 {
		return nil, errors.New("prover: empty ZKAT-DLOG token type")
	}
	if opening.Value == 0 || opening.Value > publicParams.MaxTokenValue() {
		return nil, errors.Errorf("prover: ZKAT-DLOG value [%d] out of range", opening.Value)
	}
	if len(opening.PedersenXY) != snarktoken.PedersenXYLen {
		return nil, errors.Errorf("prover: ZKAT-DLOG commitment must be %d bytes, got %d", snarktoken.PedersenXYLen, len(opening.PedersenXY))
	}
	x, y := opening.PedersenXY[:legacy.PedersenCoordinateSize], opening.PedersenXY[legacy.PedersenCoordinateSize:]
	if err := legacy.CheckPedersenPoint(x, y); err != nil {
		return nil, errors.Wrap(err, "prover: invalid ZKAT-DLOG commitment")
	}

	cc, err := newCurveCtx(publicParams.Curve, publicParams.CommitmentScheme)
	if err != nil {
		return nil, err
	}
	bf, err := cc.canonical(opening.BlindingFactor)
	if err != nil {
		return nil, errors.Wrap(err, "prover: invalid Pedersen blinding factor")
	}
	salt, err := cc.randomFieldElement()
	if err != nil {
		return nil, errors.Wrap(err, "prover: migration value salt generation failed")
	}
	vh, err := cc.suite.ValueHashUint64(opening.Value, salt)
	if err != nil {
		return nil, errors.Wrap(err, "prover: migration value hash failed")
	}

	gens, err := setup.MigrationGenerators(publicParams)
	if err != nil {
		return nil, errors.Wrap(err, "prover: migration generators")
	}
	adjX, adjY, err := legacy.AdjustPedersenCommitmentShifted(
		new(big.Int).SetBytes(x), new(big.Int).SetBytes(y),
		gens.G0X, gens.G0Y,
		snarktoken.TokenTypePed(string(opening.Type)),
		gens.G1X, gens.G1Y,
		publicParams.MaxBits,
	)
	if err != nil {
		return nil, errors.Wrap(err, "prover: adjusting Pedersen commitment")
	}

	var assignment frontend.Circuit
	if params.IsPedersen(publicParams.CommitmentScheme) {
		es, err := edwards.ForCurve(publicParams.Curve)
		if err != nil {
			return nil, errors.Wrap(err, "prover: edwards curve for migration")
		}
		vcX, vcY, err := es.CheckPointBytes(vh)
		if err != nil {
			return nil, errors.Wrap(err, "prover: invalid migration pedersen value commitment")
		}
		assignment = &circuit.PedersenMigrationCircuit{
			AdjustedCommitmentX: emulated.ValueOf[emulated.BLS12381Fp](adjX),
			AdjustedCommitmentY: emulated.ValueOf[emulated.BLS12381Fp](adjY),
			ValueCommitInX:      vcX,
			ValueCommitInY:      vcY,
			Value:               new(big.Int).SetUint64(opening.Value),
			RandomnessPed:       bf,
			ValueSalt:           new(big.Int).SetBytes(salt),
			MaxBits:             publicParams.MaxBits,
		}
	} else {
		assignment = &circuit.MigrationCircuit{
			AdjustedCommitmentX: emulated.ValueOf[emulated.BLS12381Fp](adjX),
			AdjustedCommitmentY: emulated.ValueOf[emulated.BLS12381Fp](adjY),
			ValueHashIn:         new(big.Int).SetBytes(vh),
			Value:               new(big.Int).SetUint64(opening.Value),
			RandomnessPed:       bf,
			ValueSalt:           new(big.Int).SetBytes(salt),
			MaxBits:             publicParams.MaxBits,
		}
	}

	return &MigrationWitnessResult{
		Assignment: assignment,
		Value:      opening.Value,
		ValueSalt:  salt,
		ValueHash:  vh,
		PedersenXY: append([]byte(nil), opening.PedersenXY...),
	}, nil
}

// MigrationProver generates proofs for MigrationCircuit via ProofSystemBackend.
// Safe for concurrent use by any number of goroutines. When constructed with
// NewLazyMigrationProver, deserialization of PKMigration and compilation of
// MigrationCircuit are deferred until the first Prove call so nodes that never
// prove a ZKAT-DLOG migration pay no memory or CPU cost for them.
type MigrationProver struct {
	base     *prepared.Prover
	once     sync.Once
	prepared *prepared.Prover
	initErr  error
}

// NewMigrationProver creates a new MigrationProver over already-prepared
// public parameters for a proving role. p must have been built via
// (*prepared.Prover).WithMigration, that is, p.PKMigration() and
// p.MigrationCS() must be non-nil, otherwise an error is returned.
func NewMigrationProver(p *prepared.Prover) (*MigrationProver, error) {
	if p == nil || p.PKMigration() == nil || p.MigrationCS() == nil {
		return nil, errors.New("migration prover: no migration proving key configured; call Prover.WithMigration first")
	}

	return &MigrationProver{prepared: p}, nil
}

// NewLazyMigrationProver creates a MigrationProver that defers deserializing
// PKMigration and compiling MigrationCircuit until the first Prove call.
// Returns an error if p is nil or its public parameters do not embed both
// LegacyDLogPublicParams and PKMigration.
func NewLazyMigrationProver(p *prepared.Prover) (*MigrationProver, error) {
	if p == nil || p.PP() == nil || len(p.PP().LegacyDLogPublicParams) == 0 || len(p.PP().PKMigration) == 0 {
		return nil, errors.New("migration prover: public parameters do not configure ZKAT-DLOG migration keys")
	}

	return &MigrationProver{base: p}, nil
}

func (p *MigrationProver) ensurePrepared() (*prepared.Prover, error) {
	p.once.Do(func() {
		if p.prepared != nil {
			return
		}
		p.prepared, p.initErr = p.base.WithMigration()
	})
	if p.initErr != nil {
		return nil, errors.WithMessagef(p.initErr, "migration prover: failed to prepare migration proving key")
	}

	return p.prepared, nil
}

// Prove generates a proof for the given MigrationCircuit or
// PedersenMigrationCircuit assignment.
func (p *MigrationProver) Prove(assignment frontend.Circuit) ([]byte, error) {
	prep, err := p.ensurePrepared()
	if err != nil {
		return nil, err
	}

	witness, err := frontend.NewWitness(assignment, prep.PP().Curve.ScalarField())
	if err != nil {
		return nil, errors.Wrapf(err, "migration prover: witness construction failed")
	}

	proof, err := prep.Backend().Prove(prep.MigrationCS(), prep.PKMigration(), witness)
	if err != nil {
		return nil, errors.Wrapf(err, "migration prover: proof generation failed")
	}

	return proof, nil
}
