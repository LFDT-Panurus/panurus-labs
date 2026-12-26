/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"bytes"
	"math/big"
	"runtime"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/legacy"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

// decodedMigration is the public data of one ZKAT-DLOG input of an upgrade
// issuance: the Pedersen point, read from the ledger bytes of the redeemed
// token (never from the prover), and the value commitment of the migration
// proof.
type decodedMigration struct {
	PedersenX, PedersenY *big.Int
	// spend carries the value commitment, and the Pedersen point X || Y as the
	// input's commitment, for the binding signature.
	spend decodedSpend
	proof []byte
}

// migrationConfigured fails closed with ErrMigrationNotConfigured unless both
// the migration verifying key and the ZKAT-DLOG public parameters are
// available, and the zkatsnark curve is BLS12-381.
func (v *Validator) migrationConfigured() error {
	if v.prepared.VKMigration() == nil {
		return errors.Wrap(ErrMigrationNotConfigured, "no migration verifying key")
	}
	if v.legacy == nil || v.legacy.PP == nil {
		return errors.Wrap(ErrMigrationNotConfigured, "no ZKAT-DLOG public parameters")
	}
	if v.pp.Curve != ecc.BLS12_381 {
		return errors.Wrapf(ErrMigrationNotConfigured, "curve %s", v.pp.Curve)
	}

	return nil
}

// decodeMigrationInputs parses every input of a ZKAT-DLOG upgrade issuance:
// the ledger token must be a well-formed ZKAT-DLOG output of the configured
// generation (see snarktoken.SummarizeDLogInputs), and the migration
// description must carry a canonical value commitment on the embedded twisted
// Edwards curve and a non-empty proof.
func (v *Validator) decodeMigrationInputs(a *snarktoken.IssueAction) ([]decodedMigration, error) {
	if err := v.migrationConfigured(); err != nil {
		return nil, err
	}
	parsed, err := snarktoken.SummarizeDLogInputs(a.Inputs, v.legacy.PP)
	if err != nil {
		return nil, errors.WithMessagef(errors.Join(ErrMalformedAction, err), "%s", err.Error())
	}
	commitLen := params.CommitmentByteLen(v.pp.CommitmentScheme)
	out := make([]decodedMigration, len(a.Inputs))
	for i, in := range a.Inputs {
		m := in.Migration
		if m == nil {
			return nil, errors.Wrapf(ErrMalformedAction, "ZKAT-DLOG input %d has no migration proof", i)
		}
		if len(m.ValueHashIn) != commitLen {
			return nil, errors.Wrapf(ErrMalformedAction, "ZKAT-DLOG input %d: ValueHashIn must be %d bytes", i, commitLen)
		}
		if len(m.MigrationProof) == 0 {
			return nil, errors.Wrapf(ErrMalformedAction, "ZKAT-DLOG input %d: MigrationProof must not be empty", i)
		}
		d := decodedMigration{proof: m.MigrationProof}
		d.spend.ValueHashBytes = m.ValueHashIn
		vhX, vhY, err := decodeCommitment(v.pp.Curve, v.pp.CommitmentScheme, m.ValueHashIn)
		if err != nil {
			return nil, errors.Wrapf(err, "ZKAT-DLOG input %d: ValueHashIn", i)
		}
		d.spend.ValueHash = vhX
		d.spend.ValueHashY = vhY
		xy := parsed[i].PedersenXY
		d.spend.CommitmentBytes = xy
		d.PedersenX = new(big.Int).SetBytes(xy[:legacy.PedersenCoordinateSize])
		d.PedersenY = new(big.Int).SetBytes(xy[legacy.PedersenCoordinateSize:])
		out[i] = d
	}

	return out, nil
}

// publicWitnessForMigration builds the public-only witness of
// circuit.MigrationCircuit, precomputing
// AdjustedCommitment = C - TokenTypePed·G0 + 2^MaxBits·G1 natively on BLS12-381 G1.
func publicWitnessForMigration(
	d decodedMigration,
	gens setup.PedersenGeneratorCoords,
	tokenTypePed *big.Int,
	maxBits int,
	curve ecc.ID,
	scheme string,
) (witness.Witness, error) {
	adjX, adjY, err := legacy.AdjustPedersenCommitmentShifted(
		d.PedersenX, d.PedersenY,
		gens.G0X, gens.G0Y, tokenTypePed,
		gens.G1X, gens.G1Y, maxBits,
	)
	if err != nil {
		return nil, errors.Wrapf(ErrInvalidProof, "validator: adjusting migration Pedersen commitment: %s", err)
	}
	var assignment frontend.Circuit
	if params.IsPedersen(scheme) {
		assignment = &circuit.PedersenMigrationCircuit{
			AdjustedCommitmentX: emulated.ValueOf[emulated.BLS12381Fp](adjX),
			AdjustedCommitmentY: emulated.ValueOf[emulated.BLS12381Fp](adjY),
			ValueCommitInX:      d.spend.ValueHash,
			ValueCommitInY:      d.spend.ValueHashY,
		}
	} else {
		assignment = &circuit.MigrationCircuit{
			AdjustedCommitmentX: emulated.ValueOf[emulated.BLS12381Fp](adjX),
			AdjustedCommitmentY: emulated.ValueOf[emulated.BLS12381Fp](adjY),
			ValueHashIn:         d.spend.ValueHash,
		}
	}
	w, err := frontend.NewWitness(assignment, curve.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return nil, errors.Wrapf(err, "validator: building migration public witness")
	}

	return w, nil
}

// verifyMigrationProofs verifies every migration proof in parallel against
// the migration verifying key, with the type scalar of tokenType.
func (v *Validator) verifyMigrationProofs(decoded []decodedMigration, tokenType string) error {
	if err := v.migrationConfigured(); err != nil {
		return err
	}
	gens, err := setup.PedersenGeneratorCoordsFromDLog(v.legacy.PP)
	if err != nil {
		return errors.Wrap(err, "validator: reading ZKAT-DLOG Pedersen generators")
	}
	tokenTypePed := snarktoken.TokenTypePed(tokenType)
	jobs := make([]func() error, len(decoded))
	for i := range decoded {
		jobs[i] = func() error {
			pw, err := publicWitnessForMigration(decoded[i], gens, tokenTypePed, v.pp.MaxBits, v.pp.Curve, v.pp.CommitmentScheme)
			if err != nil {
				return err
			}
			if err := v.prepared.Backend().Verify(v.prepared.VKMigration(), decoded[i].proof, pw); err != nil {
				return errors.Wrapf(ErrInvalidProof, "migration input %d: %s", i, err)
			}

			return nil
		}
	}

	return runUntilFirstError(runtime.GOMAXPROCS(0), jobs)
}

func (v *Validator) verifyDLogUpgradeCrypto(a *snarktoken.IssueAction, actionTC *big.Int, decodedOutputs []decodedOutput) error {
	if len(a.TokenType) == 0 {
		return errors.Wrap(ErrMalformedAction, "ZKAT-DLOG upgrade without a token type")
	}
	decoded, err := v.decodeMigrationInputs(a)
	if err != nil {
		return err
	}
	var zeroField [fieldElementLen]byte
	if !bytes.Equal(a.TotalValue, zeroField[:]) {
		return errors.Wrap(ErrMalformedAction, "ZKAT-DLOG upgrade must have a zero TotalValue")
	}
	if err := v.verifyMigrationProofs(decoded, a.TokenType); err != nil {
		return err
	}
	migInputs := make([]decodedSpend, len(decoded))
	for i := range decoded {
		migInputs[i] = decoded[i].spend
	}

	return verifyActionProof(
		v.prepared,
		snarktoken.ActionTypeIssueMigration, actionTC, a.TypeCommitment,
		nil, migInputs, decodedOutputs,
		a.BalanceProof, 0,
	)
}

// validateDLogUpgradeInputs binds a ZKAT-DLOG upgrade issuance to the type it
// redeems: every input is a well-formed ZKAT-DLOG output of the configured
// generation, and TypeCommitment opens to TokenType with the revealed
// TypeRandomness, so the minted notes carry the type the migration proofs were
// verified against. Values are bound by the proofs and the binding signature
// (verifyDLogUpgradeCrypto), not here.
func (v *Validator) validateDLogUpgradeInputs(a *snarktoken.IssueAction) error {
	if err := v.migrationConfigured(); err != nil {
		return err
	}
	if _, err := snarktoken.SummarizeDLogInputs(a.Inputs, v.legacy.PP); err != nil {
		return errors.WithMessagef(errors.Join(ErrMalformedAction, err), "%s", err.Error())
	}

	return v.checkTypeOpening(a)
}

// checkTypeOpening checks that TypeCommitment opens to TokenType with the
// revealed TypeRandomness.
func (v *Validator) checkTypeOpening(a *snarktoken.IssueAction) error {
	if err := decodeRandomness(v.pp.Curve, v.pp.CommitmentScheme, a.TypeRandomness); err != nil {
		return errors.Wrapf(err, "validator: TypeRandomness")
	}
	tc, err := snarktoken.ComputeTypeCommitment(a.TokenType, a.TypeRandomness, v.pp.Curve, v.pp.CommitmentScheme)
	if err != nil {
		return errors.Wrap(err, "validator: recomputing type commitment")
	}
	if !bytes.Equal(tc, a.TypeCommitment) {
		return errors.Wrap(ErrTypeMismatch, "type commitment does not open to the redeemed type")
	}

	return nil
}
