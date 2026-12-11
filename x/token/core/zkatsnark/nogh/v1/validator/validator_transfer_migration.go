/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"bytes"
	"math/big"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/legacy"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

// validateDLogTransfer validates a TransferAction that spends at least one
// legacy ZKAT-DLOG output in place (possibly mixed with regular ZKAT-SNARK or
// fabtoken spends of the same type).
//
// Security binding:
//   - TypeCommitment == MiMC(enc(TokenType), TypeRandomness) binds the
//     cleartext TokenType to the TypeCommitment proven by every output and
//     regular spend.
//   - Each ZKAT-DLOG spend's MigrationCircuit proof binds the ledger token's
//     Pedersen commitment (read from InputTokens[i], which
//     TransferSignatureValidate binds byte-for-byte to the authoritative
//     ledger state) to TokenTypePed(TokenType) and to its value commitment.
//   - The binding signature conserves value across all spends (both regular
//     and ZKAT-DLOG) and all outputs under ActionTypeTransfer.
func (v *Validator) validateDLogTransfer(a *snarktoken.TransferAction) error {
	if err := v.migrationConfigured(); err != nil {
		return err
	}
	if len(a.InputTokens) != len(a.Inputs) {
		return errors.Wrapf(ErrMalformedAction, "ZKAT-DLOG in-place transfer has %d InputTokens for %d inputs", len(a.InputTokens), len(a.Inputs))
	}

	actionTC, err := decodeScalar(v.pp.Curve, a.TypeCommitment)
	if err != nil {
		return errors.Wrapf(err, "validator: TypeCommitment")
	}
	if _, err := decodeScalar(v.pp.Curve, a.TypeRandomness); err != nil {
		return errors.Wrapf(err, "validator: TypeRandomness")
	}
	expectedTC, err := snarktoken.ComputeTypeCommitment(a.TokenType, a.TypeRandomness, v.pp.Curve)
	if err != nil {
		return errors.Wrap(err, "validator: computing TypeCommitment")
	}
	if !bytes.Equal(expectedTC, a.TypeCommitment) {
		return errors.Wrap(ErrTypeMismatch, "TypeCommitment does not open to TokenType with TypeRandomness")
	}

	decodedOutputs, err := decodeAllOutputs(a.Outputs, v.pp.Curve)
	if err != nil {
		return err
	}

	allDecodedInputs := make([]decodedSpend, len(a.Inputs))
	var (
		regularSpendDescs []snarktoken.SpendDescription
		regularSpends     []decodedSpend
		dlogSpends        []decodedMigration
	)
	for i, s := range a.Inputs {
		if s.Migration == nil {
			ds, err := decodeSpendDescription(i, s, v.pp.Curve)
			if err != nil {
				return err
			}
			allDecodedInputs[i] = ds
			regularSpendDescs = append(regularSpendDescs, s)
			regularSpends = append(regularSpends, ds)

			continue
		}

		dm, err := v.decodeTransferMigrationSpend(i, a.InputTokens[i], s.Migration)
		if err != nil {
			return err
		}
		allDecodedInputs[i] = dm.spend
		dlogSpends = append(dlogSpends, dm)
	}

	if err := checkTypeCommitmentHomogeneity(actionTC, regularSpends, decodedOutputs); err != nil {
		return err
	}

	if err := verifyAllProofs(v.prepared, regularSpendDescs, regularSpends, a.Outputs, decodedOutputs); err != nil {
		return err
	}
	if err := v.verifyMigrationProofs(dlogSpends, a.TokenType); err != nil {
		return err
	}

	return verifyBindingSignature(
		v.pp.Curve,
		snarktoken.ActionTypeTransfer, a.TypeCommitment,
		allDecodedInputs, decodedOutputs,
		a.BindingSignature, 0,
	)
}

func (v *Validator) decodeTransferMigrationSpend(i int, rawToken []byte, m *snarktoken.MigrationDescription) (decodedMigration, error) {
	parsed, err := snarktoken.ParseDLogOutput(rawToken, v.legacy.PP)
	if err != nil {
		return decodedMigration{}, errors.WithMessagef(errors.Join(ErrMalformedAction, err), "input %d: %s", i, err.Error())
	}
	d := decodedMigration{proof: m.MigrationProof}
	d.spend.ValueCommitXBytes = m.ValueCommitInX
	d.spend.ValueCommitYBytes = m.ValueCommitInY
	if err := decodeFields(v.pp.Curve,
		namedField{"ValueCommitInX", m.ValueCommitInX, &d.spend.ValueCommitX},
		namedField{"ValueCommitInY", m.ValueCommitInY, &d.spend.ValueCommitY},
	); err != nil {
		return decodedMigration{}, errors.Wrapf(err, "input %d", i)
	}
	if err := checkValueCommitPoint(v.pp.Curve, m.ValueCommitInX, m.ValueCommitInY); err != nil {
		return decodedMigration{}, errors.Wrapf(err, "input %d", i)
	}
	xy := parsed.PedersenXY
	d.spend.CommitmentBytes = xy
	d.PedersenX = new(big.Int).SetBytes(xy[:legacy.PedersenCoordinateSize])
	d.PedersenY = new(big.Int).SetBytes(xy[legacy.PedersenCoordinateSize:])

	return d, nil
}
