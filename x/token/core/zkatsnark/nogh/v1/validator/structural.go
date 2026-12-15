/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

const (
	fieldElementLen = 32 // one Fr element, canonical encoding (both BLS12-381 and BN254 have 32-byte scalars)
)

func resolveCommitmentLen(scheme []string) int {
	if len(scheme) > 0 {
		return params.CommitmentByteLen(scheme[0])
	}

	return fieldElementLen
}

func validateSpendDescriptionShape(i int, d snarktoken.SpendDescription, commitLen int) error {
	if d.Migration != nil {
		if len(d.CommitmentIn) != 0 || len(d.UpgradeRandomness) != 0 {
			return errors.Wrapf(ErrMalformedAction, "input %d: migration spend must not set regular spend fields", i)
		}
		if len(d.Migration.ValueHashIn) != commitLen {
			return errors.Wrapf(ErrMalformedAction, "input %d: Migration.ValueHashIn must be %d bytes, got %d", i, commitLen, len(d.Migration.ValueHashIn))
		}
		if len(d.Migration.MigrationProof) == 0 {
			return errors.Wrapf(ErrMalformedAction, "input %d: Migration.MigrationProof must not be empty", i)
		}

		return nil
	}
	if len(d.CommitmentIn) != commitLen {
		return errors.Wrapf(ErrMalformedAction, "input %d: CommitmentIn must be %d bytes, got %d", i, commitLen, len(d.CommitmentIn))
	}

	return nil
}

func validateOutputDescriptionShape(j int, d snarktoken.OutputDescription, commitLen int) error {
	if len(d.CommitmentOut) != commitLen {
		return errors.Wrapf(ErrMalformedAction, "output %d: CommitmentOut must be %d bytes, got %d", j, commitLen, len(d.CommitmentOut))
	}

	return nil
}

func validateBalanceProofShape(bp *snarktoken.BalanceProof) error {
	if bp == nil {
		return errors.Wrapf(ErrMalformedAction, "BalanceProof must not be nil")
	}
	if len(bp.Proof) == 0 {
		return errors.Wrapf(ErrMalformedAction, "BalanceProof.Proof must not be empty")
	}

	return nil
}

func validateTransferActionShape(a *snarktoken.TransferAction, scheme ...string) error {
	commitLen := resolveCommitmentLen(scheme)
	if len(a.Inputs) == 0 && len(a.Outputs) == 0 {
		return errors.Wrapf(ErrMalformedAction, "transfer action has no inputs and no outputs")
	}
	if len(a.TypeCommitment) != commitLen {
		return errors.Wrapf(ErrMalformedAction, "TypeCommitment must be %d bytes, got %d", commitLen, len(a.TypeCommitment))
	}
	for i, d := range a.Inputs {
		if err := validateSpendDescriptionShape(i, d, commitLen); err != nil {
			return err
		}
	}
	if a.HasDLogSpends() {
		if len(a.TokenType) == 0 {
			return errors.Wrapf(ErrMalformedAction, "ZKAT-DLOG in-place transfer must reveal TokenType")
		}
		if len(a.TypeRandomness) != fieldElementLen {
			return errors.Wrapf(ErrMalformedAction, "TypeRandomness must be %d bytes, got %d", fieldElementLen, len(a.TypeRandomness))
		}
	} else {
		if len(a.TokenType) != 0 {
			return errors.Wrapf(ErrMalformedAction, "TokenType must be empty without ZKAT-DLOG migration inputs")
		}
		if len(a.TypeRandomness) != 0 {
			return errors.Wrapf(ErrMalformedAction, "TypeRandomness must be empty without ZKAT-DLOG migration inputs")
		}
	}
	for j, d := range a.Outputs {
		if err := validateOutputDescriptionShape(j, d, commitLen); err != nil {
			return err
		}
	}

	return validateBalanceProofShape(a.BalanceProof)
}

func validateIssueActionShape(a *snarktoken.IssueAction, scheme ...string) error {
	commitLen := resolveCommitmentLen(scheme)
	if len(a.Outputs) == 0 {
		return errors.Wrapf(ErrMalformedAction, "issue action has no outputs")
	}
	if len(a.TotalValue) != fieldElementLen {
		return errors.Wrapf(ErrMalformedAction, "TotalValue must be %d bytes, got %d", fieldElementLen, len(a.TotalValue))
	}
	if len(a.TypeCommitment) != commitLen {
		return errors.Wrapf(ErrMalformedAction, "TypeCommitment must be %d bytes, got %d", commitLen, len(a.TypeCommitment))
	}
	for j, d := range a.Outputs {
		if err := validateOutputDescriptionShape(j, d, commitLen); err != nil {
			return err
		}
	}

	return validateBalanceProofShape(a.BalanceProof)
}
