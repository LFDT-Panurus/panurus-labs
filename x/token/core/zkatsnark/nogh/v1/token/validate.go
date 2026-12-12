/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Byte lengths used by structural validation. These mirror the constants in
// the validator package but are intentionally redeclared here so the token
// package stays free of import cycles.
const (
	fieldElementLen = 32 // one Fr element, canonical encoding (BLS12-381 / BN254)
	signatureLen    = 96 // R.X (32) || R.Y (32) || S (32)
)

// Validate performs a structural self-check on the OutputDescription.
// It verifies that all cryptographic fields (CommitmentOut, ValueCommitOutX,
// ValueCommitOutY, TypeCommitment) are exactly 32 bytes and OutputProof is non-empty.
func (o *OutputDescription) Validate() error {
	if len(o.CommitmentOut) != fieldElementLen {
		return errors.Errorf("CommitmentOut must be %d bytes, got %d", fieldElementLen, len(o.CommitmentOut))
	}
	if len(o.ValueCommitOutX) != fieldElementLen {
		return errors.Errorf("ValueCommitOutX must be %d bytes, got %d", fieldElementLen, len(o.ValueCommitOutX))
	}
	if len(o.ValueCommitOutY) != fieldElementLen {
		return errors.Errorf("ValueCommitOutY must be %d bytes, got %d", fieldElementLen, len(o.ValueCommitOutY))
	}
	if len(o.TypeCommitment) != fieldElementLen {
		return errors.Errorf("TypeCommitment must be %d bytes, got %d", fieldElementLen, len(o.TypeCommitment))
	}
	if len(o.OutputProof) == 0 {
		return errors.New("OutputProof must not be empty")
	}

	return nil
}

// Validate performs a structural self-check on the SpendDescription.
// For a regular spend, all cryptographic fields (CommitmentIn, ValueCommitInX,
// ValueCommitInY, TypeCommitment) must be 32 bytes and SpendProof non-empty.
// For an in-place ZKAT-DLOG migration spend (Migration != nil), the regular
// spend fields must be empty and the MigrationDescription fields must be valid.
func (s *SpendDescription) Validate() error {
	if s.Migration != nil {
		if len(s.CommitmentIn) != 0 || len(s.ValueCommitInX) != 0 || len(s.ValueCommitInY) != 0 ||
			len(s.TypeCommitment) != 0 || len(s.SpendProof) != 0 || len(s.UpgradeRandomness) != 0 {
			return errors.New("migration spend must not set regular spend fields")
		}
		if len(s.Migration.ValueCommitInX) != fieldElementLen {
			return errors.Errorf("Migration.ValueCommitInX must be %d bytes, got %d", fieldElementLen, len(s.Migration.ValueCommitInX))
		}
		if len(s.Migration.ValueCommitInY) != fieldElementLen {
			return errors.Errorf("Migration.ValueCommitInY must be %d bytes, got %d", fieldElementLen, len(s.Migration.ValueCommitInY))
		}
		if len(s.Migration.MigrationProof) == 0 {
			return errors.New("Migration.MigrationProof must not be empty")
		}

		return nil
	}
	if len(s.CommitmentIn) != fieldElementLen {
		return errors.Errorf("CommitmentIn must be %d bytes, got %d", fieldElementLen, len(s.CommitmentIn))
	}
	if len(s.ValueCommitInX) != fieldElementLen {
		return errors.Errorf("ValueCommitInX must be %d bytes, got %d", fieldElementLen, len(s.ValueCommitInX))
	}
	if len(s.ValueCommitInY) != fieldElementLen {
		return errors.Errorf("ValueCommitInY must be %d bytes, got %d", fieldElementLen, len(s.ValueCommitInY))
	}
	if len(s.TypeCommitment) != fieldElementLen {
		return errors.Errorf("TypeCommitment must be %d bytes, got %d", fieldElementLen, len(s.TypeCommitment))
	}
	if len(s.SpendProof) == 0 {
		return errors.New("SpendProof must not be empty")
	}

	return nil
}
