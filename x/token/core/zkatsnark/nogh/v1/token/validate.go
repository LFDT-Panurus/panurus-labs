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
)

// Validate performs a structural self-check on the OutputDescription.
// It verifies that CommitmentOut is exactly 32 bytes.
func (o *OutputDescription) Validate() error {
	if len(o.CommitmentOut) != fieldElementLen {
		return errors.Errorf("CommitmentOut must be %d bytes, got %d", fieldElementLen, len(o.CommitmentOut))
	}

	return nil
}

// Validate performs a structural self-check on the SpendDescription.
// For a regular spend, CommitmentIn must be 32 bytes.
// For an in-place ZKAT-DLOG migration spend (Migration != nil), the regular
// spend fields must be empty and the MigrationDescription fields must be valid.
func (s *SpendDescription) Validate() error {
	if s.Migration != nil {
		if len(s.CommitmentIn) != 0 || len(s.UpgradeRandomness) != 0 {
			return errors.New("migration spend must not set regular spend fields")
		}
		if len(s.Migration.ValueHashIn) != fieldElementLen {
			return errors.Errorf("Migration.ValueHashIn must be %d bytes, got %d", fieldElementLen, len(s.Migration.ValueHashIn))
		}
		if len(s.Migration.MigrationProof) == 0 {
			return errors.New("Migration.MigrationProof must not be empty")
		}

		return nil
	}
	if len(s.CommitmentIn) != fieldElementLen {
		return errors.Errorf("CommitmentIn must be %d bytes, got %d", fieldElementLen, len(s.CommitmentIn))
	}

	return nil
}
