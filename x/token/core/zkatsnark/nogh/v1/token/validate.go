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
	pedersenLen     = 64 // uncompressed twisted Edwards point X || Y
)

func isValidCommitmentLen(n int) bool {
	return n == fieldElementLen || n == pedersenLen
}

// Validate performs a structural self-check on the OutputDescription.
// It verifies that CommitmentOut is 32 bytes (hash commitment) or 64 bytes
// (twisted Edwards Pedersen commitment X || Y).
func (o *OutputDescription) Validate() error {
	if !isValidCommitmentLen(len(o.CommitmentOut)) {
		return errors.Errorf("CommitmentOut must be %d or %d bytes, got %d", fieldElementLen, pedersenLen, len(o.CommitmentOut))
	}

	return nil
}

// Validate performs a structural self-check on the SpendDescription.
// For a regular spend, CommitmentIn must be 32 or 64 bytes.
// For an in-place ZKAT-DLOG migration spend (Migration != nil), the regular
// spend fields must be empty and the MigrationDescription fields must be valid.
func (s *SpendDescription) Validate() error {
	if s.Migration != nil {
		if len(s.CommitmentIn) != 0 || len(s.UpgradeRandomness) != 0 {
			return errors.New("migration spend must not set regular spend fields")
		}
		if !isValidCommitmentLen(len(s.Migration.ValueHashIn)) {
			return errors.Errorf("Migration.ValueHashIn must be %d or %d bytes, got %d", fieldElementLen, pedersenLen, len(s.Migration.ValueHashIn))
		}
		if len(s.Migration.MigrationProof) == 0 {
			return errors.New("Migration.MigrationProof must not be empty")
		}

		return nil
	}
	if !isValidCommitmentLen(len(s.CommitmentIn)) {
		return errors.Errorf("CommitmentIn must be %d or %d bytes, got %d", fieldElementLen, pedersenLen, len(s.CommitmentIn))
	}

	return nil
}
