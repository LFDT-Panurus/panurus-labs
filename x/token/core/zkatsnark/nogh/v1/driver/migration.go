/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/crypto/upgrade"
)

// newMigrationProver returns a lazy prover of ZKAT-DLOG migration proofs, or
// nil when the public parameters embed no ZKAT-DLOG public parameters or carry
// no migration proving key: the node then refuses ZKAT-DLOG upgrades.
// Compilation of MigrationCircuit and deserialization of PKMigration happen on
// the first Prove call so auditors, endorsers, and owners without legacy
// ZKAT-DLOG tokens pay no memory or CPU cost for them.
func newMigrationProver(p *pp.PublicParams, proverParams *prepared.Prover) (*prover.MigrationProver, error) {
	if len(p.LegacyDLogPublicParams) == 0 || len(p.PKMigration) == 0 {
		return nil, nil
	}

	return prover.NewLazyMigrationProver(proverParams)
}

// legacyDLogResolver returns the resolver of the ZKAT-DLOG formats that must be
// upgraded through the issuer (burn-and-re-issue), or nil when the public
// parameters embed no ZKAT-DLOG public parameters or when those ZKAT-DLOG
// formats are already spendable in place inside transfers.
func legacyDLogResolver(p *pp.PublicParams) (upgrade.PublicParamsResolver, error) {
	legacy, err := p.LegacyDLog()
	if errors.Is(err, pp.ErrNoLegacyDLog) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if token.InPlaceDLog(p, legacy) {
		return nil, nil
	}

	return token.NewLegacyDLogResolver(legacy)
}
