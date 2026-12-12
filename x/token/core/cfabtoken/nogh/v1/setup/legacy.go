/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package setup

import (
	"crypto/sha256"

	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// ErrNoLegacyDLog is returned by LegacyDLog when no ZKAT-DLOG public parameters are embedded.
var ErrNoLegacyDLog = errors.New("setup: no ZKAT-DLOG public parameters configured")

// LegacyDLog is the parsed form of PublicParams.LegacyDLogPublicParams.
type LegacyDLog struct {
	// PP are the ZKAT-DLOG public parameters.
	PP *dlogsetup.PublicParams
	// Hash is the SHA-256 digest of the serialized ZKAT-DLOG public parameters, as stored
	// in LegacyDLogPublicParams. Upgrade proofs bind ZKAT-DLOG tokens to this hash.
	Hash driver.PPHash
}

// LegacyDLog parses and validates the embedded ZKAT-DLOG public parameters.
// It returns ErrNoLegacyDLog when none are embedded. Any curve accepted by ZKAT-DLOG is supported.
func (p *PublicParams) LegacyDLog() (*LegacyDLog, error) {
	if p == nil || len(p.LegacyDLogPublicParams) == 0 {
		return nil, ErrNoLegacyDLog
	}
	legacy, err := dlogsetup.NewPublicParamsFromBytes(p.LegacyDLogPublicParams, dlogsetup.DLogNoGHDriverName, dlogsetup.ProtocolV1)
	if err != nil {
		return nil, errors.Wrap(err, "setup: invalid ZKAT-DLOG public parameters")
	}
	if err := legacy.Validate(); err != nil {
		return nil, errors.Wrap(err, "setup: invalid ZKAT-DLOG public parameters")
	}
	digest := sha256.Sum256(p.LegacyDLogPublicParams)

	return &LegacyDLog{PP: legacy, Hash: digest[:]}, nil
}
