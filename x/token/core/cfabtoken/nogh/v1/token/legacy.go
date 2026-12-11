/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	"bytes"
	"context"
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	fabactions "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1/actions"
	dlogmath "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/crypto/math"
	"github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/crypto/upgrade"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	dlogtoken "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/tokens"
	"github.com/LFDT-Panurus/panurus/token/services/tokens/core/comm"
	"github.com/LFDT-Panurus/panurus/token/services/tokens/core/fabtoken"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// FabtokenPrecisions are the precisions of the fabtoken formats supported by Panurus.
var FabtokenPrecisions = []uint64{16, 32, 64}

// ErrInvalidLegacyInput is returned when a legacy fabtoken or comm input is malformed or invalid.
var ErrInvalidLegacyInput = errors.New("invalid legacy input")

// FabtokenInput is the parsed content of a legacy fabtoken ledger output.
type FabtokenInput struct {
	// Owner is the identity that owns the fabtoken.
	Owner driver.Identity
	// Type is the token type.
	Type token2.Type
	// Value is the positive token quantity.
	Value uint64
}

// DLogOpening is the verified opening of a legacy ZKAT-DLOG (comm) ledger output.
type DLogOpening struct {
	// Owner is the identity that owns the commitment token.
	Owner driver.Identity
	// Type is the committed token type.
	Type token2.Type
	// Value is the committed positive value.
	Value uint64
}

// IsFabtokenOutput reports whether raw is tagged as a fabtoken output (type 1).
// It does not check that the content is well-formed (see ParseFabtokenOutput).
func IsFabtokenOutput(raw []byte) bool {
	typed, err := tokens.UnmarshalTypedToken(raw)

	return err == nil && typed.Type == fabtoken.Type
}

// IsDLogOutput reports whether raw is tagged as a ZKAT-DLOG commitment output (type 2).
// It does not check that the content is well-formed (see OpenDLogOutput).
func IsDLogOutput(raw []byte) bool {
	typed, err := tokens.UnmarshalTypedToken(raw)

	return err == nil && typed.Type == comm.Type
}

// ParseFabtokenOutput parses raw as a fabtoken output with a non-empty owner and type,
// and a positive quantity representable with precision bits.
func ParseFabtokenOutput(raw []byte, precision uint64) (*FabtokenInput, error) {
	if !IsFabtokenOutput(raw) {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "not a fabtoken output")
	}
	out := &fabactions.Output{}
	if err := out.Deserialize(raw); err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "not a fabtoken output"))
	}
	if len(out.Owner) == 0 {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "empty owner")
	}
	if len(out.Type) == 0 {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "empty token type")
	}
	q, err := token2.NewUBigQuantity(out.Quantity, precision)
	if err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrapf(err, "invalid quantity [%s]", out.Quantity))
	}
	if q.Sign() <= 0 || !q.IsUint64() {
		return nil, errors.Wrapf(ErrInvalidLegacyInput, "quantity [%s] out of range", out.Quantity)
	}

	return &FabtokenInput{Owner: out.Owner, Type: out.Type, Value: q.Uint64()}, nil
}

// ParseUpgradeFabtokenInput parses raw as a fabtoken output eligible for burn-and-re-issue:
// its owner must be a plain identity (x509, idemix, or idemix nym), since script, multisig,
// and policy owners cannot sign an upgrade proof.
func ParseUpgradeFabtokenInput(raw []byte, precision uint64) (*FabtokenInput, error) {
	in, err := ParseFabtokenOutput(raw, precision)
	if err != nil {
		return nil, err
	}
	if err := checkPlainOwner(in.Owner); err != nil {
		return nil, err
	}

	return in, nil
}

// OpenDLogOutput parses raw as a ZKAT-DLOG (comm) output and verifies its Pedersen commitment
// against metadataRaw using the curve and generators of legacyPP. If maxValue > 0, the opened
// value must not exceed maxValue.
func OpenDLogOutput(raw, metadataRaw []byte, legacyPP *dlogsetup.PublicParams, maxValue uint64) (*DLogOpening, error) {
	if legacyPP == nil {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "ZKAT-DLOG public parameters not configured")
	}
	if !IsDLogOutput(raw) {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "not a ZKAT-DLOG output")
	}
	out := &dlogtoken.Token{}
	if err := out.Deserialize(raw, legacyPP.Curve); err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "not a ZKAT-DLOG output"))
	}
	if len(out.Owner) == 0 {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "empty owner")
	}
	if err := dlogmath.CheckElement(out.Data, legacyPP.Curve); err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "invalid commitment"))
	}
	md := &dlogtoken.Metadata{}
	if err := md.Deserialize(metadataRaw, legacyPP.Curve); err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "invalid ZKAT-DLOG token metadata"))
	}
	if len(md.Type) == 0 {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "empty token type in opening")
	}
	if err := dlogmath.CheckBaseElement(md.Value, legacyPP.Curve); err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "invalid value in opening"))
	}
	if err := dlogmath.CheckBaseElement(md.BlindingFactor, legacyPP.Curve); err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "invalid blinding factor in opening"))
	}
	if _, err := out.ToClear(md, legacyPP); err != nil {
		return nil, errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "opening does not match the commitment"))
	}
	valueInt := md.Value.BigInt()
	if valueInt.Sign() <= 0 || !valueInt.IsUint64() {
		return nil, errors.Wrap(ErrInvalidLegacyInput, "value out of uint64 range")
	}
	v := valueInt.Uint64()
	if maxValue > 0 && v > maxValue {
		return nil, errors.Wrapf(ErrInvalidLegacyInput, "value [%d] exceeds the maximum [%d]", v, maxValue)
	}

	return &DLogOpening{Owner: out.Owner, Type: md.Type, Value: v}, nil
}

// OpenUpgradeDLogOutput opens a ZKAT-DLOG (comm) output for burn-and-re-issue: it checks that
// the owner is a plain identity (x509, idemix, or idemix nym) and does not cap the value to
// MaxTokenValue (the issuer splits the total across outputs).
func OpenUpgradeDLogOutput(raw, metadataRaw []byte, legacyPP *dlogsetup.PublicParams) (*DLogOpening, error) {
	opened, err := OpenDLogOutput(raw, metadataRaw, legacyPP, 0)
	if err != nil {
		return nil, err
	}
	if err := checkPlainOwner(opened.Owner); err != nil {
		return nil, err
	}

	return opened, nil
}

// checkPlainOwner checks that owner is a non-empty x509, idemix, or idemix nym identity.
func checkPlainOwner(owner driver.Identity) error {
	if len(owner) == 0 {
		return errors.Wrap(ErrInvalidLegacyInput, "empty owner")
	}
	typed, err := identity.UnmarshalTypedIdentity(owner)
	if err != nil {
		return errors.Join(ErrInvalidLegacyInput, errors.Wrap(err, "malformed owner"))
	}
	switch typed.Type {
	case driver.X509IdentityType, driver.IdemixIdentityType, driver.IdemixNymIdentityType:
		return nil
	default:
		return errors.Wrapf(ErrInvalidLegacyInput, "unsupported owner identity type [%d]", typed.Type)
	}
}

// maxValueForPrecision returns 2^precision - 1 for 1 <= precision <= 64.
func maxValueForPrecision(precision uint64) uint64 {
	if precision >= 64 {
		return ^uint64(0)
	}

	return uint64(1<<precision) - 1
}

// precisionFitsInPlace reports whether every value of a token with the given precision
// fits within pp's precision and MaxTokenValue.
func precisionFitsInPlace(pp *setup.PublicParams, precision uint64) bool {
	if pp == nil || precision == 0 || precision > pp.Precision() {
		return false
	}

	return maxValueForPrecision(precision) <= pp.MaxTokenValue()
}

// InPlaceFabtokenPrecisions returns the fabtoken precisions that cfabtoken spends directly
// in place inside a transfer. Fabtoken outputs of a higher precision are upgraded by
// burn-and-re-issue through TokensUpgradeService instead.
func InPlaceFabtokenPrecisions(pp *setup.PublicParams) []uint64 {
	if pp == nil {
		return nil
	}
	var res []uint64
	for _, p := range FabtokenPrecisions {
		if precisionFitsInPlace(pp, p) {
			res = append(res, p)
		}
	}

	return res
}

// InPlaceDLogFormats returns the ZKAT-DLOG (comm) token formats of legacyPP that cfabtoken
// spends directly in place inside a transfer. Any format of legacyPP not returned here is
// upgraded by burn-and-re-issue through TokensUpgradeService instead.
func InPlaceDLogFormats(pp *setup.PublicParams, legacyPP *dlogsetup.PublicParams) ([]token2.Format, error) {
	if pp == nil || legacyPP == nil {
		return nil, nil
	}
	maxBitLen := legacyPP.BitLength()
	var formats []token2.Format
	for _, p := range dlogsetup.SupportedPrecisions {
		if p > maxBitLen {
			continue
		}
		if !precisionFitsInPlace(pp, p) {
			continue
		}
		format, err := dlogtoken.SupportedTokenFormat(legacyPP, p)
		if err != nil {
			return nil, errors.Wrapf(err, "failed computing ZKAT-DLOG token format with precision [%d]", p)
		}
		formats = append(formats, format)
	}

	return formats, nil
}

// LegacyDLogResolver implements upgrade.PublicParamsResolver over the single generation
// of ZKAT-DLOG public parameters embedded in cfabtoken's public parameters.
type LegacyDLogResolver struct {
	legacy  *setup.LegacyDLog
	formats []token2.Format
}

// NewLegacyDLogResolver returns a resolver for the passed ZKAT-DLOG public parameters.
func NewLegacyDLogResolver(legacyDLog *setup.LegacyDLog) (*LegacyDLogResolver, error) {
	if legacyDLog == nil || legacyDLog.PP == nil {
		return nil, errors.New("nil ZKAT-DLOG public parameters")
	}
	formats, err := dlogtoken.CommTokenFormats(legacyDLog.PP)
	if err != nil {
		return nil, errors.Wrap(err, "failed computing ZKAT-DLOG token formats")
	}

	return &LegacyDLogResolver{legacy: legacyDLog, formats: formats}, nil
}

// Formats returns the ZKAT-DLOG token formats this resolver knows.
func (r *LegacyDLogResolver) Formats() []token2.Format {
	return slices.Clone(r.formats)
}

// LegacyDLog returns the ZKAT-DLOG public parameters this resolver serves.
func (r *LegacyDLogResolver) LegacyDLog() *setup.LegacyDLog {
	return r.legacy
}

// ByFormat returns the ZKAT-DLOG public parameters and their hash if they produce format.
func (r *LegacyDLogResolver) ByFormat(_ context.Context, format token2.Format) (*dlogsetup.PublicParams, driver.PPHash, error) {
	if !slices.Contains(r.formats, format) {
		return nil, nil, errors.Wrapf(upgrade.ErrPublicParamsNotFound, "format [%s] is not a ZKAT-DLOG upgradable format", format)
	}

	return r.legacy.PP, slices.Clone(r.legacy.Hash), nil
}

// ByHashAndFormat returns the ZKAT-DLOG public parameters if they are stored under hash and produce format.
func (r *LegacyDLogResolver) ByHashAndFormat(_ context.Context, hash driver.PPHash, format token2.Format) (*dlogsetup.PublicParams, error) {
	if !bytes.Equal(hash, r.legacy.Hash) {
		return nil, errors.Wrapf(upgrade.ErrPublicParamsNotFound, "unknown ZKAT-DLOG public parameters hash")
	}
	if !slices.Contains(r.formats, format) {
		return nil, errors.Errorf("ZKAT-DLOG public parameters do not produce format [%s]", format)
	}

	return r.legacy.PP, nil
}

var _ upgrade.PublicParamsResolver = (*LegacyDLogResolver)(nil)
