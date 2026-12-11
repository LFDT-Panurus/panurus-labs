/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1

import (
	"context"
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	fabtokenv1 "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1"
	fabactions "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1/actions"
	dlogmath "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/crypto/math"
	"github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/crypto/upgrade"
	dlogtoken "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// TokensService extracts the clear tokens from ledger outputs and their metadata.
// It supports native hashcomm outputs as well as legacy fabtoken and ZKAT-DLOG (comm) outputs.
type TokensService struct {
	// IdentityDeserializer extracts the recipients of an owner.
	IdentityDeserializer driver.RecipientExtractor
	// OutputTokenFormat is the format of the native tokens of the public parameters.
	OutputTokenFormat token.Format
	// SupportedTokenFormatList lists all token formats spendable directly in place.
	SupportedTokenFormatList []token.Format
	pp                       *setup.PublicParams
	legacy                   *setup.LegacyDLog
}

// NewTokensService returns a TokensService for pp.
func NewTokensService(pp *setup.PublicParams, identityDeserializer driver.RecipientExtractor) (*TokensService, error) {
	if pp == nil {
		return nil, errors.New("nil public parameters")
	}
	format, err := SupportedTokenFormat(pp)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed getting supported token types")
	}

	formats := []token.Format{format}
	for _, precision := range ctoken.InPlaceFabtokenPrecisions(pp) {
		f, err := fabtokenv1.SupportedTokenFormat(precision)
		if err != nil {
			return nil, errors.Wrapf(err, "failed computing fabtoken token format with precision [%d]", precision)
		}
		formats = append(formats, f)
	}

	var legacy *setup.LegacyDLog
	legacy, err = pp.LegacyDLog()
	if err != nil {
		if !errors.Is(err, setup.ErrNoLegacyDLog) {
			return nil, errors.WithMessagef(err, "invalid ZKAT-DLOG public parameters")
		}
		legacy = nil
	} else {
		dlogFormats, err := ctoken.InPlaceDLogFormats(pp, legacy.PP)
		if err != nil {
			return nil, errors.WithMessagef(err, "failed computing ZKAT-DLOG in-place token formats")
		}
		formats = append(formats, dlogFormats...)
	}

	return &TokensService{
		IdentityDeserializer:     identityDeserializer,
		OutputTokenFormat:        format,
		SupportedTokenFormatList: formats,
		pp:                       pp,
		legacy:                   legacy,
	}, nil
}

// Recipients returns the recipients of the owner of the ledger output. A redeem has none.
func (s *TokensService) Recipients(output driver.TokenOutput) ([]driver.Identity, error) {
	if ctoken.IsFabtokenOutput(output) {
		out := &fabactions.Output{}
		if err := out.Deserialize(output); err != nil {
			return nil, errors.Wrap(err, "failed unmarshalling fabtoken output")
		}
		if len(out.Owner) == 0 {
			return nil, nil
		}

		return s.IdentityDeserializer.Recipients(out.Owner)
	}
	if ctoken.IsDLogOutput(output) {
		if s.legacy == nil {
			return nil, errors.New("ZKAT-DLOG output, but no ZKAT-DLOG public parameters are configured")
		}
		out := &dlogtoken.Token{}
		if err := out.Deserialize(output, s.legacy.PP.Curve); err != nil {
			return nil, errors.Wrap(err, "failed unmarshalling ZKAT-DLOG output")
		}
		if len(out.Owner) == 0 {
			return nil, nil
		}

		return s.IdentityDeserializer.Recipients(out.Owner)
	}
	tok := &ctoken.Token{}
	if err := tok.Deserialize(output); err != nil {
		return nil, errors.Wrap(err, "failed unmarshalling token")
	}
	if tok.IsRedeem() {
		return nil, nil
	}
	recipients, err := s.IdentityDeserializer.Recipients(tok.Owner)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to get recipients")
	}

	return recipients, nil
}

// Deobfuscate rebuilds the clear token from the ledger output and its serialized opening.
// It handles native hashcomm outputs, legacy fabtoken outputs, and legacy ZKAT-DLOG (comm) outputs.
func (s *TokensService) Deobfuscate(_ context.Context, output driver.TokenOutput, outputMetadata driver.TokenOutputMetadata) (*token.Token, driver.Identity, []driver.Identity, token.Format, error) {
	if ctoken.IsFabtokenOutput(output) {
		return s.deobfuscateFabtoken(output, outputMetadata)
	}
	if ctoken.IsDLogOutput(output) {
		return s.deobfuscateDLog(output, outputMetadata)
	}

	tok := &ctoken.Token{}
	if err := tok.Deserialize(output); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed unmarshalling token")
	}
	op := &ctoken.Opening{}
	if err := op.Deserialize(outputMetadata); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed unmarshalling token information")
	}
	if op.Value == 0 {
		return nil, nil, nil, "", errors.New("token value cannot be zero")
	}
	if op.Value > s.pp.MaxTokenValue() {
		return nil, nil, nil, "", errors.Errorf("value [%d] exceeds the maximum [%d]", op.Value, s.pp.MaxTokenValue())
	}
	clear, err := ctoken.ToClear(tok, op, s.pp.Precision())
	if err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed to deobfuscate token")
	}
	var recipients []driver.Identity
	if !tok.IsRedeem() {
		recipients, err = s.IdentityDeserializer.Recipients(tok.Owner)
		if err != nil {
			return nil, nil, nil, "", errors.Wrapf(err, "failed to get recipients")
		}
	}

	var issuer driver.Identity
	if len(op.Issuer) != 0 {
		issuer = op.Issuer
	}

	return clear, issuer, recipients, s.OutputTokenFormat, nil
}

func (s *TokensService) deobfuscateFabtoken(output driver.TokenOutput, outputMetadata driver.TokenOutputMetadata) (*token.Token, driver.Identity, []driver.Identity, token.Format, error) {
	out := &fabactions.Output{}
	if err := out.Deserialize(output); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed unmarshalling fabtoken output")
	}
	md := &fabactions.OutputMetadata{}
	if err := md.Deserialize(outputMetadata); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed unmarshalling fabtoken output metadata")
	}
	var recipients []driver.Identity
	if len(out.Owner) != 0 {
		var err error
		recipients, err = s.IdentityDeserializer.Recipients(out.Owner)
		if err != nil {
			return nil, nil, nil, "", errors.Wrapf(err, "failed to get recipients")
		}
	}

	return &token.Token{Owner: out.Owner, Type: out.Type, Quantity: out.Quantity}, md.Issuer, recipients, s.OutputTokenFormat, nil
}

func (s *TokensService) deobfuscateDLog(output driver.TokenOutput, outputMetadata driver.TokenOutputMetadata) (*token.Token, driver.Identity, []driver.Identity, token.Format, error) {
	if s.legacy == nil {
		return nil, nil, nil, "", errors.New("ZKAT-DLOG output, but no ZKAT-DLOG public parameters are configured")
	}
	out := &dlogtoken.Token{}
	if err := out.Deserialize(output, s.legacy.PP.Curve); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed unmarshalling ZKAT-DLOG output")
	}
	if err := dlogmath.CheckElement(out.Data, s.legacy.PP.Curve); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "invalid ZKAT-DLOG commitment")
	}
	md := &dlogtoken.Metadata{}
	if err := md.Deserialize(outputMetadata, s.legacy.PP.Curve); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed unmarshalling ZKAT-DLOG output metadata")
	}
	if err := dlogmath.CheckBaseElement(md.Value, s.legacy.PP.Curve); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "invalid value in ZKAT-DLOG output metadata")
	}
	if err := dlogmath.CheckBaseElement(md.BlindingFactor, s.legacy.PP.Curve); err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "invalid blinding factor in ZKAT-DLOG output metadata")
	}
	clear, err := out.ToClear(md, s.legacy.PP)
	if err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed to open ZKAT-DLOG output")
	}
	var recipients []driver.Identity
	if len(out.Owner) != 0 {
		recipients, err = s.IdentityDeserializer.Recipients(out.Owner)
		if err != nil {
			return nil, nil, nil, "", errors.Wrapf(err, "failed to get recipients")
		}
	}
	format, err := dlogtoken.SupportedTokenFormat(s.legacy.PP, s.legacy.PP.BitLength())
	if err != nil {
		return nil, nil, nil, "", errors.Wrap(err, "failed computing ZKAT-DLOG token format")
	}

	return clear, md.Issuer, recipients, format, nil
}

// SupportedTokenFormats returns the token formats spendable directly in place.
func (s *TokensService) SupportedTokenFormats() []token.Format {
	return slices.Clone(s.SupportedTokenFormatList)
}

// TokensUpgradeService is the burn-and-re-issue upgrade service of cfabtoken.
// It handles legacy fabtoken and ZKAT-DLOG (comm) formats that are not spendable in place.
type TokensUpgradeService = upgrade.Service

// NewTokensUpgradeService returns a TokensUpgradeService for cfabtoken.
// supportedTokenFormats are the formats spendable directly in place (never upgrade-eligible).
// legacy resolves ZKAT-DLOG commitment formats that can be upgraded; nil restricts upgrades to fabtoken.
func NewTokensUpgradeService(
	logger logging.Logger,
	deserializer upgrade.Deserializer,
	identityProvider upgrade.IdentityProvider,
	supportedTokenFormats []token.Format,
	legacy upgrade.PublicParamsResolver,
) (*TokensUpgradeService, error) {
	var fabtokenFormats []token.Format
	for _, p := range ctoken.FabtokenPrecisions {
		format, err := fabtokenv1.SupportedTokenFormat(p)
		if err != nil {
			return nil, errors.Wrapf(err, "failed computing fabtoken token format with precision [%d]", p)
		}
		if !slices.Contains(supportedTokenFormats, format) {
			fabtokenFormats = append(fabtokenFormats, format)
		}
	}

	// MaxPrecision only bounds quantity parsing in upgrade.Service.processFabtoken;
	// eligible fabtoken formats are already constrained by UpgradeSupportedTokenFormatList
	// (the complement of supportedTokenFormats). Using 64 allows upgrading legacy 64-bit
	// fabtokens whose value exceeds 2^pp.Precision()-1 before splitUpgradeTotal splits them.
	return &upgrade.Service{
		Logger:                          logger,
		MaxPrecision:                    64,
		UpgradeSupportedTokenFormatList: fabtokenFormats,
		SupportedTokenFormatList:        slices.Clone(supportedTokenFormats),
		Deserializer:                    deserializer,
		IdentityProvider:                identityProvider,
		PublicParamsHistory:             legacy,
	}, nil
}

// SupportedTokenFormat returns the token format id derived from the driver name and version,
// the hash-commitment token type, the quantity precision, and the owner identity type.
func SupportedTokenFormat(pp *setup.PublicParams) (token.Format, error) {
	hasher := utils.NewSHA256Hasher()
	if err := errors.Join(
		hasher.AddString(string(pp.DriverName)),
		hasher.AddUInt64(uint64(pp.DriverVersion)),
		hasher.AddInt(int(hashcomm.Type)),
		hasher.AddUInt64(pp.Precision()),
		hasher.AddInt32(identity.CommittedEIDIdentityType),
	); err != nil {
		return "", errors.Wrapf(err, "failed to generate token format")
	}

	return token.Format(hasher.HexDigest()), nil
}
