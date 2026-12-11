/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1

import (
	"context"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// TokensService extracts the clear tokens from ledger outputs and their metadata.
type TokensService struct {
	// IdentityDeserializer extracts the recipients of an owner.
	IdentityDeserializer driver.RecipientExtractor
	// OutputTokenFormat is the format of the tokens of the public parameters.
	OutputTokenFormat token.Format
	pp                *setup.PublicParams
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

	return &TokensService{IdentityDeserializer: identityDeserializer, OutputTokenFormat: format, pp: pp}, nil
}

// Recipients returns the recipients of the owner of the ledger output. A redeem has none.
func (s *TokensService) Recipients(output driver.TokenOutput) ([]driver.Identity, error) {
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

// Deobfuscate rebuilds the clear token from the ledger output and its serialized opening. It fails
// if the opening does not match the commitment. The issuer is the one in the opening, set for the outputs of an issue action only.
func (s *TokensService) Deobfuscate(_ context.Context, output driver.TokenOutput, outputMetadata driver.TokenOutputMetadata) (*token.Token, driver.Identity, []driver.Identity, token.Format, error) {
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

// SupportedTokenFormats returns the token formats of the driver.
func (s *TokensService) SupportedTokenFormats() []token.Format {
	return []token.Format{s.OutputTokenFormat}
}

// TokensUpgradeService does not support upgrades.
type TokensUpgradeService struct{}

// NewUpgradeChallenge is not supported.
func (s *TokensUpgradeService) NewUpgradeChallenge() (driver.TokensUpgradeChallenge, error) {
	return nil, errors.New("not supported")
}

// GenUpgradeProof is not supported.
func (s *TokensUpgradeService) GenUpgradeProof(context.Context, driver.TokensUpgradeChallenge, []token.LedgerToken, driver.TokensUpgradeWitness) (driver.TokensUpgradeProof, error) {
	return nil, errors.New("not supported")
}

// CheckUpgradeProof is not supported.
func (s *TokensUpgradeService) CheckUpgradeProof(context.Context, driver.TokensUpgradeChallenge, driver.TokensUpgradeProof, []token.LedgerToken) (bool, error) {
	return false, errors.New("not supported")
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
