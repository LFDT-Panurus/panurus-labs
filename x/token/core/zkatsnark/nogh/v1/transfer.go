/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnark

import (
	"bytes"
	"context"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/core/common/meta"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"go.opentelemetry.io/otel/trace"
)

// TokenLoader loads the serialized tokens and their metadata for the given IDs.
type TokenLoader interface {
	LoadTokens(ctx context.Context, ids []*token2.ID) ([]common.LoadedToken[[]byte, []byte], error)
}

// TransferService assembles and verifies zkatsnark transfer actions.
type TransferService struct {
	Logger                  logging.Logger
	PublicParametersManager common.PublicParametersManager[*pp.PublicParams]
	WalletService           driver.WalletService
	VaultTokenLoader        TokenLoader
	Deserializer            driver.Deserializer
	TracerProvider          trace.TracerProvider
	TokensService           driver.TokensService
	Orchestrator            *prover.Orchestrator
	Validator               *validator.Validator
}

// NewTransferService returns a new TransferService.
func NewTransferService(
	logger logging.Logger,
	publicParametersManager common.PublicParametersManager[*pp.PublicParams],
	walletService driver.WalletService,
	vaultTokenLoader TokenLoader,
	deserializer driver.Deserializer,
	tracerProvider trace.TracerProvider,
	tokensService driver.TokensService,
	orchestrator *prover.Orchestrator,
	v *validator.Validator,
) *TransferService {
	return &TransferService{
		Logger:                  logger,
		PublicParametersManager: publicParametersManager,
		WalletService:           walletService,
		VaultTokenLoader:        vaultTokenLoader,
		Deserializer:            deserializer,
		TracerProvider:          tracerProvider,
		TokensService:           tokensService,
		Orchestrator:            orchestrator,
		Validator:               v,
	}
}

// Transfer builds a transfer action spending tokenIDs into outputTokens, together with its metadata.
func (s *TransferService) Transfer(
	ctx context.Context,
	anchor driver.TokenRequestAnchor,
	wallet driver.OwnerWallet,
	tokenIDs []*token2.ID,
	outputTokens []*token2.Token,
	opts *driver.TransferOptions,
) (driver.TransferAction, *driver.TransferMetadata, error) {
	if len(tokenIDs) == 0 && len(outputTokens) == 0 {
		return nil, nil, errors.New("failed to prepare transfer action: nil token id and output")
	}
	if len(tokenIDs) == 0 {
		// the validator rejects a transfer without inputs: fail before proving
		return nil, nil, errors.New("failed to prepare transfer action: no token ids")
	}
	if common.IsAnyNil(tokenIDs...) {
		return nil, nil, errors.New("failed to prepare transfer action: nil token id")
	}
	if common.IsAnyNil(outputTokens...) {
		return nil, nil, errors.New("failed to prepare transfer action: nil output token")
	}

	loadedTokens, err := s.VaultTokenLoader.LoadTokens(ctx, tokenIDs)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "failed to load tokens")
	}
	if len(loadedTokens) != len(tokenIDs) {
		return nil, nil, errors.Errorf("failed to load tokens: expected %d, got %d", len(tokenIDs), len(loadedTokens))
	}

	var tokenType string
	inputs := make([]prover.SpendRequest, len(loadedTokens))
	var transferInputsMetadata []*driver.TransferInputMetadata

	pp := s.PublicParametersManager.PublicParams()
	for i, loadedToken := range loadedTokens {
		req, owner, inputType, err := s.spendRequest(loadedToken, pp)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "failed loading input %s", tokenIDs[i])
		}
		if inputType == "" {
			return nil, nil, errors.Errorf("input %s has empty token type", tokenIDs[i])
		}
		inputs[i] = req
		if i == 0 {
			tokenType = inputType
		} else if inputType != tokenType {
			return nil, nil, errors.New("all input tokens must have the same type")
		}

		auditInfo, err := s.Deserializer.GetAuditInfo(ctx, owner, s.WalletService)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "failed getting audit info for sender identity")
		}
		transferInputsMetadata = append(transferInputsMetadata, &driver.TransferInputMetadata{
			TokenID: tokenIDs[i],
			Senders: []*driver.AuditableIdentity{
				{
					Identity:  owner,
					AuditInfo: auditInfo,
				},
			},
		})
	}

	var isRedeem bool
	outputs := make([]prover.OutputRequest, len(outputTokens))
	for i, output := range outputTokens {
		if string(output.Type) != tokenType {
			return nil, nil, errors.New("all output tokens must have the same type as inputs")
		}

		q, err := token2.ToQuantity(output.Quantity, pp.PrecisionValue)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "failed to get value for %dth output", i)
		}
		if !q.ToBigInt().IsUint64() || q.ToBigInt().Sign() <= 0 || q.ToBigInt().Uint64() > pp.MaxTokenValue() {
			return nil, nil, errors.Errorf("quantity [%s] for %dth output outside valid range [1, %d]", output.Quantity, i, pp.MaxTokenValue())
		}

		outputs[i] = prover.OutputRequest{
			Value:     q.ToBigInt().Uint64(),
			TokenType: string(output.Type),
			Recipient: output.Owner,
		}

		if len(output.Owner) == 0 {
			isRedeem = true
		}
	}

	var actionMetadata map[string][]byte
	if opts != nil {
		actionMetadata = meta.TransferActionMetadata(opts.Attributes)
	}

	action, notes, err := s.Orchestrator.BuildTransferAction(
		ctx,
		inputs,
		outputs,
		tokenType,
		s.PublicParametersManager.PublicParams(),
		actionMetadata,
	)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "failed to generate zk transfer")
	}

	// Populate InputIDs and InputTokens so the validator can look up input token owners
	// and correctly generate osn keys for ledger validation.
	action.InputIDs = tokenIDs
	inputTokens := make([][]byte, len(loadedTokens))
	for i, loadedToken := range loadedTokens {
		inputTokens[i] = loadedToken.Token
	}
	action.InputTokens = inputTokens

	var transferOutputsMetadata []*driver.TransferOutputMetadata
	for i, output := range outputTokens {
		var outputAuditInfo []byte
		var receivers []driver.Identity
		var receiversAuditInfo [][]byte
		var outputReceivers []*driver.AuditableIdentity

		if len(output.Owner) == 0 { // redeem
			outputAuditInfo = nil
			receivers = append(receivers, output.Owner)
			receiversAuditInfo = append(receiversAuditInfo, []byte{})
			outputReceivers = make([]*driver.AuditableIdentity, 0, 1)
		} else {
			outputAuditInfo, err = s.Deserializer.GetAuditInfo(ctx, output.Owner, s.WalletService)
			if err != nil {
				return nil, nil, errors.Wrapf(err, "failed getting audit info for recipient identity")
			}
			recipients, err := s.Deserializer.Recipients(output.Owner)
			if err != nil {
				return nil, nil, errors.Wrap(err, "failed getting recipients")
			}
			receivers = append(receivers, recipients...)
			for _, receiver := range receivers {
				receiverAuditInfo, err := s.Deserializer.GetAuditInfo(ctx, receiver, s.WalletService)
				if err != nil {
					return nil, nil, errors.Wrapf(err, "failed getting audit info for receiver identity")
				}
				receiversAuditInfo = append(receiversAuditInfo, receiverAuditInfo)
			}
			outputReceivers = make([]*driver.AuditableIdentity, 0, len(recipients))
		}
		for j, receiver := range receivers {
			outputReceivers = append(outputReceivers, &driver.AuditableIdentity{
				Identity:  receiver,
				AuditInfo: receiversAuditInfo[j],
			})
		}

		rawNote, err := notes[i].Serialize()
		if err != nil {
			return nil, nil, errors.WithMessagef(err, "failed serializing token info for zk transfer action")
		}

		transferOutputsMetadata = append(transferOutputsMetadata, &driver.TransferOutputMetadata{
			OutputMetadata:  rawNote,
			OutputAuditInfo: outputAuditInfo,
			Receivers:       outputReceivers,
		})
	}

	transferMetadata := &driver.TransferMetadata{
		Inputs:       transferInputsMetadata,
		Outputs:      transferOutputsMetadata,
		ExtraSigners: nil,
	}

	if isRedeem {
		issuer, err := common.SelectIssuerForRedeem(s.PublicParametersManager.PublicParams().Issuers(), opts)
		if err != nil {
			return nil, nil, errors.Wrap(err, "failed to select issuer for redeem")
		}
		action.Issuer = issuer
		transferMetadata.Issuer = driver.AuditableIdentity{
			Identity: issuer,
		}
	}

	return action, transferMetadata, nil
}

// spendRequest builds the SpendRequest for a loaded input, and returns its
// owner and token type. A zkatsnark output is spent as the note stored in its
// metadata. A legacy fabtoken output in a supported format is reinterpreted as
// a fresh note whose randomness is disclosed in UpgradeRandomness. A legacy
// ZKAT-DLOG output in a supported format is opened against the embedded
// ZKAT-DLOG parameters and proven in place with MigrationCircuit.
func (s *TransferService) spendRequest(loaded common.LoadedToken[[]byte, []byte], p *pp.PublicParams) (prover.SpendRequest, driver.Identity, string, error) {
	if snarktoken.IsDLogOutput(loaded.Token) {
		legacy, err := p.LegacyDLog()
		if err != nil {
			return prover.SpendRequest{}, nil, "", errors.WithMessagef(err, "ZKAT-DLOG in-place upgrades are not configured")
		}
		opening, err := snarktoken.OpenDLogOutput(loaded.Token, loaded.Metadata, legacy.PP)
		if err != nil {
			return prover.SpendRequest{}, nil, "", err
		}
		if opening.Value > p.MaxTokenValue() {
			return prover.SpendRequest{}, nil, "", errors.Errorf("ZKAT-DLOG value [%d] exceeds the maximum token value [%d], upgrade it first", opening.Value, p.MaxTokenValue())
		}

		return prover.SpendRequest{DLogOpening: opening}, opening.Owner, string(opening.Type), nil
	}
	if snarktoken.IsFabtokenOutput(loaded.Token) {
		fab, err := snarktoken.ParseFabtokenOutput(loaded.Token, p.PrecisionValue)
		if err != nil {
			return prover.SpendRequest{}, nil, "", err
		}
		if fab.Value > p.MaxTokenValue() {
			return prover.SpendRequest{}, nil, "", errors.Errorf("fabtoken value [%d] exceeds the maximum token value [%d], upgrade it first", fab.Value, p.MaxTokenValue())
		}
		note, err := snarktoken.NewRandomNote(fab.Value, string(fab.Type), p.Curve)
		if err != nil {
			return prover.SpendRequest{}, nil, "", err
		}

		return prover.SpendRequest{Note: note, Upgraded: true}, fab.Owner, note.TokenType, nil
	}

	note, err := snarktoken.Deserialize(loaded.Metadata)
	if err != nil {
		return prover.SpendRequest{}, nil, "", errors.Wrap(err, "failed deserializing token metadata")
	}
	outputDesc, err := snarktoken.DeserializeOutputDescription(loaded.Token)
	if err != nil {
		return prover.SpendRequest{}, nil, "", errors.Wrap(err, "failed to unmarshal output token")
	}

	return prover.SpendRequest{Note: note}, outputDesc.Recipient, note.TokenType, nil
}

// VerifyTransfer checks that transferAction is well-formed, that each output commitment
// opens to its metadata, when present, and that the proofs are valid.
// It checks no signature.
func (s *TransferService) VerifyTransfer(ctx context.Context, transferAction driver.TransferAction, outputMetadata []*driver.TransferOutputMetadata) error {
	if transferAction == nil {
		return errors.New("nil action")
	}
	action, ok := transferAction.(*snarktoken.TransferAction)
	if !ok {
		return errors.New("expected *zkatsnark.TransferAction")
	}
	if err := action.Validate(); err != nil {
		return errors.Wrap(err, "invalid action")
	}
	if len(action.Outputs) != len(outputMetadata) {
		return errors.Errorf("number of outputs [%d] does not match number of metadata entries [%d]", len(action.Outputs), len(outputMetadata))
	}

	for i := range action.Outputs {
		if outputMetadata[i] == nil || len(outputMetadata[i].OutputMetadata) == 0 {
			// metadata is filtered per party (token.Metadata.FilterBy): outputs
			// owned by other parties, and redeem outputs, may have none here
			continue
		}
		note, err := snarktoken.Deserialize(outputMetadata[i].OutputMetadata)
		if err != nil {
			return errors.Wrap(err, "failed unmarshalling metadata")
		}
		pp := s.PublicParametersManager.PublicParams()
		cm, err := note.Commitment(pp.Curve, pp.CommitmentScheme)
		if err != nil {
			return errors.Wrap(err, "failed computing commitment from metadata")
		}
		if !bytes.Equal(cm, action.Outputs[i].CommitmentOut) {
			return errors.Errorf("output commitment does not match metadata")
		}
		s.Logger.DebugfContext(ctx, "transfer output [%s,%d,%s]", note.TokenType, note.Value, driver.Identity(action.Outputs[i].Recipient))
	}

	if err := s.Validator.ValidateTransfer(action); err != nil {
		return errors.Wrap(err, "failed to verify transfer proof")
	}

	return nil
}

// DeserializeTransferAction decodes raw into a TransferAction.
func (s *TransferService) DeserializeTransferAction(raw []byte) (driver.TransferAction, error) {
	transfer := &snarktoken.TransferAction{}
	err := transfer.Deserialize(raw)
	if err != nil {
		return nil, errors.Wrap(err, "failed to deserialize transfer action")
	}

	return transfer, nil
}
