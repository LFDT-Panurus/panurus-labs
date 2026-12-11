/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1

import (
	"context"
	"math/bits"
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/core/common/meta"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// LoadedToken is a token loaded from the vault: its ledger bytes and its metadata.
type LoadedToken struct {
	// Token is the serialized ledger token (owner and commitment).
	Token []byte
	// Metadata is the serialized opening of the commitment.
	Metadata []byte
}

// TokenLoader loads the tokens with the given IDs from the vault.
type TokenLoader interface {
	LoadTokens(ctx context.Context, ids []*token.ID) ([]LoadedToken, error)
}

// TransferService creates and verifies transfer actions.
type TransferService struct {
	Logger                  logging.Logger
	PublicParametersManager common.PublicParametersManager[*setup.PublicParams]
	WalletService           driver.WalletService
	TokenLoader             TokenLoader
	Deserializer            driver.Deserializer
}

// NewTransferService returns a new TransferService.
func NewTransferService(
	logger logging.Logger,
	publicParametersManager common.PublicParametersManager[*setup.PublicParams],
	walletService driver.WalletService,
	tokenLoader TokenLoader,
	deserializer driver.Deserializer,
) *TransferService {
	return &TransferService{
		Logger:                  logger,
		PublicParametersManager: publicParametersManager,
		WalletService:           walletService,
		TokenLoader:             tokenLoader,
		Deserializer:            deserializer,
	}
}

// Transfer returns a TransferAction and its metadata. The inputs are loaded from the vault with their
// openings. The sum of the inputs must equal the sum of the outputs. An output with an empty owner is a redeem.
func (s *TransferService) Transfer(
	ctx context.Context,
	anchor driver.TokenRequestAnchor,
	_ driver.OwnerWallet,
	ids []*token.ID,
	outputs []*token.Token,
	opts *driver.TransferOptions,
) (driver.TransferAction, *driver.TransferMetadata, error) {
	if len(ids) == 0 || len(outputs) == 0 {
		return nil, nil, errors.Errorf("transfer needs at least one input and one output")
	}
	pp := s.PublicParametersManager.PublicParams()

	actionInputs, resolved, err := s.loadInputs(ctx, pp, ids)
	if err != nil {
		return nil, nil, err
	}
	typ := resolved[0].Type
	var inputSum uint64
	for _, in := range resolved {
		if in.Type != typ {
			return nil, nil, errors.Errorf("input type [%s] does not match type [%s]", in.Type, typ)
		}
		if inputSum, err = addUint64(inputSum, in.Value); err != nil {
			return nil, nil, errors.Wrap(err, "input sum")
		}
	}

	outs, outputsMetadata, isRedeem, outputSum, err := s.buildOutputs(ctx, pp, typ, outputs)
	if err != nil {
		return nil, nil, err
	}
	if inputSum != outputSum {
		return nil, nil, errors.Errorf("input sum [%d] does not match output sum [%d]", inputSum, outputSum)
	}

	inputsMetadata, err := s.transferInputsMetadata(ctx, resolved, ids)
	if err != nil {
		return nil, nil, err
	}
	transfer := &actions.TransferAction{Inputs: actionInputs, Outputs: outs}
	if opts != nil {
		transfer.Metadata = meta.TransferActionMetadata(opts.Attributes)
	}
	transferMetadata := &driver.TransferMetadata{
		Inputs:  inputsMetadata,
		Outputs: outputsMetadata,
	}
	if isRedeem {
		if opts == nil && len(pp.Issuers()) > 0 {
			return nil, nil, errors.New("transfer options are needed to select the issuer of a redeem")
		}
		issuer, err := common.SelectIssuerForRedeem(pp.Issuers(), opts)
		if err != nil {
			return nil, nil, errors.Wrap(err, "failed to select issuer for redeem")
		}
		transfer.Issuer = issuer
		transferMetadata.Issuer = driver.AuditableIdentity{Identity: issuer}
	}

	return transfer, transferMetadata, nil
}

// loadInputs loads the tokens with the given IDs and checks each native or legacy input.
func (s *TransferService) loadInputs(ctx context.Context, pp *setup.PublicParams, ids []*token.ID) ([]*actions.TransferActionInput, []*validator.ResolvedInput, error) {
	for i, id := range ids {
		if id == nil {
			return nil, nil, errors.Errorf("nil token id at index [%d]", i)
		}
	}
	loaded, err := s.TokenLoader.LoadTokens(ctx, ids)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "failed to load tokens")
	}
	if len(loaded) != len(ids) {
		return nil, nil, errors.Errorf("loaded [%d] tokens, expected [%d]", len(loaded), len(ids))
	}
	resolver := validator.NewInputResolver(pp)
	actionInputs := make([]*actions.TransferActionInput, len(loaded))
	resolved := make([]*validator.ResolvedInput, len(loaded))
	for i, l := range loaded {
		var in *actions.TransferActionInput
		switch {
		case ctoken.IsFabtokenOutput(l.Token):
			in = &actions.TransferActionInput{ID: ids[i], LedgerToken: l.Token}
		case ctoken.IsDLogOutput(l.Token):
			in = &actions.TransferActionInput{ID: ids[i], LedgerToken: l.Token, LedgerMetadata: l.Metadata}
		default:
			tok := &ctoken.Token{}
			if err := tok.Deserialize(l.Token); err != nil {
				return nil, nil, errors.Wrapf(err, "failed deserializing input [%d]", i)
			}
			op := &ctoken.Opening{}
			if err := op.Deserialize(l.Metadata); err != nil {
				return nil, nil, errors.Wrapf(err, "failed deserializing opening of input [%d]", i)
			}
			in = &actions.TransferActionInput{ID: ids[i], Input: &actions.Output{Owner: tok.Owner, Data: tok.Data, Op: op}}
		}
		res, err := resolver.ResolveTransferInput(in)
		if err != nil {
			return nil, nil, errors.WithMessagef(err, "invalid input [%d]", i)
		}
		actionInputs[i] = in
		resolved[i] = res
	}

	return actionInputs, resolved, nil
}

// buildOutputs builds the action outputs and their metadata for the requested outputs of type typ.
func (s *TransferService) buildOutputs(ctx context.Context, pp *setup.PublicParams, typ token.Type, outputs []*token.Token) ([]*actions.Output, []*driver.TransferOutputMetadata, bool, uint64, error) {
	var isRedeem bool
	var sum uint64
	outs := make([]*actions.Output, 0, len(outputs))
	metadata := make([]*driver.TransferOutputMetadata, 0, len(outputs))
	for i, o := range outputs {
		if o == nil {
			return nil, nil, false, 0, errors.Errorf("nil output at index [%d]", i)
		}
		if o.Type != typ {
			return nil, nil, false, 0, errors.Errorf("output [%d] type [%s] does not match type [%s]", i, o.Type, typ)
		}
		v, err := quantityToUint64(o.Quantity, pp.Precision())
		if err != nil {
			return nil, nil, false, 0, errors.WithMessagef(err, "output [%d]", i)
		}
		if v == 0 {
			return nil, nil, false, 0, errors.Errorf("output [%d] has zero value", i)
		}
		if v > pp.MaxTokenValue() {
			return nil, nil, false, 0, errors.Errorf("output [%d] value [%d] exceeds the maximum [%d]", i, v, pp.MaxTokenValue())
		}
		if sum, err = addUint64(sum, v); err != nil {
			return nil, nil, false, 0, errors.Wrap(err, "output sum")
		}
		if len(o.Owner) == 0 {
			isRedeem = true
		} else if err := checkOwner(o.Owner, true); err != nil {
			return nil, nil, false, 0, errors.WithMessagef(err, "invalid owner of output [%d]", i)
		}
		out, opRaw, err := newOutput(o.Owner, typ, v)
		if err != nil {
			return nil, nil, false, 0, errors.WithMessagef(err, "failed building output [%d]", i)
		}
		auditInfo, receivers, err := s.outputReceivers(ctx, out)
		if err != nil {
			return nil, nil, false, 0, err
		}
		outs = append(outs, out)
		metadata = append(metadata, &driver.TransferOutputMetadata{
			OutputMetadata:  opRaw,
			OutputAuditInfo: auditInfo,
			Receivers:       receivers,
		})
	}

	return outs, metadata, isRedeem, sum, nil
}

// transferInputsMetadata returns, for each input, its token ID and its owner as the auditable sender.
func (s *TransferService) transferInputsMetadata(ctx context.Context, inputs []*validator.ResolvedInput, ids []*token.ID) ([]*driver.TransferInputMetadata, error) {
	res := make([]*driver.TransferInputMetadata, 0, len(inputs))
	for i, in := range inputs {
		auditInfo, err := s.Deserializer.GetAuditInfo(ctx, in.Owner, s.WalletService)
		if err != nil {
			return nil, errors.Wrapf(err, "failed getting audit info for sender identity [%s]", in.Owner.String())
		}
		res = append(res, &driver.TransferInputMetadata{
			TokenID: ids[i],
			Senders: []*driver.AuditableIdentity{{Identity: in.Owner, AuditInfo: auditInfo}},
		})
	}

	return res, nil
}

// outputReceivers returns the owner's audit info and the auditable receivers of the passed output.
// A redeem has no audit info and a single receiver with the empty owner.
func (s *TransferService) outputReceivers(ctx context.Context, output *actions.Output) ([]byte, []*driver.AuditableIdentity, error) {
	if output.IsRedeem() {
		return nil, []*driver.AuditableIdentity{{Identity: output.Owner, AuditInfo: []byte{}}}, nil
	}
	auditInfo, err := s.Deserializer.GetAuditInfo(ctx, output.Owner, s.WalletService)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "failed getting audit info for owner [%s]", driver.Identity(output.Owner).String())
	}
	receivers, err := common.AuditableRecipients(ctx, s.Deserializer, s.WalletService, output.Owner)
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed getting receivers")
	}

	return auditInfo, receivers, nil
}

// VerifyTransfer checks the outputs of the TransferAction against the passed metadata.
func (s *TransferService) VerifyTransfer(ctx context.Context, tr driver.TransferAction, outputMetadata []*driver.TransferOutputMetadata) error {
	if tr == nil {
		return errors.Errorf("nil transfer action")
	}
	action, ok := tr.(*actions.TransferAction)
	if !ok {
		return errors.Errorf("expected *actions.TransferAction, got [%T]", tr)
	}
	if err := action.Validate(); err != nil {
		return errors.Wrap(err, "invalid action")
	}
	if len(action.Outputs) != len(outputMetadata) {
		return errors.Errorf("number of outputs [%d] does not match number of metadata entries [%d]", len(action.Outputs), len(outputMetadata))
	}
	pp := s.PublicParametersManager.PublicParams()

	if err := checkBalance(pp, action); err != nil {
		return err
	}
	for i, out := range action.Outputs {
		om := outputMetadata[i]
		if out.IsRedeem() {
			if om == nil {
				continue
			}
			if len(om.OutputMetadata) != 0 {
				if err := matchOpeningBytes(om.OutputMetadata, out.Op, nil); err != nil {
					return errors.WithMessagef(err, "output [%d] metadata", i)
				}
			}
			if err := checkRedeemMetadata(i, om.OutputAuditInfo, om.Receivers); err != nil {
				return err
			}

			continue
		}
		// Metadata can be absent for outputs filtered by enrollment ID (see fabtoken).
		if om == nil || (len(om.OutputMetadata) == 0 && len(om.OutputAuditInfo) == 0 && len(om.Receivers) == 0) {
			continue
		}
		if len(om.OutputMetadata) == 0 {
			return errors.Errorf("output [%d] has no opening in the metadata", i)
		}
		if err := matchOpeningBytes(om.OutputMetadata, out.Op, nil); err != nil {
			return errors.WithMessagef(err, "output [%d] metadata", i)
		}
		if err := verifyOutputReceivers(ctx, s.Deserializer, i, out.Owner, om.OutputAuditInfo, om.Receivers); err != nil {
			return err
		}
	}
	if action.IsRedeem() && len(pp.Issuers()) > 0 {
		issuer := action.GetIssuer()
		if len(issuer) == 0 {
			return errors.Errorf("transfer action redeems tokens but does not carry an issuer identity")
		}
		if !slices.ContainsFunc(pp.Issuers(), issuer.Equal) {
			return errors.Errorf("issuer [%s] is not a recognized issuer", issuer)
		}
	}

	return nil
}

// checkBalance checks the commitments/openings of the inputs and outputs of the action, the owners of the
// outputs, that all share one type, and that the sums are equal.
func checkBalance(pp *setup.PublicParams, action *actions.TransferAction) error {
	resolver := validator.NewInputResolver(pp)
	var typ token.Type
	var inputSum, outputSum uint64
	for i, in := range action.Inputs {
		res, err := resolver.ResolveTransferInput(in)
		if err != nil {
			return errors.WithMessagef(err, "invalid input [%d]", i)
		}
		if i == 0 {
			typ = res.Type
		} else if res.Type != typ {
			return errors.Errorf("input type [%s] does not match type [%s]", res.Type, typ)
		}
		if inputSum, err = addUint64(inputSum, res.Value); err != nil {
			return errors.Wrap(err, "input sum")
		}
	}
	for i, out := range action.Outputs {
		if err := checkCommitment(pp, out.Data, out.Op); err != nil {
			return errors.WithMessagef(err, "invalid output [%d]", i)
		}
		if out.Op.Type != typ {
			return errors.Errorf("output type [%s] does not match type [%s]", out.Op.Type, typ)
		}
		if out.Op.Value == 0 {
			return errors.Errorf("output [%d] has zero value", i)
		}
		if !out.IsRedeem() {
			if err := checkOwner(out.Owner, true); err != nil {
				return errors.WithMessagef(err, "invalid owner of output [%d]", i)
			}
		}
		var err error
		if outputSum, err = addUint64(outputSum, out.Op.Value); err != nil {
			return errors.Wrap(err, "output sum")
		}
	}
	if inputSum != outputSum {
		return errors.Errorf("input sum [%d] does not match output sum [%d]", inputSum, outputSum)
	}

	return nil
}

// DeserializeTransferAction un-marshals a TransferAction from the passed bytes.
func (s *TransferService) DeserializeTransferAction(raw []byte) (driver.TransferAction, error) {
	t := &actions.TransferAction{}
	if err := t.Deserialize(raw); err != nil {
		return nil, errors.Wrap(err, "failed deserializing transfer action")
	}

	return t, nil
}

// addUint64 returns a+b or an error on overflow.
func addUint64(a, b uint64) (uint64, error) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return 0, errors.New("overflow")
	}

	return sum, nil
}

// quantityToUint64 converts a hex quantity with the given precision to a uint64.
func quantityToUint64(q string, precision uint64) (uint64, error) {
	qty, err := token.ToQuantity(q, precision)
	if err != nil {
		return 0, errors.Wrapf(err, "failed parsing quantity [%s]", q)
	}
	v := qty.ToBigInt()
	if !v.IsUint64() {
		return 0, errors.Errorf("quantity [%s] does not fit in 64 bits", q)
	}

	return v.Uint64(), nil
}
