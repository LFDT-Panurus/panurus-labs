/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/platform/view/services/tracing"
	"go.opentelemetry.io/otel/trace"
)

// ValidateIssueAuditFunc is a validation function for issue actions during audit.
type ValidateIssueAuditFunc = common.ValidateIssueAuditFunc[*setup.PublicParams, *actions.IssueAction, *actions.TransferAction, driver.Deserializer]

// ValidateTransferAuditFunc is a validation function for transfer actions during audit.
type ValidateTransferAuditFunc = common.ValidateTransferAuditFunc[*setup.PublicParams, *actions.IssueAction, *actions.TransferAction, driver.Deserializer]

// AuditContext is the context of the audit functions.
type AuditContext = common.AuditContext[*setup.PublicParams, *actions.IssueAction, *actions.TransferAction, driver.Deserializer]

// Auditor is the cfabtoken request auditor.
type Auditor = common.Auditor[*setup.PublicParams, *actions.IssueAction, *actions.TransferAction, driver.Deserializer]

// AuditorService audits token requests.
type AuditorService struct {
	Logger                  logging.Logger
	PublicParametersManager common.PublicParametersManager[*setup.PublicParams]
	Deserializer            driver.Deserializer
	QueryEngine             driver.QueryEngine
	tracer                  trace.Tracer

	// Limits are the resource limits applied when deserializing the actions.
	Limits utils.ResourceLimits

	// AuditTokensNumRetries and AuditTokensRetryDelay control the audit token lookup retries.
	AuditTokensNumRetries int
	AuditTokensRetryDelay time.Duration
}

// NewAuditorService returns a new AuditorService.
func NewAuditorService(
	logger logging.Logger,
	publicParametersManager common.PublicParametersManager[*setup.PublicParams],
	deserializer driver.Deserializer,
	queryEngine driver.QueryEngine,
	tracerProvider trace.TracerProvider,
	retryConfig common.AuditRetryConfig,
	limits utils.ResourceLimits,
) *AuditorService {
	return &AuditorService{
		Logger:                  logger,
		PublicParametersManager: publicParametersManager,
		Deserializer:            deserializer,
		QueryEngine:             queryEngine,
		tracer:                  tracerProvider.Tracer("auditor_service", tracing.WithMetricsOpts(tracing.MetricsOpts{})),
		AuditTokensNumRetries:   retryConfig.NumRetries,
		AuditTokensRetryDelay:   retryConfig.RetryDelay,
		Limits:                  limits,
	}
}

// AuditorCheck verifies that the token request matches the token request metadata. It checks that every
// opening matches its commitment, that the audit info of every owner matches the owner and its certificate,
// and that the inputs and outputs balance.
func (s *AuditorService) AuditorCheck(ctx context.Context, request *driver.TokenRequest, metadata *driver.TokenRequestMetadata, anchor driver.TokenRequestAnchor) error {
	if metadata == nil {
		return errors.Errorf("metadata cannot be nil for tx [%s]", anchor)
	}
	for i, action := range metadata.Actions {
		if action == nil {
			return errors.Errorf("nil action metadata at index [%d] for tx [%s]", i, anchor)
		}
	}
	tokenIDs, err := common.ExtractTokenIDsAndCheckDuplicates(metadata, anchor)
	if err != nil {
		return err
	}
	auditTokens, err := common.RetrieveAuditTokens(ctx, s.Logger, s.QueryEngine, tokenIDs, anchor, s.AuditTokensNumRetries, s.AuditTokensRetryDelay)
	if err != nil {
		return err
	}

	pp := s.PublicParametersManager.PublicParams()
	auditor := NewAuditor(s.Logger, s.tracer, s.Deserializer, pp, s.Limits)
	if err := auditor.Check(ctx, request, metadata, anchor, auditTokens); err != nil {
		return errors.WithMessagef(err, "failed to perform auditor check")
	}

	return nil
}

// NewAuditor returns the auditor for pp.
func NewAuditor(logger logging.Logger, tracer trace.Tracer, deserializer driver.Deserializer, pp *setup.PublicParams, limits utils.ResourceLimits) *Auditor {
	return common.NewAuditor[*setup.PublicParams, *actions.IssueAction, *actions.TransferAction, driver.Deserializer](
		logger,
		tracer,
		pp,
		deserializer,
		&validator.ActionDeserializer{Limits: limits},
		[]ValidateIssueAuditFunc{IssueAuditValidate()},
		[]ValidateTransferAuditFunc{TransferAuditValidate()},
	)
}

// IssueAuditValidate returns the audit function of issue actions.
func IssueAuditValidate() ValidateIssueAuditFunc {
	return func(ctx context.Context, auditCtx *AuditContext) error {
		action := auditCtx.IssueAction
		if action == nil {
			return errors.Errorf("issue action is nil")
		}
		if auditCtx.ActionIndex >= len(auditCtx.TokenRequestMetadata.Actions) {
			return errors.Errorf("action index %d out of range (have %d actions)", auditCtx.ActionIndex, len(auditCtx.TokenRequestMetadata.Actions))
		}
		metadata := auditCtx.TokenRequestMetadata.Actions[auditCtx.ActionIndex].IssueMetadata
		if metadata == nil {
			return errors.Errorf("issue metadata not found at action index %d", auditCtx.ActionIndex)
		}
		if err := metadata.Match(action); err != nil {
			return errors.Wrapf(err, "issue action does not match metadata")
		}
		if err := common.ValidateIssueActionTokenTypes(metadata, auditCtx.AuditTokens); err != nil {
			return errors.Wrapf(err, "token type validation failed for issue action")
		}
		if auditCtx.Deserializer == nil {
			return errors.Errorf("deserializer is nil")
		}
		var typ token.Type
		for j, out := range action.Outputs {
			if out.IsRedeem() {
				return errors.Errorf("output [%d] of an issue action cannot be a redeem", j)
			}
			if j == 0 {
				typ = out.Op.Type
			} else if out.Op.Type != typ {
				return errors.Errorf("output [%d] type [%s] does not match type [%s]", j, out.Op.Type, typ)
			}
			if err := auditOutput(ctx, auditCtx.Deserializer, auditCtx.PP, j, out, metadata.Outputs[j], action.Issuer); err != nil {
				return err
			}
		}

		return nil
	}
}

// TransferAuditValidate returns the audit function of transfer actions.
func TransferAuditValidate() ValidateTransferAuditFunc {
	return func(ctx context.Context, auditCtx *AuditContext) error {
		action := auditCtx.TransferAction
		if action == nil {
			return errors.Errorf("transfer action is nil")
		}
		if auditCtx.ActionIndex >= len(auditCtx.TokenRequestMetadata.Actions) {
			return errors.Errorf("action index %d out of range (have %d actions)", auditCtx.ActionIndex, len(auditCtx.TokenRequestMetadata.Actions))
		}
		metadata := auditCtx.TokenRequestMetadata.Actions[auditCtx.ActionIndex].TransferMetadata
		if metadata == nil {
			return errors.Errorf("transfer metadata not found at action index %d", auditCtx.ActionIndex)
		}
		if err := metadata.Match(action); err != nil {
			return errors.Wrapf(err, "transfer action does not match metadata")
		}
		if err := common.ValidateTransferActionTokenTypes(metadata, auditCtx.AuditTokens); err != nil {
			return errors.Wrapf(err, "token type validation failed for transfer action")
		}
		if auditCtx.Deserializer == nil {
			return errors.Errorf("deserializer is nil")
		}
		pp := auditCtx.PP
		if err := validateTransferInputs(ctx, auditCtx.Deserializer, pp, action.Inputs, metadata.Inputs, auditCtx.AuditTokens); err != nil {
			return errors.Wrapf(err, "transfer action inputs do not match metadata")
		}
		for j, out := range action.Outputs {
			if err := auditOutput(ctx, auditCtx.Deserializer, pp, j, out, metadata.Outputs[j], nil); err != nil {
				return err
			}
		}
		if err := checkBalance(pp, action); err != nil {
			return errors.Wrap(err, "transfer does not balance")
		}
		if action.IsRedeem() && len(pp.Issuers()) > 0 {
			issuer := action.GetIssuer()
			if len(issuer) == 0 {
				return errors.Errorf("on redeem, must have at least one issuer")
			}
			if !slices.ContainsFunc(pp.Issuers(), issuer.Equal) {
				return errors.Errorf("issuer [%s] is not a recognized issuer", issuer)
			}
		}

		return nil
	}
}

// outputMetadata is the part of an output metadata the auditor needs.
type outputMetadata struct {
	OutputMetadata  []byte
	OutputAuditInfo []byte
	Receivers       []*driver.AuditableIdentity
}

// auditOutput checks the j-th output of an action against its metadata: the commitment opens to the opening
// of the action and of the metadata, and, unless the output is a redeem, the owner is valid and the audit info
// of the owner and of its recipients matches (commitment opening, certificate eid, certificate chain).
func auditOutput(ctx context.Context, des driver.Deserializer, pp *setup.PublicParams, j int, out *actions.Output, om any, issuer []byte) error {
	md, err := toOutputMetadata(om)
	if err != nil {
		return errors.WithMessagef(err, "output [%d]", j)
	}
	if err := checkCommitment(pp, out.Data, out.Op); err != nil {
		return errors.WithMessagef(err, "output [%d]", j)
	}
	if len(md.OutputMetadata) == 0 {
		return errors.Errorf("output [%d] has no opening in the metadata", j)
	}
	if err := matchOpeningBytes(md.OutputMetadata, out.Op, issuer); err != nil {
		return errors.WithMessagef(err, "output [%d]", j)
	}
	if out.Op.Value == 0 {
		return errors.Errorf("output [%d] has zero value", j)
	}
	if out.IsRedeem() {
		return nil
	}
	if err := checkOwner(pp, out.Owner); err != nil {
		return errors.WithMessagef(err, "invalid owner of output [%d]", j)
	}
	if len(md.OutputAuditInfo) == 0 {
		return errors.Errorf("output [%d] has no audit info", j)
	}
	if err := des.MatchIdentity(ctx, out.Owner, md.OutputAuditInfo); err != nil {
		return errors.Wrapf(err, "audit info of output [%d] does not match its owner", j)
	}
	expected, err := des.Recipients(out.Owner)
	if err != nil {
		return errors.Wrapf(err, "failed getting recipients of output [%d]", j)
	}
	if len(md.Receivers) != len(expected) {
		return errors.Errorf("output [%d] has [%d] receivers, expected [%d]", j, len(md.Receivers), len(expected))
	}
	for _, e := range expected {
		if !slices.ContainsFunc(md.Receivers, func(r *driver.AuditableIdentity) bool { return r != nil && bytes.Equal(r.Identity, e) }) {
			return errors.Errorf("recipient [%s] of output [%d] missing from the receivers", e, j)
		}
	}
	for _, r := range md.Receivers {
		if r == nil || len(r.AuditInfo) == 0 {
			return errors.Errorf("receiver of output [%d] has no audit info", j)
		}
		if err := des.MatchIdentity(ctx, r.Identity, r.AuditInfo); err != nil {
			return errors.Wrapf(err, "audit info of a receiver of output [%d] does not match", j)
		}
	}

	return nil
}

func toOutputMetadata(om any) (*outputMetadata, error) {
	switch m := om.(type) {
	case *driver.IssueOutputMetadata:
		if m == nil {
			return nil, errors.New("missing metadata")
		}

		return &outputMetadata{OutputMetadata: m.OutputMetadata, OutputAuditInfo: m.OutputAuditInfo, Receivers: m.Receivers}, nil
	case *driver.TransferOutputMetadata:
		if m == nil {
			return nil, errors.New("missing metadata")
		}

		return &outputMetadata{OutputMetadata: m.OutputMetadata, OutputAuditInfo: m.OutputAuditInfo, Receivers: m.Receivers}, nil
	default:
		return nil, errors.Errorf("unexpected metadata type [%T]", om)
	}
}

// validateTransferInputs checks that every input has exactly one sender, the owner of the spent token, whose audit
// info matches the owner. The opening of the input must open its commitment and equal the stored token.
func validateTransferInputs(
	ctx context.Context,
	des driver.Deserializer,
	pp *setup.PublicParams,
	inputs []*actions.TransferActionInput,
	inputsMetadata []*driver.TransferInputMetadata,
	auditTokens map[string]*token.Token,
) error {
	if len(inputs) != len(inputsMetadata) {
		return errors.Errorf("expected [%d] input metadata, got [%d]", len(inputs), len(inputsMetadata))
	}
	for i, in := range inputs {
		if in == nil || in.ID == nil || in.Input == nil {
			return errors.Errorf("input at index [%d] is nil", i)
		}
		md := inputsMetadata[i]
		if md == nil {
			return errors.Errorf("metadata for input at index [%d] is nil", i)
		}
		if len(md.Senders) != 1 || md.Senders[0] == nil {
			return errors.Errorf("input metadata at index [%d] must have exactly one sender", i)
		}
		sender := md.Senders[0]
		if md.TokenID == nil || !md.TokenID.Equal(*in.ID) {
			return errors.Errorf("token ID mismatch at input [%d]", i)
		}
		owner := in.Input.Owner
		if len(owner) == 0 {
			return errors.Errorf("input at index [%d] has an empty owner", i)
		}
		if !bytes.Equal(sender.Identity, owner) {
			return errors.Errorf("sender identity at index [%d] does not match token owner", i)
		}
		if err := checkInputAgainstStore(pp, i, in, md.TokenID, auditTokens); err != nil {
			return err
		}
		if len(sender.AuditInfo) == 0 {
			return errors.Errorf("sender at index [%d] has empty audit info", i)
		}
		if err := des.MatchIdentity(ctx, owner, sender.AuditInfo); err != nil {
			return errors.Wrapf(err, "sender audit info at index [%d] does not match token owner", i)
		}
	}

	return nil
}

// checkInputAgainstStore checks the opening of the input against its commitment and the stored token.
func checkInputAgainstStore(pp *setup.PublicParams, i int, in *actions.TransferActionInput, id *token.ID, auditTokens map[string]*token.Token) error {
	if err := checkCommitment(pp, in.Input.Data, in.Input.Op); err != nil {
		return errors.WithMessagef(err, "input [%d]", i)
	}
	auditToken, ok := auditTokens[id.String()]
	if !ok || auditToken == nil {
		return errors.Errorf("input token at index [%d] not found in audit tokens", i)
	}
	if !bytes.Equal(auditToken.Owner, in.Input.Owner) {
		return errors.Errorf("token owner at index [%d] does not match the stored token owner", i)
	}
	if in.Input.Op.Type != auditToken.Type {
		return errors.Errorf("token type at index [%d] does not match the stored token type", i)
	}
	v, err := quantityToUint64(auditToken.Quantity, pp.Precision())
	if err != nil {
		return errors.WithMessagef(err, "stored quantity of input [%d]", i)
	}
	if v != in.Input.Op.Value {
		return errors.Errorf("token value at index [%d] does not match the stored token value", i)
	}

	return nil
}
