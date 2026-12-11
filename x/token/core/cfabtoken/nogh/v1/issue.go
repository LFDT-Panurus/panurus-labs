/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package v1 implements the cfabtoken token services: issue, transfer, audit, and tokens.
package v1

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	cid "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/core/common/encoding/json"
	"github.com/LFDT-Panurus/panurus/token/core/common/meta"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// TokensUpgradeProcessor verifies an owner's upgrade request off-chain before the issuer burns and re-issues.
type TokensUpgradeProcessor interface {
	ProcessTokensUpgradeRequest(ctx context.Context, utp *driver.TokenUpgradeRequest) ([]token2.Token, error)
}

// IssueService creates and verifies issue actions.
type IssueService struct {
	PublicParamsManager  common.PublicParametersManager[*setup.PublicParams]
	WalletService        driver.WalletService
	Deserializer         driver.Deserializer
	TokensUpgradeService TokensUpgradeProcessor
	// MaxOutputs caps the number of outputs created when splitting an upgrade total.
	// Zero falls back to utils.DefaultResourceLimits().MaxOutputs.
	MaxOutputs int
}

// NewIssueService returns a new IssueService.
func NewIssueService(publicParamsManager common.PublicParametersManager[*setup.PublicParams], walletService driver.WalletService, deserializer driver.Deserializer) *IssueService {
	return &IssueService{PublicParamsManager: publicParamsManager, WalletService: walletService, Deserializer: deserializer}
}

func (s *IssueService) maxOutputs() int {
	if s.MaxOutputs > 0 {
		return s.MaxOutputs
	}

	return utils.DefaultResourceLimits().MaxOutputs
}

// Issue returns an IssueAction and its metadata. Each output is a commitment to a fresh opening.
// The opening is serialized in the output metadata. The owners must be eid-commitment identities
// or HTLC scripts that wrap them. When opts.TokensUpgradeRequest is set, it burns the legacy
// fabtoken or comm inputs and re-issues native cfabtoken outputs of the same type and total value.
func (s *IssueService) Issue(ctx context.Context, issuerIdentity driver.Identity, tokenType token2.Type, values []uint64, owners [][]byte, opts *driver.IssueOptions) (driver.IssueAction, *driver.IssueMetadata, error) {
	if opts != nil && opts.TokensUpgradeRequest != nil {
		return s.issueUpgrade(ctx, issuerIdentity, owners, opts)
	}
	if err := validateIssueArgs(issuerIdentity, tokenType, values, owners); err != nil {
		return nil, nil, err
	}

	pp := s.PublicParamsManager.PublicParams()
	outs := make([]*actions.Output, 0, len(values))
	outputsMetadata := make([]*driver.IssueOutputMetadata, 0, len(values))
	for i, v := range values {
		out, outputMetadata, err := s.issueOutput(ctx, pp, issuerIdentity, i, v, owners[i], tokenType)
		if err != nil {
			return nil, nil, err
		}
		outs = append(outs, out)
		outputsMetadata = append(outputsMetadata, outputMetadata)
	}
	issuerAuditInfo, err := s.Deserializer.GetAuditInfo(ctx, issuerIdentity, s.WalletService)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "failed to get audit info for issuer identity")
	}

	action := &actions.IssueAction{
		Issuer:  issuerIdentity,
		Outputs: outs,
	}
	if opts != nil {
		action.Metadata = meta.IssueActionMetadata(opts.Attributes)
	}

	return action, &driver.IssueMetadata{
		Issuer: driver.AuditableIdentity{
			Identity:  issuerIdentity,
			AuditInfo: issuerAuditInfo,
		},
		Outputs: outputsMetadata,
	}, nil
}

func validateIssueArgs(issuerIdentity driver.Identity, tokenType token2.Type, values []uint64, owners [][]byte) error {
	if issuerIdentity.IsNone() || len(tokenType) == 0 || len(values) == 0 {
		return errors.Errorf("issuer identity, token type and values should be defined")
	}
	if len(values) != len(owners) {
		return errors.Errorf("number of values [%d] does not match number of owners [%d]", len(values), len(owners))
	}
	for _, owner := range owners {
		if len(owner) == 0 {
			return errors.Errorf("all recipients should be defined")
		}
	}

	return nil
}

// issueUpgrade burns the legacy fabtoken or comm inputs in opts.TokensUpgradeRequest and
// re-issues native cfabtoken outputs of the same type and total value to owners[0].
func (s *IssueService) issueUpgrade(ctx context.Context, issuerIdentity driver.Identity, owners [][]byte, opts *driver.IssueOptions) (driver.IssueAction, *driver.IssueMetadata, error) {
	if s.TokensUpgradeService == nil {
		return nil, nil, errors.New("token upgrade is not configured")
	}
	pp := s.PublicParamsManager.PublicParams()
	if len(pp.Issuers()) == 0 {
		return nil, nil, errors.New("token upgrade is not supported under an open issuer policy")
	}
	if len(owners) != 1 || len(owners[0]) == 0 {
		return nil, nil, errors.Errorf("token upgrade requires exactly one recipient owner, got [%d]", len(owners))
	}
	if err := checkOwner(owners[0], false); err != nil {
		return nil, nil, errors.WithMessage(err, "invalid recipient owner")
	}
	if _, err := s.TokensUpgradeService.ProcessTokensUpgradeRequest(ctx, opts.TokensUpgradeRequest); err != nil {
		return nil, nil, errors.Wrap(err, "failed to verify token upgrade request")
	}
	reqTokens := opts.TokensUpgradeRequest.Tokens
	if len(reqTokens) == 0 {
		return nil, nil, errors.New("no tokens to upgrade")
	}
	resolver := validator.NewInputResolver(pp)

	actionInputs := make([]*actions.IssueActionInput, len(reqTokens))
	inputsMetadata := make([]*driver.IssueInputMetadata, len(reqTokens))
	seen := make(map[token2.ID]struct{}, len(reqTokens))
	var tokenType token2.Type
	var total uint64
	for i, tok := range reqTokens {
		if _, dup := seen[tok.ID]; dup {
			return nil, nil, errors.Errorf("duplicate upgrade input [%s] at index [%d]", tok.ID, i)
		}
		seen[tok.ID] = struct{}{}
		id := tok.ID
		var md []byte
		if ctoken.IsDLogOutput(tok.Token) {
			md = tok.TokenMetadata
		}
		in := &actions.IssueActionInput{ID: &id, LedgerToken: tok.Token, LedgerMetadata: md}
		res, err := resolver.ResolveIssueUpgradeInput(in)
		if err != nil {
			return nil, nil, errors.WithMessagef(err, "invalid upgrade input [%d]", i)
		}
		if i == 0 {
			tokenType = res.Type
		} else if res.Type != tokenType {
			return nil, nil, errors.Errorf("upgrade input [%d] type [%s] does not match type [%s]", i, res.Type, tokenType)
		}
		if total, err = addUint64(total, res.Value); err != nil {
			return nil, nil, errors.Wrap(err, "upgrade input sum")
		}
		actionInputs[i] = in
		inputsMetadata[i] = &driver.IssueInputMetadata{TokenID: &id}
	}

	if issuerIdentity.IsNone() {
		if opts.Wallet == nil {
			return nil, nil, errors.New("issuer wallet is required to select issuer identity for upgrade")
		}
		var err error
		issuerIdentity, err = opts.Wallet.GetIssuerIdentity(tokenType)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "failed getting issuer identity for type [%s]", tokenType)
		}
	}
	if !slices.ContainsFunc(pp.Issuers(), issuerIdentity.Equal) {
		return nil, nil, errors.Errorf("issuer [%s] is not a recognized issuer", issuerIdentity)
	}

	values, err := splitUpgradeTotal(total, pp.MaxTokenValue(), s.maxOutputs())
	if err != nil {
		return nil, nil, err
	}
	outs := make([]*actions.Output, 0, len(values))
	outputsMetadata := make([]*driver.IssueOutputMetadata, 0, len(values))
	for i, v := range values {
		out, outputMetadata, err := s.issueOutput(ctx, pp, issuerIdentity, i, v, owners[0], tokenType)
		if err != nil {
			return nil, nil, err
		}
		outs = append(outs, out)
		outputsMetadata = append(outputsMetadata, outputMetadata)
	}
	issuerAuditInfo, err := s.Deserializer.GetAuditInfo(ctx, issuerIdentity, s.WalletService)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "failed to get audit info for issuer identity")
	}

	action := &actions.IssueAction{
		Issuer:   issuerIdentity,
		Inputs:   actionInputs,
		Outputs:  outs,
		Metadata: meta.IssueActionMetadata(opts.Attributes),
	}

	return action, &driver.IssueMetadata{
		Issuer: driver.AuditableIdentity{
			Identity:  issuerIdentity,
			AuditInfo: issuerAuditInfo,
		},
		Inputs:  inputsMetadata,
		Outputs: outputsMetadata,
	}, nil
}

// issueOutput builds the i-th output of an issue action and its metadata.
func (s *IssueService) issueOutput(ctx context.Context, pp *setup.PublicParams, issuer driver.Identity, i int, v uint64, owner []byte, tokenType token2.Type) (*actions.Output, *driver.IssueOutputMetadata, error) {
	if v == 0 {
		return nil, nil, errors.Errorf("output [%d] has zero value", i)
	}
	if v > pp.MaxTokenValue() {
		return nil, nil, errors.Errorf("output [%d] value [%d] exceeds the maximum [%d]", i, v, pp.MaxTokenValue())
	}
	if err := checkOwner(owner, false); err != nil {
		return nil, nil, errors.WithMessagef(err, "invalid owner of output [%d]", i)
	}
	out, _, err := newOutput(owner, tokenType, v)
	if err != nil {
		return nil, nil, errors.WithMessagef(err, "failed building output [%d]", i)
	}
	// the metadata opening carries the issuer, so that Deobfuscate returns it as the request expects
	metaOp := out.Op.Clone()
	metaOp.Issuer = issuer
	opRaw, err := metaOp.Serialize()
	if err != nil {
		return nil, nil, errors.WithMessagef(err, "failed serializing the opening of output [%d]", i)
	}
	auditInfo, err := s.Deserializer.GetAuditInfo(ctx, owner, s.WalletService)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "failed getting audit info of output [%d]", i)
	}
	receivers, err := common.AuditableRecipients(ctx, s.Deserializer, s.WalletService, owner)
	if err != nil {
		return nil, nil, errors.WithMessagef(err, "failed getting receivers of issue output [%d]", i)
	}

	return out, &driver.IssueOutputMetadata{
		OutputMetadata:  opRaw,
		OutputAuditInfo: auditInfo,
		Receivers:       receivers,
	}, nil
}

// VerifyIssue checks that the outputs of an IssueAction open to the passed metadata.
func (s *IssueService) VerifyIssue(ctx context.Context, ia driver.IssueAction, metadata []*driver.IssueOutputMetadata) error {
	if ia == nil {
		return errors.Errorf("nil issue action")
	}
	action, ok := ia.(*actions.IssueAction)
	if !ok {
		return errors.Errorf("expected *actions.IssueAction, got [%T]", ia)
	}
	if err := action.Validate(); err != nil {
		return errors.Wrap(err, "invalid action")
	}
	if len(action.Outputs) != len(metadata) {
		return errors.Errorf("number of outputs [%d] does not match number of metadata entries [%d]", len(action.Outputs), len(metadata))
	}

	pp := s.PublicParamsManager.PublicParams()
	if issuers := pp.Issuers(); len(issuers) != 0 && !slices.ContainsFunc(issuers, action.Issuer.Equal) {
		return errors.Errorf("issuer [%s] is not a recognized issuer", action.Issuer)
	}
	var outputSum uint64
	var outputType token2.Type
	for i, out := range action.Outputs {
		if err := checkCommitment(pp, out.Data, out.Op); err != nil {
			return errors.WithMessagef(err, "invalid output [%d]", i)
		}
		if out.Op.Value == 0 {
			return errors.Errorf("output [%d] has zero value", i)
		}
		if out.IsRedeem() {
			return errors.Errorf("output [%d] of an issue action cannot be a redeem", i)
		}
		if err := checkOwner(out.Owner, false); err != nil {
			return errors.WithMessagef(err, "invalid owner of output [%d]", i)
		}
		if i == 0 {
			outputType = out.Op.Type
		}
		var err error
		if outputSum, err = addUint64(outputSum, out.Op.Value); err != nil {
			return errors.Wrap(err, "output sum")
		}
		// Metadata can be absent for outputs filtered by enrollment ID (see fabtoken).
		om := metadata[i]
		if om == nil || (len(om.OutputMetadata) == 0 && len(om.OutputAuditInfo) == 0 && len(om.Receivers) == 0) {
			continue
		}
		if len(om.OutputMetadata) == 0 {
			return errors.Errorf("output [%d] has no opening in the metadata", i)
		}
		if err := matchOpeningBytes(om.OutputMetadata, out.Op, action.Issuer); err != nil {
			return errors.WithMessagef(err, "output [%d] metadata", i)
		}
		if err := verifyOutputReceivers(ctx, s.Deserializer, i, out.Owner, om.OutputAuditInfo, om.Receivers); err != nil {
			return err
		}
	}
	if len(action.Inputs) > 0 {
		if err := verifyIssueUpgradeInputs(pp, action.Inputs, outputType, outputSum); err != nil {
			return err
		}
	}

	return nil
}

// verifyIssueUpgradeInputs checks that an upgrade issue has registered issuers, valid legacy
// inputs of outputType, and that their values sum to outputSum.
func verifyIssueUpgradeInputs(pp *setup.PublicParams, inputs []*actions.IssueActionInput, outputType token2.Type, outputSum uint64) error {
	if len(pp.Issuers()) == 0 {
		return errors.New("issue with inputs is not supported under an open issuer policy")
	}
	resolver := validator.NewInputResolver(pp)
	var inputSum uint64
	for i, in := range inputs {
		res, err := resolver.ResolveIssueUpgradeInput(in)
		if err != nil {
			return errors.WithMessagef(err, "invalid issue input [%d]", i)
		}
		if res.Type != outputType {
			return errors.Errorf("issue input [%d] type [%s] does not match output type [%s]", i, res.Type, outputType)
		}
		if inputSum, err = addUint64(inputSum, res.Value); err != nil {
			return errors.Wrap(err, "issue input sum")
		}
	}
	if inputSum != outputSum {
		return errors.Errorf("issue input sum [%d] does not match output sum [%d]", inputSum, outputSum)
	}

	return nil
}

// DeserializeIssueAction un-marshals the passed bytes into an IssueAction.
func (s *IssueService) DeserializeIssueAction(raw []byte) (driver.IssueAction, error) {
	issue := &actions.IssueAction{}
	if err := issue.Deserialize(raw); err != nil {
		return nil, errors.Wrap(err, "failed deserializing issue action")
	}

	return issue, nil
}

// newOutput commits to a fresh opening of (typ, value) and returns the output and the serialized opening.
func newOutput(owner []byte, typ token2.Type, value uint64) (*actions.Output, []byte, error) {
	op, err := ctoken.NewOpening(typ, value)
	if err != nil {
		return nil, nil, err
	}
	c, err := ctoken.Commit(op)
	if err != nil {
		return nil, nil, err
	}
	opRaw, err := op.Serialize()
	if err != nil {
		return nil, nil, err
	}

	return &actions.Output{Owner: owner, Data: c, Op: op}, opRaw, nil
}

// checkCommitment checks that the commitment data opens to op and that op is within the bounds of pp.
func checkCommitment(pp *setup.PublicParams, data []byte, op *ctoken.Opening) error {
	if err := op.Validate(); err != nil {
		return errors.Wrap(err, "invalid opening")
	}
	if op.Value > pp.MaxTokenValue() {
		return errors.Errorf("value [%d] exceeds the maximum [%d]", op.Value, pp.MaxTokenValue())
	}

	return errors.Wrap(ctoken.Verify(data, op), "commitment check failed")
}

// matchOpeningBytes checks that raw is the serialization of an opening equal to op.
func matchOpeningBytes(raw []byte, op *ctoken.Opening, issuer []byte) error {
	got := &ctoken.Opening{}
	if err := got.Deserialize(raw); err != nil {
		return errors.Wrap(err, "invalid opening in metadata")
	}
	if got.Type != op.Type || got.Value != op.Value || !bytes.Equal(got.BF, op.BF) {
		return errors.New("opening in metadata does not match the action")
	}
	// the issuer is not part of the commitment: it must match the action issuer (empty for transfers, action.Issuer for issues)
	if !bytes.Equal(got.Issuer, issuer) {
		return errors.New("issuer in the metadata opening does not match the action issuer")
	}

	return nil
}

// verifyOutputReceivers checks that outputAuditInfo matches owner and that receivers match
// the expected recipients of owner with valid audit infos.
func verifyOutputReceivers(ctx context.Context, des driver.Deserializer, j int, owner, outputAuditInfo []byte, receivers []*driver.AuditableIdentity) error {
	if len(outputAuditInfo) == 0 {
		return errors.Errorf("output [%d] has no audit info", j)
	}
	if err := des.MatchIdentity(ctx, owner, outputAuditInfo); err != nil {
		return errors.Wrapf(err, "audit info of output [%d] does not match its owner", j)
	}
	expected, err := des.Recipients(owner)
	if err != nil {
		return errors.Wrapf(err, "failed getting recipients of output [%d]", j)
	}
	if len(receivers) != len(expected) {
		return errors.Errorf("missing receivers: output [%d] has [%d] receivers, expected [%d]", j, len(receivers), len(expected))
	}
	for _, e := range expected {
		if !slices.ContainsFunc(receivers, func(r *driver.AuditableIdentity) bool { return r != nil && bytes.Equal(r.Identity, e) }) {
			return errors.Errorf("recipient [%s] of output [%d] missing from the receivers", e, j)
		}
	}
	for _, r := range receivers {
		if r == nil || len(r.AuditInfo) == 0 {
			return errors.Errorf("receiver of output [%d] has no audit info", j)
		}
		if err := des.MatchIdentity(ctx, r.Identity, r.AuditInfo); err != nil {
			return errors.Wrapf(err, "failed matching audit info for receiver of output [%d] (does not match)", j)
		}
	}

	return nil
}

// checkRedeemMetadata checks that a redeem output carries no owner audit info and no non-empty receivers.
func checkRedeemMetadata(j int, outputAuditInfo []byte, receivers []*driver.AuditableIdentity) error {
	if len(outputAuditInfo) != 0 {
		return errors.Errorf("redeem output [%d] must not have audit info", j)
	}
	for _, r := range receivers {
		if r == nil {
			continue
		}
		if len(r.Identity) != 0 || len(r.AuditInfo) != 0 {
			return errors.Errorf("redeem output [%d] must not have receiver identity or audit info", j)
		}
	}

	return nil
}

// checkOwner checks that owner is an eid-commitment identity, or (when allowHTLC is true) an HTLC script
// whose sender and recipient are eid-commitment identities.
func checkOwner(owner []byte, allowHTLC bool) error {
	typed, err := identity.UnmarshalTypedIdentity(owner)
	if err != nil {
		return errors.Wrap(err, "invalid owner")
	}
	switch typed.Type {
	case cid.CommittedEIDIdentityType:
		return checkEIDIdentity(typed)
	case htlc.ScriptType:
		if !allowHTLC {
			return errors.New("htlc owner is not allowed in this action")
		}
		script := &htlc.Script{}
		if err := json.Unmarshal(typed.Identity, script); err != nil {
			return errors.Wrap(err, "invalid htlc script")
		}
		if err := script.Validate(time.Now()); err != nil {
			return errors.Wrap(err, "htlc script invalid")
		}
		parties := []struct {
			name string
			id   []byte
		}{
			{"sender", script.Sender},
			{"recipient", script.Recipient},
		}
		for _, p := range parties {
			t, err := identity.UnmarshalTypedIdentity(p.id)
			if err != nil {
				return errors.Wrapf(err, "invalid htlc %s", p.name)
			}
			if t.Type != cid.CommittedEIDIdentityType {
				return errors.Errorf("htlc %s must be an eid-commitment identity, got type [%d]", p.name, t.Type)
			}
			if err := checkEIDIdentity(t); err != nil {
				return errors.Wrapf(err, "invalid htlc %s", p.name)
			}
		}

		return nil
	default:
		return errors.Errorf("unsupported owner identity type [%d]", typed.Type)
	}
}

func checkEIDIdentity(typed *identity.TypedIdentity) error {
	_, err := cid.ParseCommitment(typed.Identity)

	return errors.Wrap(err, "invalid eid commitment")
}
