/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package v1 implements the cfabtoken token services: issue, transfer, audit, and tokens.
package v1

import (
	"context"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	cid "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/core/common/encoding/json"
	"github.com/LFDT-Panurus/panurus/token/core/common/meta"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// IssueService creates and verifies issue actions.
type IssueService struct {
	PublicParamsManager common.PublicParametersManager[*setup.PublicParams]
	WalletService       driver.WalletService
	Deserializer        driver.Deserializer
}

// NewIssueService returns a new IssueService.
func NewIssueService(publicParamsManager common.PublicParametersManager[*setup.PublicParams], walletService driver.WalletService, deserializer driver.Deserializer) *IssueService {
	return &IssueService{PublicParamsManager: publicParamsManager, WalletService: walletService, Deserializer: deserializer}
}

// Issue returns an IssueAction and its metadata. Each output is a commitment to a fresh opening.
// The opening is serialized in the output metadata. The owners must be eid-commitment identities
// or HTLC scripts that wrap them.
func (s *IssueService) Issue(ctx context.Context, issuerIdentity driver.Identity, tokenType token2.Type, values []uint64, owners [][]byte, opts *driver.IssueOptions) (driver.IssueAction, *driver.IssueMetadata, error) {
	if err := validateIssueArgs(issuerIdentity, tokenType, values, owners, opts); err != nil {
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

func validateIssueArgs(issuerIdentity driver.Identity, tokenType token2.Type, values []uint64, owners [][]byte, opts *driver.IssueOptions) error {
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
	if opts != nil && opts.TokensUpgradeRequest != nil {
		return errors.Errorf("redeem during issue is not supported")
	}

	return nil
}

// issueOutput builds the i-th output of an issue action and its metadata.
func (s *IssueService) issueOutput(ctx context.Context, pp *setup.PublicParams, issuer driver.Identity, i int, v uint64, owner []byte, tokenType token2.Type) (*actions.Output, *driver.IssueOutputMetadata, error) {
	if v == 0 {
		return nil, nil, errors.Errorf("output [%d] has zero value", i)
	}
	if v > pp.MaxTokenValue() {
		return nil, nil, errors.Errorf("output [%d] value [%d] exceeds the maximum [%d]", i, v, pp.MaxTokenValue())
	}
	if err := checkOwner(pp, owner); err != nil {
		return nil, nil, errors.WithMessagef(err, "invalid owner of output [%d]", i)
	}
	out, _, err := newOutput(pp, owner, tokenType, v)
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
		if err := checkOwner(pp, out.Owner); err != nil {
			return errors.WithMessagef(err, "invalid owner of output [%d]", i)
		}
		// Metadata can be absent for outputs filtered by enrollment ID (see fabtoken).
		om := metadata[i]
		if om == nil || len(om.OutputMetadata) == 0 {
			continue
		}
		if err := matchOpeningBytes(pp, om.OutputMetadata, out.Op); err != nil {
			return errors.WithMessagef(err, "output [%d] metadata", i)
		}
		if len(om.Receivers) == 0 {
			return errors.Errorf("missing receivers metadata for output [%d]", i)
		}
		for _, receiver := range om.Receivers {
			if err := s.Deserializer.MatchIdentity(ctx, receiver.Identity, receiver.AuditInfo); err != nil {
				return errors.Wrapf(err, "failed matching audit info for receiver of output [%d]", i)
			}
		}
	}

	return nil
}

// DeserializeIssueAction un-marshals the passed bytes into an IssueAction.
func (s *IssueService) DeserializeIssueAction(raw []byte) (driver.IssueAction, error) {
	issue := &actions.IssueAction{}
	issue.SetCurve(s.PublicParamsManager.PublicParams().CurveID)
	if err := issue.Deserialize(raw); err != nil {
		return nil, errors.Wrap(err, "failed deserializing issue action")
	}

	return issue, nil
}

// newOutput commits to a fresh opening of (typ, value) and returns the output and the serialized opening.
func newOutput(pp *setup.PublicParams, owner []byte, typ token2.Type, value uint64) (*actions.Output, []byte, error) {
	op, err := ctoken.NewOpening(pp.Curve(), typ, value)
	if err != nil {
		return nil, nil, err
	}
	c, err := ctoken.Commit(op, pp.TokenGenerators(), pp.Curve())
	if err != nil {
		return nil, nil, err
	}
	opRaw, err := op.Serialize()
	if err != nil {
		return nil, nil, err
	}

	return &actions.Output{Owner: owner, Data: c.Bytes(), Op: op}, opRaw, nil
}

// checkCommitment checks that the commitment data opens to op and that op is within the bounds of pp.
func checkCommitment(pp *setup.PublicParams, data []byte, op *ctoken.Opening) error {
	if err := op.Validate(); err != nil {
		return errors.Wrap(err, "invalid opening")
	}
	if op.Value > pp.MaxTokenValue() {
		return errors.Errorf("value [%d] exceeds the maximum [%d]", op.Value, pp.MaxTokenValue())
	}
	c, err := pp.Curve().NewG1FromBytes(data)
	if err != nil {
		return errors.Wrap(err, "invalid commitment encoding")
	}
	if c == nil || c.IsInfinity() {
		return errors.New("commitment is the identity element")
	}

	return errors.Wrap(ctoken.Verify(c, op, pp.TokenGenerators(), pp.Curve()), "commitment check failed")
}

// matchOpeningBytes checks that raw is the serialization of an opening equal to op.
func matchOpeningBytes(pp *setup.PublicParams, raw []byte, op *ctoken.Opening) error {
	got := &ctoken.Opening{}
	if err := got.Deserialize(raw, pp.CurveID); err != nil {
		return errors.Wrap(err, "invalid opening in metadata")
	}
	if got.Type != op.Type || got.Value != op.Value || !got.BF.Equals(op.BF) {
		return errors.New("opening in metadata does not match the action")
	}

	return nil
}

// checkOwner checks that owner is an eid-commitment identity, or an HTLC script whose sender and
// recipient are eid-commitment identities.
func checkOwner(pp *setup.PublicParams, owner []byte) error {
	typed, err := identity.UnmarshalTypedIdentity(owner)
	if err != nil {
		return errors.Wrap(err, "invalid owner")
	}
	switch typed.Type {
	case cid.CommittedEIDIdentityType:
		return checkEIDIdentity(pp, typed)
	case htlc.ScriptType:
		script := &htlc.Script{}
		if err := json.Unmarshal(typed.Identity, script); err != nil {
			return errors.Wrap(err, "invalid htlc script")
		}
		for name, id := range map[string][]byte{"sender": script.Sender, "recipient": script.Recipient} {
			t, err := identity.UnmarshalTypedIdentity(id)
			if err != nil {
				return errors.Wrapf(err, "invalid htlc %s", name)
			}
			if t.Type != cid.CommittedEIDIdentityType {
				return errors.Errorf("htlc %s must be an eid-commitment identity, got type [%d]", name, t.Type)
			}
			if err := checkEIDIdentity(pp, t); err != nil {
				return errors.Wrapf(err, "invalid htlc %s", name)
			}
		}

		return nil
	default:
		return errors.Errorf("unsupported owner identity type [%d]", typed.Type)
	}
}

func checkEIDIdentity(pp *setup.PublicParams, typed *identity.TypedIdentity) error {
	_, err := cid.ParseCommitment(pp.Curve(), typed.Identity)

	return errors.Wrap(err, "invalid eid commitment")
}
