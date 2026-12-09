/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package validator validates cfabtoken token requests: it recomputes every token
// commitment from the openings carried by the actions, checks balance in the clear,
// and verifies the owner signatures.
package validator

import (
	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/actions"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/setup"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
)

// ValidateTransferFunc is a transfer validation step.
type ValidateTransferFunc = common.ValidateTransferFunc[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer]

// ValidateIssueFunc is an issue validation step.
type ValidateIssueFunc = common.ValidateIssueFunc[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer]

// ValidateAuditingFunc is an auditing validation step.
type ValidateAuditingFunc = common.ValidateAuditingFunc[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer]

// Context is the validation context.
type Context = common.Context[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer]

// Validator is the cfabtoken validator.
type Validator = common.Validator[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer]

// ActionDeserializer deserializes the actions of a token request.
type ActionDeserializer struct {
	// Limits bound the resources used to deserialize the actions.
	Limits utils.ResourceLimits
	// Curve is the curve of the openings.
	Curve math.CurveID
}

// DeserializeActions deserializes the issue and transfer actions of tr.
func (a *ActionDeserializer) DeserializeActions(tr *driver.TokenRequest) ([]*actions.IssueAction, []*actions.TransferAction, error) {
	issues := tr.GetIssues()
	issueActions := make([]*actions.IssueAction, len(issues))
	for i := range issues {
		ia := &actions.IssueAction{}
		ia.SetLimits(a.Limits)
		ia.SetCurve(a.Curve)
		if err := ia.Deserialize(issues[i]); err != nil {
			return nil, nil, err
		}
		issueActions[i] = ia
	}

	transfers := tr.GetTransfers()
	transferActions := make([]*actions.TransferAction, len(transfers))
	for i := range transfers {
		ta := &actions.TransferAction{}
		ta.SetLimits(a.Limits)
		ta.SetCurve(a.Curve)
		if err := ta.Deserialize(transfers[i]); err != nil {
			return nil, nil, err
		}
		transferActions[i] = ta
	}

	return issueActions, transferActions, nil
}

// NewValidator returns a validator for pp.
func NewValidator(
	logger logging.Logger,
	pp *setup.PublicParams,
	deserializer driver.Deserializer,
	limits utils.ResourceLimits,
	extraTransferValidators []ValidateTransferFunc,
	extraIssuerValidators []ValidateIssueFunc,
	extraAuditorValidators []ValidateAuditingFunc,
) *Validator {
	transferValidators := []ValidateTransferFunc{
		TransferActionValidate,
		TransferSignatureValidate,
		TransferBalanceValidate,
		TransferHTLCValidate,
		common.TransferApplicationDataValidate[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer],
	}
	transferValidators = append(transferValidators, extraTransferValidators...)

	issueValidators := []ValidateIssueFunc{
		IssueValidate,
		common.IssueApplicationDataValidate[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer],
	}
	issueValidators = append(issueValidators, extraIssuerValidators...)

	auditingValidators := []ValidateAuditingFunc{
		common.AuditingSignaturesValidate[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer],
	}
	auditingValidators = append(auditingValidators, extraAuditorValidators...)

	return common.NewValidator[*setup.PublicParams, *actions.Output, *actions.TransferAction, *actions.IssueAction, driver.Deserializer](
		logger,
		pp,
		deserializer,
		limits,
		&ActionDeserializer{Limits: limits, Curve: pp.CurveID},
		transferValidators,
		issueValidators,
		auditingValidators,
	)
}
