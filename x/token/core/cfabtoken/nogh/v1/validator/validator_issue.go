/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"
	"math/bits"
	"slices"
	"time"

	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// IssueValidate validates an issue action: well-formed outputs that open their
// commitments, non-zero values, authorized issuer, and the issuer signature.
func IssueValidate(c context.Context, ctx *Context) error {
	action := ctx.IssueAction
	if action == nil {
		return errors.New("nil issue action")
	}
	if err := action.Validate(); err != nil {
		return errors.Wrapf(err, "failed validating issue action")
	}
	if action.NumOutputs() == 0 {
		return errors.Errorf("there is no output")
	}
	now := time.Now()
	var outputType token.Type
	var outputSum uint64
	for i, out := range action.Outputs {
		if out == nil {
			return errors.Errorf("nil output at index [%d]", i)
		}
		if out.IsRedeem() {
			return errors.Errorf("output [%d] of an issue cannot be a redeem", i)
		}
		if err := verifyCommitment(ctx.PP, out); err != nil {
			return errors.Wrapf(err, "invalid output [%d]", i)
		}
		if out.Opening().Value == 0 {
			return errors.Errorf("output [%d] has zero value", i)
		}
		if err := checkOwner(out.Owner, now, false); err != nil {
			return errors.Wrapf(err, "invalid owner of output [%d]", i)
		}
		if i == 0 {
			outputType = out.Opening().Type
		}
		var carry uint64
		outputSum, carry = bits.Add64(outputSum, out.Opening().Value, 0)
		if carry != 0 {
			return errors.New("issue output sum overflows uint64")
		}
	}

	if len(action.Inputs) > 0 {
		if len(ctx.PP.Issuers()) == 0 {
			return errors.New("issue with inputs is not supported under an open issuer policy")
		}
		resolver := NewInputResolver(ctx.PP)
		var inputSum uint64
		for i, in := range action.Inputs {
			res, err := resolver.ResolveIssueUpgradeInput(in)
			if err != nil {
				return errors.Wrapf(err, "invalid issue input [%d]", i)
			}
			if res.Type != outputType {
				return errors.Errorf("issue input [%d] type [%s] does not match output type [%s]", i, res.Type, outputType)
			}
			var carry uint64
			inputSum, carry = bits.Add64(inputSum, res.Value, 0)
			if carry != 0 {
				return errors.New("issue input sum overflows uint64")
			}
		}
		if inputSum != outputSum {
			return errors.Errorf("issue input sum [%d] does not match output sum [%d]", inputSum, outputSum)
		}
	}

	if issuers := ctx.PP.Issuers(); len(issuers) != 0 && !slices.ContainsFunc(issuers, action.Issuer.Equal) {
		return validator.ErrIssuerNotAuthorized
	}
	verifier, err := ctx.Deserializer.GetIssuerVerifier(c, action.Issuer)
	if err != nil {
		return errors.Wrapf(err, "failed getting verifier for issuer identity [%s]", action.Issuer.String())
	}
	if utils.IsNil(ctx.SignatureProvider) {
		return common.ErrNilSignatureProvider
	}
	if _, err := ctx.SignatureProvider.HasBeenSignedBy(c, action.Issuer, verifier); err != nil {
		return errors.Wrapf(err, "failed verifying signature")
	}

	return nil
}
