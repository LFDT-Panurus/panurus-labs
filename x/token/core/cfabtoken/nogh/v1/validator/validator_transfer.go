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

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	htlc2 "github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// TransferActionValidate validates the structure of the transfer action.
func TransferActionValidate(_ context.Context, ctx *Context) error {
	if ctx.TransferAction == nil {
		return errors.New("nil transfer action")
	}

	return ctx.TransferAction.Validate()
}

// TransferSignatureValidate verifies the owner signature of every input, and the issuer
// signature if the action redeems tokens and the public parameters list issuers.
func TransferSignatureValidate(c context.Context, ctx *Context) error {
	if len(ctx.TransferAction.Inputs) == 0 {
		return errors.Errorf("invalid number of token inputs, expected at least 1")
	}

	resolver := NewInputResolver(ctx.PP)

	verifierCache := make(map[string]driver.Verifier)
	var inputToken []*actions.Output
	for i, in := range ctx.TransferAction.Inputs {
		if in == nil {
			return errors.Errorf("invalid input at index [%d]: nil input", i)
		}
		var tok *actions.Output
		var owner []byte
		if !in.IsLegacy() {
			if in.Input == nil {
				return errors.Errorf("invalid input at index [%d]: nil input or nil token", i)
			}
			tok = in.Input
			owner = tok.GetOwner()
		} else {
			res, err := resolver.ResolveTransferInput(in)
			if err != nil {
				return errors.Wrapf(err, "invalid input [%d]", i)
			}
			tok = &actions.Output{
				Owner: res.Owner,
				Op:    &ctoken.Opening{Type: res.Type, Value: res.Value},
			}
			owner = res.Owner
		}
		inputToken = append(inputToken, tok)
		verifier, cached := verifierCache[string(owner)]
		if !cached {
			var err error
			verifier, err = ctx.Deserializer.GetOwnerVerifier(c, owner)
			if err != nil {
				return errors.Wrapf(err, "failed deserializing owner [%d][%s]", i, driver.Identity(owner).UniqueID())
			}
			verifierCache[string(owner)] = verifier
		}
		if utils.IsNil(ctx.SignatureProvider) {
			return common.ErrNilSignatureProvider
		}
		sigma, err := ctx.SignatureProvider.HasBeenSignedBy(c, owner, verifier)
		if err != nil {
			return errors.Wrapf(err, "failed signature verification [%s]", driver.Identity(owner).UniqueID())
		}
		ctx.Signatures = append(ctx.Signatures, sigma)
	}
	sigma, required, err := redeemIssuerSignature(c, ctx)
	if err != nil {
		return err
	}
	if required {
		ctx.Signatures = append(ctx.Signatures, sigma)
	}
	ctx.InputTokens = inputToken

	return nil
}

func redeemIssuerSignature(c context.Context, ctx *Context) ([]byte, bool, error) {
	if len(ctx.PP.Issuers()) == 0 {
		return nil, false, nil
	}
	isRedeem := false
	for i, out := range ctx.TransferAction.Outputs {
		if out == nil {
			return nil, false, errors.Errorf("invalid output at index [%d]", i)
		}
		if out.IsRedeem() {
			isRedeem = true

			break
		}
	}
	if !isRedeem {
		return nil, false, nil
	}
	issuer := ctx.TransferAction.GetIssuer()
	if issuer.IsNone() {
		return nil, false, errors.Errorf("on redeem, the action must have an issuer")
	}
	if !slices.ContainsFunc(ctx.PP.Issuers(), issuer.Equal) {
		return nil, false, validator.ErrIssuerNotAuthorized
	}
	verifier, err := ctx.Deserializer.GetIssuerVerifier(c, issuer)
	if err != nil {
		return nil, false, errors.Wrapf(err, "failed deserializing issuer [%s]", issuer.UniqueID())
	}
	sigma, err := ctx.SignatureProvider.HasBeenSignedBy(c, issuer, verifier)
	if err != nil {
		return nil, false, errors.Wrapf(err, "failed signature verification [%s]", issuer.UniqueID())
	}

	return sigma, true, nil
}

// TransferBalanceValidate opens every input and output commitment, checks that all
// tokens have the same type, that no output has zero value, that the owners of the
// outputs are supported, and that the sum of the inputs equals the sum of the outputs.
func TransferBalanceValidate(_ context.Context, ctx *Context) error {
	if ctx.TransferAction.NumOutputs() == 0 {
		return errors.New("there is no output")
	}
	if len(ctx.TransferAction.Inputs) == 0 {
		return errors.New("there is no input")
	}
	resolver := NewInputResolver(ctx.PP)
	now := time.Now()

	var typ string
	var inputSum, outputSum uint64
	for i, in := range ctx.TransferAction.Inputs {
		res, err := resolver.ResolveTransferInput(in)
		if err != nil {
			return errors.Wrapf(err, "invalid input [%d]", i)
		}
		if i == 0 {
			typ = string(res.Type)
		} else if string(res.Type) != typ {
			return errors.Errorf("input [%d] type [%s] does not match type [%s]", i, res.Type, typ)
		}
		if inputSum, err = add(inputSum, res.Value, ctx.PP.MaxTokenValue()); err != nil {
			return errors.Wrap(err, "failed summing inputs")
		}
	}
	for i, out := range ctx.TransferAction.Outputs {
		if out == nil {
			return errors.Errorf("output [%d] is nil", i)
		}
		if err := verifyCommitment(ctx.PP, out); err != nil {
			return errors.Wrapf(err, "invalid output [%d]", i)
		}
		op := out.Opening()
		if string(op.Type) != typ {
			return errors.Errorf("output [%d] type [%s] does not match type [%s]", i, op.Type, typ)
		}
		if op.Value == 0 {
			return errors.Errorf("output [%d] has zero value", i)
		}
		if !out.IsRedeem() {
			if err := checkOwner(out.Owner, now, true); err != nil {
				return errors.Wrapf(err, "invalid owner of output [%d]", i)
			}
		}
		var err error
		if outputSum, err = add(outputSum, op.Value, ctx.PP.MaxTokenValue()); err != nil {
			return errors.Wrap(err, "failed summing outputs")
		}
	}
	if inputSum != outputSum {
		return errors.Errorf("input sum [%d] does not match output sum [%d]", inputSum, outputSum)
	}

	return nil
}

// add returns a+b, failing on overflow or if the result exceeds max.
func add(a, b, maxValue uint64) (uint64, error) {
	s, carry := bits.Add64(a, b, 0)
	if carry != 0 || s > maxValue {
		return 0, errors.Errorf("sum exceeds the maximum token value [%d]", maxValue)
	}

	return s, nil
}

// TransferHTLCValidate checks the HTLC scripts, if any. An HTLC-owned input may only be
// spent by a 1-to-1 transfer of ownership.
func TransferHTLCValidate(_ context.Context, ctx *Context) error {
	now := time.Now()
	outputs := ctx.TransferAction.GetOutputs()

	for i, in := range ctx.InputTokens {
		if in == nil {
			return errors.Errorf("nil input token at index [%d]", i)
		}
		owner, err := identity.UnmarshalTypedIdentity(in.GetOwner())
		if err != nil {
			return errors.Wrap(err, "failed to unmarshal owner of input token")
		}
		if owner.Type == htlc.ScriptType {
			if err := validateHTLCInput(ctx, i, in, outputs, now); err != nil {
				return err
			}
		}
	}
	for i, o := range outputs {
		if err := validateHTLCOutput(ctx, i, o, now); err != nil {
			return err
		}
	}

	return nil
}

func validateHTLCInput(ctx *Context, i int, in *actions.Output, outputs []driver.Output, now time.Time) error {
	if len(ctx.InputTokens) != 1 || len(outputs) != 1 {
		return errors.New("invalid transfer action: an htlc script only transfers the ownership of a token")
	}
	tok, ok := outputs[0].(*actions.Output)
	if !ok || tok == nil {
		return errors.New("invalid transfer action: output has unexpected type")
	}
	inOp, outOp := in.Opening(), tok.Opening()
	if inOp == nil || outOp == nil {
		return errors.New("invalid transfer action: missing opening")
	}
	if inOp.Type != outOp.Type {
		return errors.New("invalid transfer action: type of input does not match type of output")
	}
	if inOp.Value != outOp.Value {
		return errors.New("invalid transfer action: value of input does not match value of output")
	}
	if tok.IsRedeem() {
		return errors.New("invalid transfer action: the output corresponding to an htlc spending should not be a redeem")
	}
	script, op, err := htlc2.VerifyOwner(in.GetOwner(), tok.Owner, now)
	if err != nil {
		return errors.Wrap(err, "failed to verify transfer from htlc script")
	}
	if i >= len(ctx.Signatures) {
		return errors.Errorf("missing signature for input at index [%d]", i)
	}
	metadataKey, err := htlc2.MetadataClaimKeyCheck(ctx.TransferAction, script, op, ctx.Signatures[i])
	if err != nil {
		return errors.WithMessagef(err, "failed to check htlc metadata")
	}
	if op != htlc2.Reclaim {
		ctx.CountMetadataKey(metadataKey)
	}

	return nil
}

func validateHTLCOutput(ctx *Context, i int, o driver.Output, now time.Time) error {
	out, ok := o.(*actions.Output)
	if !ok || out == nil {
		return errors.Errorf("invalid output at index [%d]", i)
	}
	if out.IsRedeem() {
		return nil
	}
	owner, err := identity.UnmarshalTypedIdentity(out.Owner)
	if err != nil {
		return err
	}
	if owner.Type == htlc.ScriptType {
		script := &htlc.Script{}
		if err := jsonUnmarshal(owner.Identity, script); err != nil {
			return err
		}
		if err := script.Validate(now); err != nil {
			return errors.WithMessagef(err, "htlc script invalid")
		}
		metadataKey, err := htlc2.MetadataLockKeyCheck(ctx.TransferAction, script)
		if err != nil {
			return errors.WithMessagef(err, "failed to check htlc metadata")
		}
		ctx.CountMetadataKey(metadataKey)
	}

	return nil
}
