/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// TransferZKValidate is a ValidateTransferFunc callback that performs the
// full zkatsnark transfer verification pipeline: structural shape → decode
// → type commitment homogeneity → parallel proof verification → binding
// signature.
//
// It is invoked by common.Validator when processing transfer actions via
// VerifyTokenRequest / VerifyTransfer.
func (v *Validator) TransferZKValidate(_ context.Context, ctx *Context) error {
	if ctx == nil {
		return errors.Wrap(ErrMalformedAction, "nil validation context")
	}

	return v.ValidateTransfer(ctx.TransferAction)
}
