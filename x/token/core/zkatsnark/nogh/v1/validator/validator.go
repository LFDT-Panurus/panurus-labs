/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"
	"runtime"
	"sync/atomic"

	putils "github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
)

var (
	logger         = logging.MustGetLogger()
	activeRequests atomic.Int64
)

// ValidateTransferFunc is a function that validates a transfer action.
type ValidateTransferFunc = common.ValidateTransferFunc[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer]

// ValidateIssueFunc is a function that validates an issue action.
type ValidateIssueFunc = common.ValidateIssueFunc[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer]

// ValidateAuditingFunc is a function that validates auditing information.
type ValidateAuditingFunc = common.ValidateAuditingFunc[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer]

// Context is the validation context used by validator callbacks.
type Context = common.Context[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer]

// CommonValidator is the common.Validator type parameterized for zkatsnark.
type CommonValidator = common.Validator[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer]

// Validator wraps the common.Validator infrastructure with zkatsnark-specific
// cryptographic checks.
type Validator struct {
	*CommonValidator

	pp       *pp.PublicParams
	prepared *prepared.Verifier
	// legacy are the ZKAT-DLOG public parameters whose outputs can be
	// upgraded, nil when ZKAT-DLOG upgrades are not supported.
	legacy *pp.LegacyDLog
}

// NewValidator creates a new Validator over already-prepared public
// parameters for a verifying role.
func NewValidator(p *prepared.Verifier, deserializer driver.Deserializer, limits putils.ResourceLimits) (*Validator, error) {
	v := &Validator{pp: p.PP(), prepared: p}
	legacyDLog, err := p.PP().LegacyDLog()
	switch {
	case err == nil:
		v.legacy = legacyDLog
	case !errors.Is(err, pp.ErrNoLegacyDLog):
		return nil, errors.WithMessagef(err, "validator: invalid ZKAT-DLOG public parameters")
	}

	transferValidators := []ValidateTransferFunc{
		v.TransferSigAndZKValidate,
		TransferHTLCValidate,
		common.TransferApplicationDataValidate[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer],
	}

	issueValidators := []ValidateIssueFunc{
		v.IssueZKValidate,
		IssueSignatureValidate,
		v.IssueUpgradeInputsValidate,
		common.IssueApplicationDataValidate[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer],
	}

	auditingValidators := []ValidateAuditingFunc{
		common.AuditingSignaturesValidate[*pp.PublicParams, *snarktoken.Input, *snarktoken.TransferAction, *snarktoken.IssueAction, driver.Deserializer],
	}

	v.CommonValidator = common.NewValidator(
		logger,
		v.pp,
		deserializer,
		limits,
		&ActionDeserializer{Limits: limits},
		transferValidators,
		issueValidators,
		auditingValidators,
	)

	return v, nil
}

// VerifyTokenRequestFromRaw tracks true in-flight request concurrency before
// delegating to CommonValidator.VerifyTokenRequestFromRaw so intra-request
// parallelism stays unimodal (low CV) and never oversubscribes at high W.
func (v *Validator) VerifyTokenRequestFromRaw(ctx context.Context, getState driver.GetStateFnc, anchor driver.TokenRequestAnchor, raw []byte) ([]any, driver.ValidationAttributes, error) {
	activeRequests.Add(1)
	defer activeRequests.Add(-1)

	return v.CommonValidator.VerifyTokenRequestFromRaw(ctx, getState, anchor, raw)
}

// TransferSigAndZKValidate runs TransferSignatureValidate and TransferZKValidate.
// When true in-flight request concurrency is low (W <= GOMAXPROCS/4) and the
// action verifying key is already cached, all requests run Sig || ZK
// concurrently (unimodal ~4.9 ms latency); at higher concurrency all requests
// run sequentially so throughput scales monotonically with low CV and zero
// goroutine oversubscription.
func (v *Validator) TransferSigAndZKValidate(c context.Context, ctx *Context) error {
	reqCount := activeRequests.Load()
	if reqCount == 0 {
		reqCount = 1
	}
	if reqCount*4 <= int64(runtime.GOMAXPROCS(0)) && ctx != nil && ctx.TransferAction != nil && v.hasCachedTransferVK(ctx.TransferAction) {
		zkErrCh := make(chan error, 1)
		go func() {
			zkErrCh <- v.TransferZKValidate(c, ctx)
		}()
		sigErr := TransferSignatureValidate(c, ctx)
		zkErr := <-zkErrCh
		if sigErr != nil {
			return sigErr
		}

		return zkErr
	}
	if err := TransferSignatureValidate(c, ctx); err != nil {
		return err
	}

	return v.TransferZKValidate(c, ctx)
}

func (v *Validator) hasCachedTransferVK(a *snarktoken.TransferAction) bool {
	if v.prepared == nil {
		return false
	}
	var snarkIn, migIn int
	for i := range a.Inputs {
		if a.Inputs[i].Migration != nil {
			migIn++
		} else {
			snarkIn++
		}
	}

	return v.prepared.HasActionVerifyingKey(snarkIn, migIn, len(a.Outputs))
}

// ValidateTransfer checks the cryptographic validity of a TransferAction.
// Order: structural shape → decode → type commitment homogeneity → parallel
// proof verification → binding signature.
func (v *Validator) ValidateTransfer(a *snarktoken.TransferAction) error {
	if a == nil {
		return errors.Wrap(ErrMalformedAction, "nil transfer action")
	}
	if err := validateTransferActionShape(a, v.pp.CommitmentScheme); err != nil {
		return err
	}
	if a.HasDLogSpends() {
		return v.validateDLogTransfer(a)
	}

	decodedInputs, err := decodeAllSpends(a.Inputs, v.pp.Curve, v.pp.CommitmentScheme)
	if err != nil {
		return err
	}

	decodedOutputs, err := decodeAllOutputs(a.Outputs, v.pp.Curve, v.pp.CommitmentScheme)
	if err != nil {
		return err
	}

	actionTC, _, err := decodeCommitment(v.pp.Curve, v.pp.CommitmentScheme, a.TypeCommitment)
	if err != nil {
		return errors.Wrapf(err, "validator: TypeCommitment")
	}

	return verifyActionProof(
		v.prepared,
		snarktoken.ActionTypeTransfer, actionTC, a.TypeCommitment,
		decodedInputs, nil, decodedOutputs,
		a.BalanceProof, 0,
	)
}

// ValidateIssue checks the cryptographic validity of an IssueAction and, for
// an upgrade issuance, its binding to the redeemed inputs (type, type
// commitment opening and, for fabtoken inputs, total value; see
// IssueUpgradeInputsValidate). It checks no signature.
func (v *Validator) ValidateIssue(a *snarktoken.IssueAction) error {
	if err := v.verifyIssueCrypto(a); err != nil {
		return err
	}

	// an upgrade issuance must also be bound to the tokens it redeems, as in
	// the ledger pipeline (IssueUpgradeInputsValidate)
	return v.validateUpgradeInputs(a)
}
