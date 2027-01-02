/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"
	"sync"
	"sync/atomic"

	putils "github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
)

const (
	// EWMA fixed-point scale in basis points (10000 = 100.00% invalid-sig rate, alpha = 1/16).
	sigFailEWMAScale   = 10000
	sigBreakerTrip     = 100 // > 1.00% invalid-sig rate disables speculative ZK
	sigBreakerRecovery = 50  // < 0.50% invalid-sig rate re-enables speculative ZK
)

var (
	logger                         = logging.MustGetLogger()
	parallelTransferVerify         atomic.Bool
	adaptiveParallelTransferVerify atomic.Bool
	zkErrChPool                    = sync.Pool{
		New: func() any { return make(chan error, 1) },
	}
)

// SetParallelTransferVerify toggles unconditional Sig || ZK concurrency inside
// a single transfer verification (ignoring the adaptive par.Claim budget, though
// still respecting the invalid-signature circuit breaker).
func SetParallelTransferVerify(enabled bool) {
	parallelTransferVerify.Store(enabled)
}

// ParallelTransferVerify reports whether unconditional intra-request Sig || ZK
// overlap is enabled.
func ParallelTransferVerify() bool {
	return parallelTransferVerify.Load()
}

// SetAdaptiveParallelTransferVerify toggles opt-in par.Claim-gated adaptive
// Sig || ZK overlap (disabled by default so latency stays completely flat and
// throughput scales linearly without a concurrency-threshold step). Enable for
// low-concurrency deployments optimizing single-request latency (overlaps when
// active <= max(1, GOMAXPROCS/4) for ~45% lower W=1..8 latency, falling back
// to flat sequential at higher concurrency).
func SetAdaptiveParallelTransferVerify(enabled bool) {
	adaptiveParallelTransferVerify.Store(enabled)
}

// AdaptiveParallelTransferVerify reports whether adaptive par.Claim-gated
// Sig || ZK overlap is enabled.
func AdaptiveParallelTransferVerify() bool {
	return adaptiveParallelTransferVerify.Load()
}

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

	// Per-validator EWMA invalid-signature circuit breaker protecting against
	// forged-signature speculative-ZK CPU DoS amplification.
	// Bit 0 = breaker open flag; bits 1..63 = EWMA in basis points (0..10000).
	// Packed into one atomic word so EWMA + open update linearizably in one CAS.
	sigBreakerState atomic.Uint64
}

func (v *Validator) recordSigResult(ok bool) {
	sample := uint64(0)
	if !ok {
		sample = sigFailEWMAScale
	}
	for {
		cur := v.sigBreakerState.Load()
		curEWMA := cur >> 1
		curOpen := (cur & 1) != 0
		nextEWMA := (curEWMA*15 + sample) / 16
		nextOpen := curOpen
		if nextEWMA > sigBreakerTrip {
			nextOpen = true
		} else if nextEWMA < sigBreakerRecovery {
			nextOpen = false
		}
		next := nextEWMA << 1
		if nextOpen {
			next |= 1
		}
		if next == cur {
			return
		}
		if v.sigBreakerState.CompareAndSwap(cur, next) {
			return
		}
	}
}

// SigBreakerOpen reports whether the invalid-signature circuit breaker has
// temporarily disabled speculative Sig || ZK overlap.
func (v *Validator) SigBreakerOpen() bool {
	return (v.sigBreakerState.Load() & 1) != 0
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

// VerifyTokenRequestFromRaw delegates to CommonValidator.VerifyTokenRequestFromRaw.
func (v *Validator) VerifyTokenRequestFromRaw(ctx context.Context, getState driver.GetStateFnc, anchor driver.TokenRequestAnchor, raw []byte) ([]any, driver.ValidationAttributes, error) {
	return v.CommonValidator.VerifyTokenRequestFromRaw(ctx, getState, anchor, raw)
}

// TransferSigAndZKValidate runs cost-ordered early-reject checks (structural
// shape, input IDs, all-input ledger GetState and CommitmentIn binding) before
// running owner signature verification and ZK proof verification.
//
// When the action verifying key is cached and the invalid-signature circuit
// breaker is closed, adaptive par.Claim gating overlaps Sig || ZK at low
// concurrency (active <= max(1, GOMAXPROCS/4)) and runs flat sequential at
// higher concurrency for strictly monotonic throughput and low CV.
func (v *Validator) TransferSigAndZKValidate(c context.Context, ctx *Context) error {
	if ctx == nil || ctx.TransferAction == nil {
		return errors.Wrap(ErrMalformedAction, "nil transfer action")
	}
	// Phase 0: cheap structural shape check before any ledger I/O or crypto.
	if v.pp != nil {
		if err := validateTransferActionShape(ctx.TransferAction, v.pp.CommitmentScheme); err != nil {
			return err
		}
	}
	// Phase 1: all-input GetState, CommitmentIn binding, and verifier
	// deserialization before any expensive signature or ZK verification.
	prep, err := prepareTransferSignatureInputs(c, ctx)
	if err != nil {
		return err
	}

	canOverlap := !v.SigBreakerOpen() && v.hasCachedTransferVK(ctx.TransferAction)
	if canOverlap && parallelTransferVerify.Load() {
		zkErrCh := zkErrChPool.Get().(chan error)
		go func() {
			zkErrCh <- v.TransferZKValidate(c, ctx)
		}()
		sigErr := verifyPreparedTransferSignatures(c, ctx, prep)
		v.recordSigResult(sigErr == nil)
		zkErr := <-zkErrCh
		zkErrChPool.Put(zkErrCh)
		if sigErr != nil {
			return sigErr
		}

		return zkErr
	}
	if adaptiveParallelTransferVerify.Load() {
		backend.EnterVerifySlot()
		defer backend.LeaveVerifySlot()
		if canOverlap && backend.TryClaimVerifyWorker() {
			zkErrCh := zkErrChPool.Get().(chan error)
			go func() {
				defer backend.ReleaseVerifyWorker()
				zkErrCh <- v.TransferZKValidate(c, ctx)
			}()
			sigErr := verifyPreparedTransferSignatures(c, ctx, prep)
			v.recordSigResult(sigErr == nil)
			zkErr := <-zkErrCh
			zkErrChPool.Put(zkErrCh)
			if sigErr != nil {
				return sigErr
			}

			return zkErr
		}
	}

	sigErr := verifyPreparedTransferSignatures(c, ctx, prep)
	v.recordSigResult(sigErr == nil)
	if sigErr != nil {
		return sigErr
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
