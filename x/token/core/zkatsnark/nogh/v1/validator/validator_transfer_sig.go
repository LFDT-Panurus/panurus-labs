/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"bytes"
	"context"
	"slices"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
)

var (
	// ErrInvalidInputs is returned when the transfer action has no inputs.
	ErrInvalidInputs = errors.New("validator: transfer action has no inputs")

	// ErrMissingInputIDs is returned when InputIDs are not populated on the transfer action.
	ErrMissingInputIDs = errors.New("validator: transfer action InputIDs not populated")

	// ErrNilInputID is returned when an InputID entry is nil.
	ErrNilInputID = errors.New("validator: nil input ID in transfer action")

	// ErrCommitmentMismatch is returned when the SNARK-proven commitment does not
	// match the on-ledger output commitment for the referenced input token.
	ErrCommitmentMismatch = errors.New("validator: input commitment does not match ledger token")

	// ErrMissingIssuer is returned when a redeem action has no issuer identity.
	ErrMissingIssuer = errors.New("validator: redeem action is missing issuer identity")
)

type preparedTransferSigInput struct {
	owner    driver.Identity
	verifier driver.Verifier
}

type preparedTransferSigInputs struct {
	inputs         []preparedTransferSigInput
	isRedeem       bool
	issuer         driver.Identity
	issuerVerifier driver.Verifier
}

// prepareTransferSignatureInputs executes Phase 1 of transfer signature
// validation: structural input-ID checks, duplicate detection, all-input
// ledger GetState + CommitmentIn binding, owner/issuer verifier deserialization,
// and nil-provider checks — before any expensive signature or ZK verification.
func prepareTransferSignatureInputs(c context.Context, ctx *Context) (*preparedTransferSigInputs, error) {
	if ctx == nil || ctx.TransferAction == nil {
		return nil, errors.Wrap(ErrMalformedAction, "nil transfer action")
	}
	action := ctx.TransferAction

	if len(action.Inputs) == 0 {
		return nil, ErrInvalidInputs
	}

	inputIDs := action.GetInputs()
	if len(inputIDs) != len(action.Inputs) {
		return nil, errors.Wrapf(ErrMissingInputIDs, "expected [%d] input IDs, got [%d]", len(action.Inputs), len(inputIDs))
	}

	seenIDs := make(map[token2.ID]struct{}, len(inputIDs))
	inputs := make([]preparedTransferSigInput, 0, len(inputIDs))

	for i, inputID := range inputIDs {
		if inputID == nil {
			return nil, errors.Wrapf(ErrNilInputID, "input [%d]", i)
		}
		if _, dup := seenIDs[*inputID]; dup {
			return nil, errors.Errorf("validator: duplicate input token ID [%s] at index [%d]", inputID, i)
		}
		seenIDs[*inputID] = struct{}{}
		if utils.IsNil(ctx.Ledger) {
			return nil, errors.New("validator: nil ledger")
		}

		// Load the on-chain output (OutputDescription) to get the owner.
		raw, err := ctx.Ledger.GetState(*inputID)
		if err != nil {
			return nil, errors.Wrapf(err, "failed loading token [%s] from ledger for input [%d]", inputID, i)
		}

		// Verify the SNARK-proven CommitmentIn matches the ledger token. Without
		// this check, an attacker could prove ownership of token A but reference
		// token B's ID, decoupling authorization from what the proof actually
		// spends.
		owner, err := ledgerInputOwner(ctx, i, *inputID, raw, action.Inputs[i])
		if err != nil {
			return nil, err
		}
		if len(owner) == 0 {
			return nil, errors.Errorf("input [%d] has empty owner", i)
		}

		uniqueID := owner.UniqueID()
		if ctx.Logger != nil {
			ctx.Logger.Debugf("check sender [%d][%s]", i, uniqueID)
		}

		if utils.IsNil(ctx.Deserializer) {
			return nil, errors.New("validator: nil deserializer")
		}
		verifier, err := ctx.Deserializer.GetOwnerVerifier(c, owner)
		if err != nil {
			return nil, errors.Wrapf(err, "failed deserializing owner [%d][%s]", i, uniqueID)
		}
		if utils.IsNil(ctx.SignatureProvider) {
			return nil, common.ErrNilSignatureProvider
		}
		inputs = append(inputs, preparedTransferSigInput{owner: owner, verifier: verifier})
	}

	prep := &preparedTransferSigInputs{inputs: inputs}

	// Pre-check redeem issuer authorization and deserialize issuer verifier
	// before running expensive crypto.
	if ctx.PP != nil && len(ctx.PP.Issuers()) > 0 {
		for _, output := range action.GetOutputs() {
			if output != nil && output.IsRedeem() {
				prep.isRedeem = true

				break
			}
		}
		if prep.isRedeem {
			if ctx.Logger != nil {
				ctx.Logger.Debugf("action is a redeem, verify the signature of the issuer")
			}
			issuer := action.GetIssuer()
			if issuer == nil {
				return nil, ErrMissingIssuer
			}
			if !slices.ContainsFunc(ctx.PP.Issuers(), issuer.Equal) {
				return nil, ErrUnauthorizedIssuer
			}
			issuerVerifier, err := ctx.Deserializer.GetIssuerVerifier(c, issuer)
			if err != nil {
				return nil, errors.Wrapf(err, "failed deserializing issuer [%s]", issuer.UniqueID())
			}
			prep.issuer = issuer
			prep.issuerVerifier = issuerVerifier
		}
	}

	return prep, nil
}

// verifyPreparedTransferSignatures executes Phase 2 of transfer signature
// validation: cryptographic owner (and optional redeem issuer) signature checks
// over inputs already validated by prepareTransferSignatureInputs.
func verifyPreparedTransferSignatures(c context.Context, ctx *Context, prep *preparedTransferSigInputs) error {
	signatures := make([][]byte, 0, len(prep.inputs)+1)
	inputTokens := make([]*snarktoken.Input, 0, len(prep.inputs))
	var nymCache map[string]driver.Verifier
	var nymBatch any
	var nymBatchFlusher interface{ Flush() error }
	if len(prep.inputs) > 1 {
		nymCache = make(map[string]driver.Verifier, len(prep.inputs))
	}

	for i, in := range prep.inputs {
		inputTokens = append(inputTokens, &snarktoken.Input{Owner: in.owner})
		uniqueID := in.owner.UniqueID()
		if ctx.Logger != nil {
			ctx.Logger.Debugf("signature verification [%d][%s]", i, uniqueID)
		}
		verifier := in.verifier
		if nymCache != nil {
			if bv, ok := verifier.(nymBatchVerifier); ok {
				if nymBatch == nil {
					nymBatch = bv.NewNymBatch()
					nymBatchFlusher, _ = nymBatch.(interface{ Flush() error })
				}
				verifier = &txBatchedNymVerifier{inner: bv, cache: nymCache, batch: nymBatch}
			} else if dv, ok := verifier.(nymCacheVerifier); ok {
				verifier = &txCachedNymVerifier{inner: dv, cache: nymCache}
			}
		}
		sigma, err := ctx.SignatureProvider.HasBeenSignedBy(c, in.owner, verifier)
		if err != nil {
			return errors.Wrapf(err, "failed signature verification [%d][%s]", i, uniqueID)
		}
		signatures = append(signatures, sigma)
	}
	if nymBatchFlusher != nil {
		if err := nymBatchFlusher.Flush(); err != nil {
			return errors.Wrapf(err, "failed batched signature verification")
		}
	}

	ctx.InputTokens = inputTokens
	ctx.Signatures = signatures

	if prep.isRedeem {
		sigma, err := ctx.SignatureProvider.HasBeenSignedBy(c, prep.issuer, prep.issuerVerifier)
		if err != nil {
			return errors.Wrapf(err, "failed issuer signature verification [%s]", prep.issuer.UniqueID())
		}
		ctx.Signatures = append(ctx.Signatures, sigma)
	}

	return nil
}

// TransferSignatureValidate validates the owner signatures on a transfer
// action. For each input, it loads the on-chain token (an OutputDescription)
// from the ledger using the input's token ID, extracts the Recipient (owner),
// and verifies the owner's signature via ctx.SignatureProvider.HasBeenSignedBy.
//
// For redeem actions (outputs with empty Recipient), when PP.Issuers() is
// non-empty, it also verifies the issuer's signature. Open-policy behaviour
// (PP.Issuers() empty) skips the issuer check entirely.
//
// This function populates ctx.InputTokens with *snarktoken.Input entries
// carrying the owner identity for downstream validators.
func TransferSignatureValidate(c context.Context, ctx *Context) error {
	prep, err := prepareTransferSignatureInputs(c, ctx)
	if err != nil {
		return err
	}

	return verifyPreparedTransferSignatures(c, ctx, prep)
}

// ledgerInputOwner binds the i-th spend description to the ledger token raw it
// references and returns the token's owner.
//
// A zkatsnark output binds through its commitment: CommitmentIn must equal its
// CommitmentOut, and no upgrade randomness may be disclosed.
//
// A legacy fabtoken output is upgraded in place, as zkatdlog does with its
// upgrade witness: the validator rebuilds the note commitment
// MiMC(value, type, UpgradeRandomness) from the cleartext ledger token and
// requires CommitmentIn to equal it. The spend proof then guarantees that the
// value and type commitments carry the fabtoken's value and type, so the
// binding signature and type homogeneity checks conserve them unchanged. Only
// fabtoken outputs whose quantity fits the zkatsnark precision are accepted;
// larger ones must go through burn-and-re-issue.
func ledgerInputOwner(ctx *Context, i int, id token2.ID, raw []byte, spend snarktoken.SpendDescription) (driver.Identity, error) {
	if snarktoken.IsDLogOutput(raw) {
		if spend.Migration == nil {
			return nil, errors.Wrapf(ErrMalformedAction, "input [%d]: ZKAT-DLOG ledger token [%s] requires a migration spend", i, id)
		}
		if i >= len(ctx.TransferAction.InputTokens) || !bytes.Equal(raw, ctx.TransferAction.InputTokens[i]) {
			return nil, errors.Wrapf(ErrCommitmentMismatch, "input [%d]: action InputTokens does not match ZKAT-DLOG ledger token [%s]", i, id)
		}
		legacy, err := ctx.PP.LegacyDLog()
		if err != nil {
			return nil, errors.WithMessagef(errors.Join(ErrMigrationNotConfigured, err), "input [%d]: %s", i, err.Error())
		}
		parsed, err := snarktoken.ParseDLogOutput(raw, legacy.PP)
		if err != nil {
			return nil, errors.WithMessagef(errors.Join(ErrMalformedAction, err), "input [%d]: ledger token [%s]: %s", i, id, err.Error())
		}

		return parsed.Owner, nil
	}
	if spend.Migration != nil {
		return nil, errors.Wrapf(ErrMalformedAction, "input [%d]: migration spend on a non-ZKAT-DLOG ledger token [%s]", i, id)
	}
	if !snarktoken.IsFabtokenOutput(raw) {
		if len(spend.UpgradeRandomness) != 0 {
			return nil, errors.Wrapf(ErrMalformedAction, "input [%d]: upgrade randomness on a non-fabtoken input", i)
		}
		outputDesc, err := snarktoken.DeserializeOutputDescription(raw)
		if err != nil {
			return nil, errors.Wrapf(err, "failed unmarshalling ledger token for input [%d]", i)
		}
		if !bytes.Equal(spend.CommitmentIn, outputDesc.CommitmentOut) {
			return nil, errors.Wrapf(ErrCommitmentMismatch, "input [%d]: proven commitment does not match ledger token [%s]", i, id)
		}

		return outputDesc.Recipient, nil
	}

	fab, err := snarktoken.ParseFabtokenOutput(raw, ctx.PP.PrecisionValue)
	if err != nil {
		return nil, errors.WithMessagef(errors.Join(ErrMalformedAction, err), "input [%d]: ledger token [%s]: %s", i, id, err.Error())
	}
	if fab.Value > ctx.PP.MaxTokenValue() {
		return nil, errors.Wrapf(ErrMalformedAction, "input [%d]: fabtoken value exceeds the maximum token value", i)
	}
	if _, err := decodeScalar(ctx.PP.Curve, spend.UpgradeRandomness); err != nil {
		return nil, errors.Wrapf(err, "input [%d]: UpgradeRandomness", i)
	}
	note := &snarktoken.Note{Value: fab.Value, TokenType: string(fab.Type), Randomness: spend.UpgradeRandomness}
	cm, err := note.Commitment(ctx.PP.Curve, ctx.PP.CommitmentScheme)
	if err != nil {
		return nil, errors.Wrapf(err, "input [%d]: recomputing upgraded commitment", i)
	}
	if !bytes.Equal(spend.CommitmentIn, cm) {
		return nil, errors.Wrapf(ErrCommitmentMismatch, "input [%d]: proven commitment does not open to fabtoken [%s]", i, id)
	}

	return fab.Owner, nil
}

type nymCacheVerifier interface {
	VerifyWithNymCache(message, sigma []byte, cache map[string]driver.Verifier) error
}

type nymBatchVerifier interface {
	NewNymBatch() any
	VerifyWithNymCacheAndBatch(message, sigma []byte, cache map[string]driver.Verifier, batch any) error
}

type txCachedNymVerifier struct {
	inner nymCacheVerifier
	cache map[string]driver.Verifier
}

func (v *txCachedNymVerifier) Verify(message, sigma []byte) error {
	return v.inner.VerifyWithNymCache(message, sigma, v.cache)
}

type txBatchedNymVerifier struct {
	inner nymBatchVerifier
	cache map[string]driver.Verifier
	batch any
}

func (v *txBatchedNymVerifier) Verify(message, sigma []byte) error {
	return v.inner.VerifyWithNymCacheAndBatch(message, sigma, v.cache, v.batch)
}
