/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"time"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	cid "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/common/encoding/json"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// ResolvedInput is the verified cleartext content of a transfer or upgrade-issue input.
type ResolvedInput struct {
	Owner driver.Identity
	Type  token.Type
	Value uint64
}

// InputResolver verifies and resolves native and legacy inputs against a PublicParams,
// lazily parsing LegacyDLogPublicParams at most once when a ZKAT-DLOG (comm) input is seen.
type InputResolver struct {
	pp         *setup.PublicParams
	legacyOnce bool
	legacyPP   *dlogsetup.PublicParams
	legacyErr  error
}

// NewInputResolver returns an InputResolver bound to pp.
func NewInputResolver(pp *setup.PublicParams) *InputResolver {
	return &InputResolver{pp: pp}
}

func (r *InputResolver) legacyDLogPP() (*dlogsetup.PublicParams, error) {
	if r.legacyOnce {
		return r.legacyPP, r.legacyErr
	}
	r.legacyOnce = true
	if r.pp == nil || len(r.pp.LegacyDLogPublicParams) == 0 {
		return nil, nil
	}
	legacy, err := r.pp.LegacyDLog()
	if err != nil {
		r.legacyErr = errors.Wrap(err, "failed to load legacy ZKAT-DLOG public parameters")

		return nil, r.legacyErr
	}
	r.legacyPP = legacy.PP

	return r.legacyPP, nil
}

// ResolveTransferInput verifies and extracts (owner, type, value) from a native or legacy transfer input.
func (r *InputResolver) ResolveTransferInput(in *actions.TransferActionInput) (*ResolvedInput, error) {
	if in == nil {
		return nil, errors.New("nil transfer input")
	}
	if !in.IsLegacy() {
		if in.Input == nil {
			return nil, errors.New("nil native input")
		}
		if err := verifyCommitment(r.pp, in.Input); err != nil {
			return nil, err
		}

		return &ResolvedInput{
			Owner: in.Input.Owner,
			Type:  in.Input.Op.Type,
			Value: in.Input.Op.Value,
		}, nil
	}
	if ctoken.IsFabtokenOutput(in.LedgerToken) {
		if len(in.LedgerMetadata) != 0 {
			return nil, errors.New("fabtoken input must not carry metadata")
		}
		parsed, err := ctoken.ParseFabtokenOutput(in.LedgerToken, r.pp.Precision())
		if err != nil {
			return nil, err
		}
		if parsed.Value > r.pp.MaxTokenValue() {
			return nil, errors.Errorf("fabtoken input value [%d] exceeds the maximum [%d]; upgrade through the issuer", parsed.Value, r.pp.MaxTokenValue())
		}

		return &ResolvedInput{
			Owner: parsed.Owner,
			Type:  parsed.Type,
			Value: parsed.Value,
		}, nil
	}
	if ctoken.IsDLogOutput(in.LedgerToken) {
		legacy, err := r.legacyDLogPP()
		if err != nil {
			return nil, err
		}
		opened, err := ctoken.OpenDLogOutput(in.LedgerToken, in.LedgerMetadata, legacy, r.pp.MaxTokenValue())
		if err != nil {
			return nil, err
		}

		return &ResolvedInput{
			Owner: opened.Owner,
			Type:  opened.Type,
			Value: opened.Value,
		}, nil
	}

	return nil, errors.New("unsupported legacy input token type")
}

// ResolveIssueUpgradeInput verifies and extracts (owner, type, value) from a legacy upgrade-issue input.
func (r *InputResolver) ResolveIssueUpgradeInput(in *actions.IssueActionInput) (*ResolvedInput, error) {
	if in == nil {
		return nil, errors.New("nil issue input")
	}
	if ctoken.IsFabtokenOutput(in.LedgerToken) {
		if len(in.LedgerMetadata) != 0 {
			return nil, errors.New("fabtoken upgrade input must not carry metadata")
		}
		// Upgrade inputs may come from a higher-precision fabtoken generation (up to 64 bits);
		// the issuer splits the total across outputs bounded by pp.MaxTokenValue().
		parsed, err := ctoken.ParseUpgradeFabtokenInput(in.LedgerToken, 64)
		if err != nil {
			return nil, err
		}

		return &ResolvedInput{
			Owner: parsed.Owner,
			Type:  parsed.Type,
			Value: parsed.Value,
		}, nil
	}
	if ctoken.IsDLogOutput(in.LedgerToken) {
		legacy, err := r.legacyDLogPP()
		if err != nil {
			return nil, err
		}
		opened, err := ctoken.OpenUpgradeDLogOutput(in.LedgerToken, in.LedgerMetadata, legacy)
		if err != nil {
			return nil, err
		}

		return &ResolvedInput{
			Owner: opened.Owner,
			Type:  opened.Type,
			Value: opened.Value,
		}, nil
	}

	return nil, errors.New("unsupported legacy upgrade input token type")
}

// verifyCommitment checks that the ledger commitment of out opens to its opening,
// and that the opening is within the bounds of pp.
func verifyCommitment(pp *setup.PublicParams, out *actions.Output) error {
	if out == nil {
		return errors.New("nil output")
	}
	op := out.Opening()
	if op == nil {
		return errors.New("missing opening")
	}
	if err := op.Validate(); err != nil {
		return errors.Wrap(err, "invalid opening")
	}
	if op.Value > pp.MaxTokenValue() {
		return errors.Errorf("value [%d] exceeds the maximum [%d]", op.Value, pp.MaxTokenValue())
	}

	return errors.Wrap(ctoken.Verify(out.Data, op), "commitment check failed")
}

// checkOwner checks that owner is an eid-commitment identity, or (when allowHTLC is true) an HTLC script
// whose sender and recipient are eid-commitment identities. A redeem has no owner.
// now is the endorser clock. The endorsers must be in sync on HTLC deadlines.
func checkOwner(owner []byte, now time.Time, allowHTLC bool) error {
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
		if err := script.Validate(now); err != nil {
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

func jsonUnmarshal(raw []byte, v any) error { return json.Unmarshal(raw, v) }
