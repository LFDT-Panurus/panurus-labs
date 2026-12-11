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
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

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
