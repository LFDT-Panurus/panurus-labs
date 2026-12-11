/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package actions

import (
	"encoding/binary"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	tok "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// IssueActionInput is a legacy ledger token (fabtoken or comm) redeemed by an upgrade issuance
// (burn-and-re-issue). LedgerToken holds the serialized ledger bytes verbatim.
type IssueActionInput struct {
	// ID identifies the redeemed token.
	ID *tok.ID
	// LedgerToken holds the exact ledger bytes of the redeemed fabtoken or comm token, verbatim.
	LedgerToken []byte
	// LedgerMetadata holds the serialized opening of a redeemed comm token (empty for fabtoken).
	LedgerMetadata []byte
}

// IssueAction encodes a cfabtoken issue.
type IssueAction struct {
	// Issuer is the issuer identity.
	Issuer driver.Identity
	// Inputs are the legacy tokens redeemed by an upgrade issuance (empty for a plain issue).
	Inputs []*IssueActionInput
	// Outputs are the new tokens.
	Outputs []*Output
	// Metadata of the action.
	Metadata map[string][]byte

	cfg config
}

// SetLimits configures the resource limits enforced by Validate and Deserialize.
func (i *IssueAction) SetLimits(limits utils.ResourceLimits) { i.cfg.setLimits(limits) }

// NumInputs returns the number of redeemed legacy inputs.
func (i *IssueAction) NumInputs() int { return len(i.Inputs) }

// GetInputs returns the IDs of the redeemed legacy inputs, or nil for a plain issue.
func (i *IssueAction) GetInputs() []*tok.ID {
	if len(i.Inputs) == 0 {
		return nil
	}
	res := make([]*tok.ID, len(i.Inputs))
	for k, in := range i.Inputs {
		if in != nil {
			res[k] = in.ID
		}
	}

	return res
}

// GetSerializedInputs returns the verbatim ledger bytes of the redeemed legacy inputs, or nil for a plain issue.
func (i *IssueAction) GetSerializedInputs() ([][]byte, error) {
	if len(i.Inputs) == 0 {
		return nil, nil
	}
	res := make([][]byte, len(i.Inputs))
	for k, in := range i.Inputs {
		if in == nil || len(in.LedgerToken) == 0 {
			return nil, errors.Errorf("nil or empty issue input at index [%d]", k)
		}
		res[k] = in.LedgerToken
	}

	return res, nil
}

// GetSerialNumbers returns nil.
func (i *IssueAction) GetSerialNumbers() []string { return nil }

// NumOutputs returns the number of outputs.
func (i *IssueAction) NumOutputs() int { return len(i.Outputs) }

// GetSerializedOutputs returns the ledger bytes of the outputs.
func (i *IssueAction) GetSerializedOutputs() ([][]byte, error) {
	return serializeOutputs(i.Outputs)
}

// GetOutputs returns the outputs.
func (i *IssueAction) GetOutputs() []driver.Output {
	res := make([]driver.Output, 0, len(i.Outputs))
	for _, o := range i.Outputs {
		res = append(res, o)
	}

	return res
}

// Openings returns the openings of the outputs.
func (i *IssueAction) Openings() []*token.Opening {
	res := make([]*token.Opening, len(i.Outputs))
	for k, o := range i.Outputs {
		if o != nil {
			res[k] = o.Op
		}
	}

	return res
}

// IsAnonymous returns false.
func (i *IssueAction) IsAnonymous() bool { return false }

// GetIssuer returns the issuer.
func (i *IssueAction) GetIssuer() []byte { return i.Issuer }

// GetMetadata returns the action metadata.
func (i *IssueAction) GetMetadata() map[string][]byte { return i.Metadata }

// IsGraphHiding returns false.
func (i *IssueAction) IsGraphHiding() bool { return false }

// ExtraSigners returns nil.
func (i *IssueAction) ExtraSigners() []driver.Identity { return nil }

// Validate checks the structure of the action. It does not check commitments.
func (i *IssueAction) Validate() error {
	if i.Issuer.IsNone() {
		return errors.New("issuer is not set")
	}
	limits := i.cfg.effectiveLimits()
	if len(i.Inputs) > limits.MaxInputs {
		return errors.Wrapf(ErrTooManyInputs, "limit [%d]", limits.MaxInputs)
	}
	seen := make(map[tok.ID]struct{}, len(i.Inputs))
	for k, in := range i.Inputs {
		if in == nil {
			return errors.Errorf("invalid issue input at index [%d], empty input", k)
		}
		if in.ID == nil || len(in.ID.TxId) == 0 {
			return errors.Errorf("invalid issue input ID at index [%d]", k)
		}
		if len(in.LedgerToken) == 0 {
			return errors.Errorf("invalid issue input at index [%d], empty legacy token", k)
		}
		if len(in.LedgerToken) > MaxFieldLength {
			return errors.Errorf("invalid issue input at index [%d], legacy token too long", k)
		}
		if len(in.LedgerMetadata) > MaxFieldLength {
			return errors.Errorf("invalid issue input at index [%d], legacy metadata too long", k)
		}
		id := *in.ID
		if _, dup := seen[id]; dup {
			return errors.Errorf("duplicate issue input [%s:%d] at index [%d]", id.TxId, id.Index, k)
		}
		seen[id] = struct{}{}
	}
	if err := validateOutputs(i.Outputs, limits.MaxOutputs, false); err != nil {
		return err
	}

	return checkMetadataLimits(i.Metadata, limits.MaxMetadataEntries, limits.MaxMetadataKeyBytes, limits.MaxMetadataValueBytes)
}

// Serialize encodes the action.
func (i *IssueAction) Serialize() ([]byte, error) {
	out := appendBytes([]byte{ProtocolV1}, i.Issuer)
	out = binary.BigEndian.AppendUint32(out, uint32(len(i.Inputs))) // #nosec G115 -- bounded by limits
	for k, in := range i.Inputs {
		if in == nil || in.ID == nil || len(in.LedgerToken) == 0 {
			return nil, errors.Errorf("invalid issue input at index [%d]", k)
		}
		out = appendBytes(out, []byte(in.ID.TxId))
		out = binary.BigEndian.AppendUint64(out, in.ID.Index)
		out = appendBytes(out, in.LedgerToken)
		out = appendBytes(out, in.LedgerMetadata)
	}
	out, err := appendOutputs(out, i.Outputs)
	if err != nil {
		return nil, err
	}

	return appendMetadata(out, i.Metadata), nil
}

// Deserialize decodes the action. It rejects trailing bytes and enforces the limits.
func (i *IssueAction) Deserialize(raw []byte) error {
	r := &reader{b: raw}
	if err := r.version(); err != nil {
		return errors.Wrap(err, "failed to deserialize issue action")
	}
	limits := i.cfg.effectiveLimits()
	issuer, err := r.bytes()
	if err != nil {
		return errors.Wrap(err, "failed reading issuer")
	}
	nInputs, err := r.count(limits.MaxInputs, ErrTooManyInputs)
	if err != nil {
		return err
	}
	var inputs []*IssueActionInput
	if nInputs > 0 {
		inputs = make([]*IssueActionInput, 0, nInputs)
		for k := range nInputs {
			txID, err := r.bytes()
			if err != nil {
				return errors.Wrapf(err, "failed reading issue input [%d] tx id", k)
			}
			idx, err := r.u64()
			if err != nil {
				return errors.Wrapf(err, "failed reading issue input [%d] index", k)
			}
			ledgerTok, err := r.bytes()
			if err != nil {
				return errors.Wrapf(err, "failed reading issue input [%d] token", k)
			}
			if len(ledgerTok) == 0 {
				return errors.Errorf("empty legacy token at issue input [%d]", k)
			}
			ledgerMeta, err := r.bytes()
			if err != nil {
				return errors.Wrapf(err, "failed reading issue input [%d] metadata", k)
			}
			var md []byte
			if len(ledgerMeta) > 0 {
				md = ledgerMeta
			}
			inputs = append(inputs, &IssueActionInput{
				ID:             &tok.ID{TxId: string(txID), Index: idx},
				LedgerToken:    ledgerTok,
				LedgerMetadata: md,
			})
		}
	}
	outputs, err := r.outputs(limits.MaxOutputs)
	if err != nil {
		return err
	}
	md, err := r.metadata(limits)
	if err != nil {
		return err
	}
	if err := r.done(); err != nil {
		return err
	}
	i.Issuer = issuer
	i.Inputs = inputs
	i.Outputs = outputs
	i.Metadata = md

	return nil
}

func serializeOutputs(outputs []*Output) ([][]byte, error) {
	var res [][]byte
	for k, o := range outputs {
		if o == nil {
			return nil, errors.Errorf("nil output at index [%d]", k)
		}
		ser, err := o.Serialize()
		if err != nil {
			return nil, errors.Wrapf(err, "failed to serialize output [%d]", k)
		}
		res = append(res, ser)
	}

	return res, nil
}

func validateOutputs(outputs []*Output, max int, allowEmpty bool) error {
	if len(outputs) == 0 && !allowEmpty {
		return errors.New("no outputs in action")
	}
	if len(outputs) > max {
		return errors.Wrapf(ErrTooManyOutputs, "limit [%d]", max)
	}
	ops := make([]*token.Opening, 0, len(outputs))
	for k, o := range outputs {
		if o == nil {
			return errors.Errorf("invalid output at index [%d], empty output", k)
		}
		if err := o.Validate(false); err != nil {
			return errors.Wrapf(err, "invalid output at index [%d]", k)
		}
		if o.Op.Value == 0 {
			return errors.Errorf("invalid output at index [%d], zero value", k)
		}
		ops = append(ops, o.Op)
	}

	return checkSameType(ops)
}

func appendOutputs(out []byte, outputs []*Output) ([]byte, error) {
	out = binary.BigEndian.AppendUint32(out, uint32(len(outputs))) // #nosec G115 -- checked by Validate/limits
	for k, o := range outputs {
		if o == nil {
			return nil, errors.Errorf("nil output at index [%d]", k)
		}
		raw, err := o.serialize()
		if err != nil {
			return nil, errors.Wrapf(err, "failed to serialize output [%d]", k)
		}
		out = append(out, raw...)
	}

	return out, nil
}

func (r *reader) outputs(max int) ([]*Output, error) {
	n, err := r.count(max, ErrTooManyOutputs)
	if err != nil {
		return nil, err
	}
	res := make([]*Output, 0, n)
	for k := range n {
		o, err := r.output()
		if err != nil {
			return nil, errors.Wrapf(err, "failed reading output [%d]", k)
		}
		res = append(res, o)
	}

	return res, nil
}
