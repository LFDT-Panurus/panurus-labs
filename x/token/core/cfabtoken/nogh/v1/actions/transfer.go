/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package actions

import (
	"encoding/binary"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	tok "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// TransferActionInput is a spent token: its ID and its ledger form with the opening.
type TransferActionInput struct {
	// ID identifies the token.
	ID *tok.ID
	// Input is the spent output: ledger owner and commitment, plus the opening.
	Input *Output
}

// Opening returns the opening of the spent token, or nil.
func (a *TransferActionInput) Opening() *token.Opening {
	if a == nil || a.Input == nil {
		return nil
	}

	return a.Input.Op
}

// TransferAction encodes a cfabtoken transfer.
type TransferAction struct {
	// Inputs are the spent tokens.
	Inputs []*TransferActionInput
	// Outputs are the created tokens.
	Outputs []*Output
	// Metadata of the action.
	Metadata map[string][]byte
	// Issuer is the issuer that signs a redeem.
	Issuer driver.Identity

	cfg config
}

// SetLimits configures the resource limits enforced by Validate and Deserialize.
func (t *TransferAction) SetLimits(limits utils.ResourceLimits) { t.cfg.setLimits(limits) }

// SetCurve sets the curve used to deserialize openings. The default is BN254.
func (t *TransferAction) SetCurve(id math.CurveID) { t.cfg.setCurve(id) }

// NumInputs returns the number of inputs.
func (t *TransferAction) NumInputs() int { return len(t.Inputs) }

// NumOutputs returns the number of outputs.
func (t *TransferAction) NumOutputs() int { return len(t.Outputs) }

// GetSerializedOutputs returns the ledger bytes of the outputs.
func (t *TransferAction) GetSerializedOutputs() ([][]byte, error) {
	return serializeOutputs(t.Outputs)
}

// GetOutputs returns the outputs.
func (t *TransferAction) GetOutputs() []driver.Output {
	res := make([]driver.Output, 0, len(t.Outputs))
	for _, o := range t.Outputs {
		res = append(res, o)
	}

	return res
}

// IsRedeemAt returns true if the output at index is a redeem. It returns false if out of range or nil.
func (t *TransferAction) IsRedeemAt(index int) bool {
	if index < 0 || index >= len(t.Outputs) || t.Outputs[index] == nil {
		return false
	}

	return t.Outputs[index].IsRedeem()
}

// IsRedeem returns true if any output is a redeem.
func (t *TransferAction) IsRedeem() bool {
	for _, o := range t.Outputs {
		if o != nil && o.IsRedeem() {
			return true
		}
	}

	return false
}

// IsGraphHiding returns false.
func (t *TransferAction) IsGraphHiding() bool { return false }

// SerializeOutputAt returns the ledger bytes of the output at index.
func (t *TransferAction) SerializeOutputAt(index int) ([]byte, error) {
	if index < 0 || index >= len(t.Outputs) {
		return nil, errors.New("failed to serialize output in transfer action: it does not exist")
	}
	if t.Outputs[index] == nil {
		return nil, errors.Errorf("failed to serialize output in transfer action: nil output at index [%d]", index)
	}

	return t.Outputs[index].Serialize()
}

// GetInputs returns the IDs of the inputs. A nil input yields a nil ID.
func (t *TransferAction) GetInputs() []*tok.ID {
	res := make([]*tok.ID, len(t.Inputs))
	for i, in := range t.Inputs {
		if in != nil {
			res[i] = in.ID
		}
	}

	return res
}

// GetSerializedInputs returns the ledger bytes of the inputs. A nil input yields nil bytes.
func (t *TransferAction) GetSerializedInputs() ([][]byte, error) {
	var res [][]byte
	for k, in := range t.Inputs {
		if in == nil {
			res = append(res, nil)

			continue
		}
		if in.Input == nil {
			return nil, errors.Errorf("nil input token at index [%d]", k)
		}
		r, err := in.Input.Serialize()
		if err != nil {
			return nil, errors.Wrapf(err, "failed to serialize input [%d]", k)
		}
		res = append(res, r)
	}

	return res, nil
}

// InputOpenings returns the openings of the inputs.
func (t *TransferAction) InputOpenings() []*token.Opening {
	res := make([]*token.Opening, len(t.Inputs))
	for k, in := range t.Inputs {
		res[k] = in.Opening()
	}

	return res
}

// OutputOpenings returns the openings of the outputs.
func (t *TransferAction) OutputOpenings() []*token.Opening {
	res := make([]*token.Opening, len(t.Outputs))
	for k, o := range t.Outputs {
		if o != nil {
			res[k] = o.Op
		}
	}

	return res
}

// GetSerialNumbers returns nil.
func (t *TransferAction) GetSerialNumbers() []string { return nil }

// GetMetadata returns the action metadata.
func (t *TransferAction) GetMetadata() map[string][]byte { return t.Metadata }

// GetIssuer returns the issuer that signs a redeem.
func (t *TransferAction) GetIssuer() driver.Identity { return t.Issuer }

// ExtraSigners returns nil.
func (t *TransferAction) ExtraSigners() []driver.Identity { return nil }

// Validate checks the structure of the action. It does not check commitments or balance.
func (t *TransferAction) Validate() error {
	if len(t.Inputs) == 0 {
		return errors.New("invalid number of token inputs, expected at least 1")
	}
	limits := t.cfg.effectiveLimits()
	if len(t.Inputs) > limits.MaxInputs {
		return errors.Wrapf(ErrTooManyInputs, "limit [%d]", limits.MaxInputs)
	}
	ops := make([]*token.Opening, 0, len(t.Inputs)+len(t.Outputs))
	seen := make(map[tok.ID]struct{}, len(t.Inputs))
	for i, in := range t.Inputs {
		if err := validateTransferInput(i, in); err != nil {
			return err
		}
		id := *in.ID
		if _, dup := seen[id]; dup {
			return errors.Errorf("duplicate input [%s:%d] at index [%d]", id.TxId, id.Index, i)
		}
		seen[id] = struct{}{}
		ops = append(ops, in.Input.Op)
	}
	if err := validateOutputs(t.Outputs, limits.MaxOutputs, false); err != nil {
		return err
	}
	for _, o := range t.Outputs {
		ops = append(ops, o.Op)
	}
	if err := checkSameType(ops); err != nil {
		return err
	}

	return checkMetadataLimits(t.Metadata, limits.MaxMetadataEntries, limits.MaxMetadataKeyBytes, limits.MaxMetadataValueBytes)
}

func validateTransferInput(i int, in *TransferActionInput) error {
	if in == nil {
		return errors.Errorf("invalid input at index [%d], empty input", i)
	}
	if in.ID == nil {
		return errors.Errorf("invalid input's ID at index [%d], it is empty", i)
	}
	if len(in.ID.TxId) == 0 {
		return errors.Errorf("invalid input's ID at index [%d], tx id is empty", i)
	}
	if in.Input == nil {
		return errors.Errorf("invalid input's token at index [%d], empty token", i)
	}
	if err := in.Input.Validate(true); err != nil {
		return errors.Wrapf(err, "invalid input token at index [%d]", i)
	}

	return nil
}

// Serialize encodes the action.
func (t *TransferAction) Serialize() ([]byte, error) {
	out := []byte{ProtocolV1}
	out = binary.BigEndian.AppendUint32(out, uint32(len(t.Inputs))) // #nosec G115 -- bounded by limits
	for k, in := range t.Inputs {
		if in == nil || in.ID == nil || in.Input == nil {
			return nil, errors.Errorf("invalid input at index [%d]", k)
		}
		raw, err := in.Input.serialize()
		if err != nil {
			return nil, errors.Wrapf(err, "failed to serialize input [%d]", k)
		}
		out = appendBytes(out, []byte(in.ID.TxId))
		out = binary.BigEndian.AppendUint64(out, in.ID.Index)
		out = append(out, raw...)
	}
	out, err := appendOutputs(out, t.Outputs)
	if err != nil {
		return nil, err
	}
	out = appendBytes(out, t.Issuer)

	return appendMetadata(out, t.Metadata), nil
}

// Deserialize decodes the action. It rejects trailing bytes and enforces the limits.
func (t *TransferAction) Deserialize(raw []byte) error {
	r := &reader{b: raw}
	if err := r.version(); err != nil {
		return errors.Wrap(err, "failed to deserialize transfer action")
	}
	limits := t.cfg.effectiveLimits()
	curve := t.cfg.effectiveCurve()
	n, err := r.count(limits.MaxInputs, ErrTooManyInputs)
	if err != nil {
		return err
	}
	inputs := make([]*TransferActionInput, 0, n)
	for k := range n {
		txID, err := r.bytes()
		if err != nil {
			return errors.Wrapf(err, "failed reading input [%d] tx id", k)
		}
		idx, err := r.u64()
		if err != nil {
			return errors.Wrapf(err, "failed reading input [%d] index", k)
		}
		o, err := r.output(curve)
		if err != nil {
			return errors.Wrapf(err, "failed reading input [%d]", k)
		}
		inputs = append(inputs, &TransferActionInput{ID: &tok.ID{TxId: string(txID), Index: idx}, Input: o})
	}
	outputs, err := r.outputs(limits.MaxOutputs, curve)
	if err != nil {
		return err
	}
	issuer, err := r.bytes()
	if err != nil {
		return errors.Wrap(err, "failed reading issuer")
	}
	md, err := r.metadata(limits)
	if err != nil {
		return err
	}
	if err := r.done(); err != nil {
		return err
	}
	t.Inputs = inputs
	t.Outputs = outputs
	t.Issuer = nil
	if len(issuer) > 0 {
		t.Issuer = issuer
	}
	t.Metadata = md

	return nil
}
