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

// IssueAction encodes a cfabtoken issue.
type IssueAction struct {
	// Issuer is the issuer identity.
	Issuer driver.Identity
	// Outputs are the new tokens.
	Outputs []*Output
	// Metadata of the action.
	Metadata map[string][]byte

	cfg config
}

// SetLimits configures the resource limits enforced by Validate and Deserialize.
func (i *IssueAction) SetLimits(limits utils.ResourceLimits) { i.cfg.setLimits(limits) }

// SetCurve sets the curve used to deserialize openings. The default is BN254.
func (i *IssueAction) SetCurve(id math.CurveID) { i.cfg.setCurve(id) }

// NumInputs returns 0.
func (i *IssueAction) NumInputs() int { return 0 }

// GetInputs returns nil.
func (i *IssueAction) GetInputs() []*tok.ID { return nil }

// GetSerializedInputs returns nil.
func (i *IssueAction) GetSerializedInputs() ([][]byte, error) { return nil, nil }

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
	if err := validateOutputs(i.Outputs, limits.MaxOutputs, false); err != nil {
		return err
	}

	return checkMetadataLimits(i.Metadata, limits.MaxMetadataEntries, limits.MaxMetadataKeyBytes, limits.MaxMetadataValueBytes)
}

// Serialize encodes the action.
func (i *IssueAction) Serialize() ([]byte, error) {
	out := appendBytes([]byte{ProtocolV1}, i.Issuer)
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
	outputs, err := r.outputs(limits.MaxOutputs, i.cfg.effectiveCurve())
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

func (r *reader) outputs(max int, curve math.CurveID) ([]*Output, error) {
	n, err := r.count(max, ErrTooManyOutputs)
	if err != nil {
		return nil, err
	}
	res := make([]*Output, 0, n)
	for k := range n {
		o, err := r.output(curve)
		if err != nil {
			return nil, errors.Wrapf(err, "failed reading output [%d]", k)
		}
		res = append(res, o)
	}

	return res, nil
}
