/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	"bytes"

	putils "github.com/LFDT-Panurus/panurus/token/services/utils"

	snarkactions "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/protos-go/v1/actions"
	"github.com/LFDT-Panurus/panurus/token/driver"
	protosv1 "github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/proto"
)

// SpendDescription is the public wire-format record for one token being
// consumed as an input. The commitment being spent, its value commitment,
// and its type commitment are all public; the value, token type, randomness,
// type randomness, and value-commitment randomness that open them are not.
type SpendDescription struct {
	CommitmentIn   []byte // 32 bytes
	ValueCommitInX []byte // 32 bytes
	ValueCommitInY []byte // 32 bytes
	TypeCommitment []byte // 32 bytes: MiMC(TokenType, TypeRandomness)
	SpendProof     []byte // 292 bytes: Groth16 proof for SpendCircuit
	// UpgradeRandomness is set only when the spent ledger token is a legacy
	// fabtoken output upgraded in place: the token is spent as the note
	// {value, type, UpgradeRandomness} built from its cleartext content, and the
	// validator recomputes CommitmentIn from the ledger token with it.
	UpgradeRandomness []byte `json:"UpgradeRandomness,omitempty"`
	// Migration is set only when the spent ledger token is a legacy ZKAT-DLOG
	// output upgraded in place: it proves that the ledger token's Pedersen
	// commitment opens to TransferAction.TokenType and to the migration value
	// commitment. When Migration is set, the regular spend fields are empty.
	Migration *MigrationDescription `json:"Migration,omitempty"`
}

// toProto converts the SpendDescription to its protobuf representation.
func (s *SpendDescription) toProto() *snarkactions.SpendDescription {
	var migration *snarkactions.MigrationDescription
	if s.Migration != nil {
		migration = &snarkactions.MigrationDescription{
			ValueCommitInX: s.Migration.ValueCommitInX,
			ValueCommitInY: s.Migration.ValueCommitInY,
			MigrationProof: s.Migration.MigrationProof,
		}
	}

	return &snarkactions.SpendDescription{
		CommitmentIn:      s.CommitmentIn,
		ValueCommitInX:    s.ValueCommitInX,
		ValueCommitInY:    s.ValueCommitInY,
		TypeCommitment:    s.TypeCommitment,
		SpendProof:        s.SpendProof,
		UpgradeRandomness: s.UpgradeRandomness,
		Migration:         migration,
	}
}

// spendDescriptionFromProto creates a SpendDescription from its protobuf representation.
func spendDescriptionFromProto(pb *snarkactions.SpendDescription) SpendDescription {
	if pb == nil {
		return SpendDescription{}
	}
	var migration *MigrationDescription
	if pb.Migration != nil {
		migration = &MigrationDescription{
			ValueCommitInX: pb.Migration.ValueCommitInX,
			ValueCommitInY: pb.Migration.ValueCommitInY,
			MigrationProof: pb.Migration.MigrationProof,
		}
	}

	return SpendDescription{
		CommitmentIn:      pb.CommitmentIn,
		ValueCommitInX:    pb.ValueCommitInX,
		ValueCommitInY:    pb.ValueCommitInY,
		TypeCommitment:    pb.TypeCommitment,
		SpendProof:        pb.SpendProof,
		UpgradeRandomness: pb.UpgradeRandomness,
		Migration:         migration,
	}
}

// TransferAction represents consuming one or more existing tokens and
// creating one or more new tokens, with value conserved across the two
// sets.
//
// It implements the driver.TransferAction interface so that the common
// validator infrastructure can be used.
type TransferAction struct {
	TypeCommitment   []byte       // 32 bytes: MiMC(TokenType, TypeRandomness), shared across all inputs/outputs
	InputIDs         []*token2.ID `json:"InputIDs,omitempty"`    // ledger token IDs of spent tokens; populated by TransferService
	InputTokens      [][]byte     `json:"InputTokens,omitempty"` // serialized OutputDescriptions of spent tokens
	Inputs           []SpendDescription
	Outputs          []OutputDescription
	BindingSignature []byte // 96 bytes: R.X || R.Y || S
	Issuer           []byte `json:"Issuer,omitempty"` // issuer identity for redeem actions
	limits           *putils.ResourceLimits
	Metadata         map[string][]byte `json:"Metadata,omitempty"` // action metadata, set from the transfer options
	// TokenType is the cleartext token type; set if and only if at least one
	// input spends a legacy ZKAT-DLOG output in place (Migration != nil).
	TokenType string `json:"TokenType,omitempty"`
	// TypeRandomness opens TypeCommitment to TokenType; set if and only if
	// at least one input spends a legacy ZKAT-DLOG output in place, 32 bytes.
	TypeRandomness []byte `json:"TypeRandomness,omitempty"`
}

// HasDLogSpends reports whether any input of the transfer action is an in-place
// ZKAT-DLOG migration spend.
func (a *TransferAction) HasDLogSpends() bool {
	for i := range a.Inputs {
		if a.Inputs[i].Migration != nil {
			return true
		}
	}

	return false
}

// ── driver.Action ──────────────────────────────────────────────────────────────

// SetLimits configures the resource limits enforced by Validate and Deserialize.
func (a *TransferAction) SetLimits(limits putils.ResourceLimits) {
	a.limits = &limits
}

// Validate performs a basic structural self-check on the action.
// It validates all required fields: TypeCommitment, BindingSignature,
// per-input SpendDescription fields, per-output OutputDescription fields,
// InputIDs/Inputs length consistency, InputTokens/Inputs length consistency,
// type commitment homogeneity across all inputs and outputs, and the
// configured resource limits.
func (a *TransferAction) Validate() error {
	if len(a.Inputs) == 0 && len(a.Outputs) == 0 {
		return errors.New("transfer action has no inputs and no outputs")
	}
	if err := a.checkLimits(); err != nil {
		return err
	}
	if len(a.TypeCommitment) != fieldElementLen {
		return errors.Errorf("transfer action: TypeCommitment must be %d bytes, got %d", fieldElementLen, len(a.TypeCommitment))
	}
	if len(a.BindingSignature) != signatureLen {
		return errors.Errorf("transfer action: BindingSignature must be %d bytes, got %d", signatureLen, len(a.BindingSignature))
	}
	if len(a.InputIDs) != len(a.Inputs) {
		return errors.Errorf("transfer action: %d InputIDs for %d inputs", len(a.InputIDs), len(a.Inputs))
	}
	if len(a.InputTokens) != len(a.Inputs) {
		return errors.Errorf("transfer action: %d InputTokens for %d inputs", len(a.InputTokens), len(a.Inputs))
	}
	var hasDLog bool
	for i := range a.Inputs {
		if err := a.Inputs[i].Validate(); err != nil {
			return errors.Wrapf(err, "transfer action: input %d", i)
		}
		if a.Inputs[i].Migration != nil {
			hasDLog = true
		} else if !bytes.Equal(a.Inputs[i].TypeCommitment, a.TypeCommitment) {
			return errors.Errorf("transfer action: input %d TypeCommitment does not match action TypeCommitment", i)
		}
	}
	if hasDLog {
		if len(a.TokenType) == 0 {
			return errors.New("transfer action: ZKAT-DLOG in-place transfer must reveal TokenType")
		}
		if len(a.TypeRandomness) != fieldElementLen {
			return errors.Errorf("transfer action: TypeRandomness must be %d bytes, got %d", fieldElementLen, len(a.TypeRandomness))
		}
	} else {
		if len(a.TokenType) != 0 {
			return errors.New("transfer action: TokenType must be empty without ZKAT-DLOG migration inputs")
		}
		if len(a.TypeRandomness) != 0 {
			return errors.New("transfer action: TypeRandomness must be empty without ZKAT-DLOG migration inputs")
		}
	}
	for j := range a.Outputs {
		if err := a.Outputs[j].Validate(); err != nil {
			return errors.Wrapf(err, "transfer action: output %d", j)
		}
		if !bytes.Equal(a.Outputs[j].TypeCommitment, a.TypeCommitment) {
			return errors.Errorf("transfer action: output %d TypeCommitment does not match action TypeCommitment", j)
		}
	}

	return nil
}

// ── driver.ActionWithInputs ────────────────────────────────────────────────────

// NumInputs returns the number of inputs in the action.
func (a *TransferAction) NumInputs() int {
	return len(a.Inputs)
}

// GetInputs returns the ledger token IDs of the tokens being spent.
func (a *TransferAction) GetInputs() []*token2.ID {
	return a.InputIDs
}

// GetSerializedInputs returns the serialized inputs of the action.
// It returns the InputTokens (serialized OutputDescriptions) that were
// populated by TransferService. If InputTokens is empty and no Inputs
// exist, it returns (nil, nil). If Inputs exist but InputTokens was
// never populated, it returns an error, falling back to serializing
// SpendDescriptions would produce OutputSN keys that can never match
// the on-ledger token keys.
func (a *TransferAction) GetSerializedInputs() ([][]byte, error) {
	if len(a.InputTokens) > 0 {
		return a.InputTokens, nil
	}
	if len(a.Inputs) == 0 {
		return nil, nil
	}

	return nil, errors.New("InputTokens not populated: cannot derive serialized inputs from SpendDescriptions alone")
}

// GetSerialNumbers returns nil, zkatsnark does not use serial numbers.
func (a *TransferAction) GetSerialNumbers() []string {
	return nil
}

// IsGraphHiding returns false, zkatsnark does not support graph hiding yet.
func (a *TransferAction) IsGraphHiding() bool {
	return false
}

// GetMetadata returns the metadata of the action.
func (a *TransferAction) GetMetadata() map[string][]byte {
	return a.Metadata
}

// ExtraSigners returns nil, zkatsnark does not require extra signers.
func (a *TransferAction) ExtraSigners() []driver.Identity {
	return nil
}

// ── driver.TransferAction ──────────────────────────────────────────────────────

// Serialize converts the action to bytes using protobuf encoding.
func (a *TransferAction) Serialize() ([]byte, error) {
	inputs := make([]*snarkactions.SpendDescription, len(a.Inputs))
	for i := range a.Inputs {
		inputs[i] = a.Inputs[i].toProto()
	}

	outputs := make([]*snarkactions.OutputDescription, len(a.Outputs))
	for i := range a.Outputs {
		outputs[i] = a.Outputs[i].toProto()
	}

	inputIDs := make([]*protosv1.TokenID, len(a.InputIDs))
	for i, id := range a.InputIDs {
		if id != nil {
			inputIDs[i] = &protosv1.TokenID{
				TxId:  id.TxId,
				Index: id.Index,
			}
		}
	}

	return proto.Marshal(&snarkactions.TransferAction{
		TypeCommitment:   a.TypeCommitment,
		InputIds:         inputIDs,
		InputTokens:      a.InputTokens,
		Inputs:           inputs,
		Outputs:          outputs,
		BindingSignature: a.BindingSignature,
		Issuer:           a.Issuer,
		Metadata:         a.Metadata,
		TokenType:        a.TokenType,
		TypeRandomness:   a.TypeRandomness,
	})
}

// Deserialize populates the action from bytes produced by Serialize.
func (a *TransferAction) Deserialize(raw []byte) error {
	pb := &snarkactions.TransferAction{}
	if err := proto.Unmarshal(raw, pb); err != nil {
		return errors.Wrap(err, "failed to deserialize transfer action")
	}

	limits := effectiveLimits(a.limits)
	if err := checkCountLimits(len(pb.Inputs), len(pb.Outputs), limits); err != nil {
		return err
	}
	if len(pb.InputIds) > limits.MaxInputs {
		return errors.Wrapf(ErrTooManyInputs, "transfer action has %d input IDs, max is %d", len(pb.InputIds), limits.MaxInputs)
	}
	if len(pb.InputTokens) > limits.MaxInputs {
		return errors.Wrapf(ErrTooManyInputs, "transfer action has %d input tokens, max is %d", len(pb.InputTokens), limits.MaxInputs)
	}
	if err := checkMetadataLimits(pb.Metadata, limits); err != nil {
		return err
	}

	a.TypeCommitment = pb.TypeCommitment
	a.BindingSignature = pb.BindingSignature
	a.Issuer = pb.Issuer
	a.Metadata = pb.Metadata
	a.InputTokens = pb.InputTokens
	a.TokenType = pb.TokenType
	a.TypeRandomness = pb.TypeRandomness

	a.InputIDs = make([]*token2.ID, len(pb.InputIds))
	for i, id := range pb.InputIds {
		if id != nil {
			a.InputIDs[i] = &token2.ID{
				TxId:  id.TxId,
				Index: id.Index,
			}
		}
	}

	a.Inputs = make([]SpendDescription, len(pb.Inputs))
	for i, in := range pb.Inputs {
		a.Inputs[i] = spendDescriptionFromProto(in)
	}

	a.Outputs = make([]OutputDescription, len(pb.Outputs))
	for i, out := range pb.Outputs {
		a.Outputs[i] = outputDescriptionFromProto(out)
	}

	return nil
}

// checkLimits enforces the configured resource limits on the action.
func (a *TransferAction) checkLimits() error {
	limits := effectiveLimits(a.limits)
	if err := checkCountLimits(len(a.Inputs), len(a.Outputs), limits); err != nil {
		return err
	}
	if len(a.InputIDs) > limits.MaxInputs {
		return errors.Wrapf(ErrTooManyInputs, "transfer action has %d input IDs, max is %d", len(a.InputIDs), limits.MaxInputs)
	}
	if len(a.InputTokens) > limits.MaxInputs {
		return errors.Wrapf(ErrTooManyInputs, "transfer action has %d input tokens, max is %d", len(a.InputTokens), limits.MaxInputs)
	}

	return checkMetadataLimits(a.Metadata, limits)
}

// NumOutputs returns the number of outputs.
func (a *TransferAction) NumOutputs() int {
	return len(a.Outputs)
}

// GetSerializedOutputs returns each output serialized as protobuf.
func (a *TransferAction) GetSerializedOutputs() ([][]byte, error) {
	res := make([][]byte, len(a.Outputs))
	for i := range a.Outputs {
		raw, err := a.Outputs[i].Serialize()
		if err != nil {
			return nil, errors.Wrapf(err, "failed to serialize output %d", i)
		}

		res[i] = raw
	}

	return res, nil
}

// GetOutputs returns the outputs as driver.Output interfaces.
func (a *TransferAction) GetOutputs() []driver.Output {
	res := make([]driver.Output, len(a.Outputs))
	for i := range a.Outputs {
		res[i] = &a.Outputs[i]
	}

	return res
}

// IsRedeemAt checks if the output at the given index is a redeem output.
func (a *TransferAction) IsRedeemAt(index int) bool {
	if index < 0 || index >= len(a.Outputs) {
		return false
	}

	return a.Outputs[index].IsRedeem()
}

// SerializeOutputAt serializes the output at the given index.
func (a *TransferAction) SerializeOutputAt(index int) ([]byte, error) {
	if index < 0 || index >= len(a.Outputs) {
		return nil, errors.Errorf("SerializeOutputAt: index [%d] out of bounds (len=%d)", index, len(a.Outputs))
	}

	return a.Outputs[index].Serialize()
}

// GetIssuer returns the issuer identity for redeem actions, or nil for
// regular transfers.
func (a *TransferAction) GetIssuer() driver.Identity {
	if len(a.Issuer) == 0 {
		return nil
	}

	return a.Issuer
}
