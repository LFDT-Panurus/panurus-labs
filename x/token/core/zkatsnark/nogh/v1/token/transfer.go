/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	putils "github.com/LFDT-Panurus/panurus/token/services/utils"

	snarkactions "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/protos-go/v1/actions"
	"github.com/LFDT-Panurus/panurus/token/driver"
	protosv1 "github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/proto"
	"google.golang.org/protobuf/encoding/protowire"
)

// SpendDescription is the public wire-format record for one token being
// consumed as an input. The commitment being spent, its value commitment,
// and its type commitment are all public; the value, token type, randomness,
// type randomness, and value-commitment randomness that open them are not.
type SpendDescription struct {
	CommitmentIn []byte // 32 bytes: Poseidon2 note commitment
	// UpgradeRandomness is set only when the spent ledger token is a legacy
	// fabtoken output upgraded in place: the token is spent as the note
	// {value, type, UpgradeRandomness} built from its cleartext content, and the
	// validator recomputes CommitmentIn from the ledger token with it.
	UpgradeRandomness []byte `json:"UpgradeRandomness,omitempty"`
	// Migration is set only when the spent ledger token is a legacy ZKAT-DLOG
	// output upgraded in place: it proves that the ledger token's Pedersen
	// commitment opens to TransferAction.TokenType and to the migration value
	// hash. When Migration is set, the regular spend fields are empty.
	Migration *MigrationDescription `json:"Migration,omitempty"`
}

// toProto converts the SpendDescription to its protobuf representation.
func (s *SpendDescription) toProto() *snarkactions.SpendDescription {
	var migration *snarkactions.MigrationDescription
	if s.Migration != nil {
		migration = &snarkactions.MigrationDescription{
			ValueHashIn:    s.Migration.ValueHashIn,
			MigrationProof: s.Migration.MigrationProof,
		}
	}

	return &snarkactions.SpendDescription{
		CommitmentIn:      s.CommitmentIn,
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
			ValueHashIn:    pb.Migration.ValueHashIn,
			MigrationProof: pb.Migration.MigrationProof,
		}
	}

	return SpendDescription{
		CommitmentIn:      pb.CommitmentIn,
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
	TypeCommitment []byte       // 32 bytes (64 bytes for pedersen): H(TokenType, TypeRandomness), shared across all inputs/outputs
	InputIDs       []*token2.ID `json:"InputIDs,omitempty"`    // ledger token IDs of spent tokens; populated by TransferService
	InputTokens    [][]byte     `json:"InputTokens,omitempty"` // serialized OutputDescriptions of spent tokens
	Inputs         []SpendDescription
	Outputs        []OutputDescription
	BalanceProof   *BalanceProof
	Issuer         []byte `json:"Issuer,omitempty"` // issuer identity for redeem actions
	limits         *putils.ResourceLimits
	Metadata       map[string][]byte `json:"Metadata,omitempty"` // action metadata, set from the transfer options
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
// It validates all required fields: TypeCommitment, BalanceProof,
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
	if !isValidCommitmentLen(len(a.TypeCommitment)) {
		return errors.Errorf("transfer action: TypeCommitment must be %d or %d bytes, got %d", fieldElementLen, pedersenLen, len(a.TypeCommitment))
	}
	if err := a.BalanceProof.Validate(); err != nil {
		return errors.Wrap(err, "transfer action")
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
	if len(a.InputIDs) > 1 {
		seen := make(map[token2.ID]struct{}, len(a.InputIDs))
		for i, id := range a.InputIDs {
			if id == nil {
				continue
			}
			if _, dup := seen[*id]; dup {
				return errors.Errorf("transfer action: duplicate input ID [%s] at index %d", id, i)
			}
			seen[*id] = struct{}{}
		}
	}
	for j := range a.Outputs {
		if err := a.Outputs[j].Validate(); err != nil {
			return errors.Wrapf(err, "transfer action: output %d", j)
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
		TypeCommitment: a.TypeCommitment,
		InputIds:       inputIDs,
		InputTokens:    a.InputTokens,
		Inputs:         inputs,
		Outputs:        outputs,
		BalanceProof:   a.BalanceProof.toProto(),
		Issuer:         a.Issuer,
		Metadata:       a.Metadata,
		TokenType:      a.TokenType,
		TypeRandomness: a.TypeRandomness,
	})
}

// Deserialize populates the action from bytes produced by Serialize.
func (a *TransferAction) Deserialize(raw []byte) error {
	return a.deserialize(raw, false)
}

// DeserializeZeroCopy populates the action from bytes produced by Serialize,
// aliasing BalanceProof.Proof directly into raw to avoid copying the large
// ZK proof buffer on the read-only validation hot path. The caller must not
// mutate raw while the returned TransferAction is in use.
func (a *TransferAction) DeserializeZeroCopy(raw []byte) error {
	return a.deserialize(raw, true)
}

func (a *TransferAction) deserialize(raw []byte, zeroCopy bool) error {
	var zeroCopyProof []byte
	unmarshalBuf := raw
	if zeroCopy && len(raw) > 4096 {
		if stripped, proof, ok := splitTransferBalanceProof(raw); ok {
			unmarshalBuf = stripped
			zeroCopyProof = proof
		}
	}

	pb := &snarkactions.TransferAction{}
	if err := proto.Unmarshal(unmarshalBuf, pb); err != nil {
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
	if zeroCopyProof != nil {
		a.BalanceProof = &BalanceProof{Proof: zeroCopyProof}
	} else {
		a.BalanceProof = balanceProofFromProto(pb.BalanceProof)
	}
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

// splitTransferBalanceProof strips top-level field 6 (BalanceProof) from a
// serialized TransferAction protobuf, returning the remaining wire bytes and
// a zero-copy slice into raw for BalanceProof.BalanceProof (field 1). Returns
// ok=false on any malformed wire data or unexpected sub-field so the caller
// falls back to standard proto.Unmarshal for exact error reporting.
func splitTransferBalanceProof(raw []byte) (stripped, proof []byte, ok bool) {
	const (
		fieldBalanceProof = 6
		fieldProofBytes   = 1
	)
	var stackBuf [2048]byte
	stripped = stackBuf[:0]
	var found bool
	rem := raw
	for len(rem) > 0 {
		num, typ, n := protowire.ConsumeTag(rem)
		if n < 0 {
			return nil, nil, false
		}
		if num == fieldBalanceProof && typ == protowire.BytesType {
			sub, m := protowire.ConsumeBytes(rem[n:])
			if m < 0 {
				return nil, nil, false
			}
			// Parse BalanceProof sub-message: must contain only field 1 (bytes).
			srem := sub
			for len(srem) > 0 {
				snum, styp, sn := protowire.ConsumeTag(srem)
				if sn < 0 || snum != fieldProofBytes || styp != protowire.BytesType {
					return nil, nil, false
				}
				p, sm := protowire.ConsumeBytes(srem[sn:])
				if sm < 0 {
					return nil, nil, false
				}
				proof = p[:len(p):len(p)]
				found = true
				srem = srem[sn+sm:]
			}
			rem = rem[n+m:]

			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, rem[n:])
		if m < 0 {
			return nil, nil, false
		}
		stripped = append(stripped, rem[:n+m]...)
		rem = rem[n+m:]
	}
	if !found {
		return nil, nil, false
	}

	return stripped, proof, true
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
