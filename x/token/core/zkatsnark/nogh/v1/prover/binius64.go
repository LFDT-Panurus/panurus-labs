// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package prover

import (
	"crypto/sha256"

	biniusaction "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/binius64"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

func toRaw32(b []byte) [32]byte {
	var out [32]byte
	switch {
	case len(b) == 32:
		copy(out[:], b)
	case len(b) < 32:
		copy(out[32-len(b):], b)
	default:
		out = sha256.Sum256(b)
	}

	return out
}

// ProveBinius64 generates a pure-Go Binius64+1 ActionCircuit proof for the
// given transfer or issue action inputs/outputs, failing closed if any
// ZKAT-DLOG migration inputs are present.
func (p *ActionProver) ProveBinius64(
	tokenType string,
	typeRandomnessBytes []byte,
	typeCommitment []byte,
	snarkInputs []NoteWitness,
	migInputs []MigWitness,
	outputs []NoteWitness,
	publicValueDelta uint64,
	actionHash []byte,
) ([]byte, error) {
	if p == nil || p.prepared == nil {
		return nil, errors.New("action prover: prepared prover is nil")
	}
	if len(migInputs) > 0 {
		return nil, errors.New("action prover: binius64 does not support ZKAT-DLOG migration inputs")
	}
	if len(typeCommitment) != 32 {
		return nil, errors.Errorf("action prover: binius64 TypeCommitment must be 32 bytes, got %d", len(typeCommitment))
	}
	if len(actionHash) != 32 {
		return nil, errors.Errorf("action prover: binius64 ActionHash must be 32 bytes, got %d", len(actionHash))
	}

	cmIn := make([][32]byte, len(snarkInputs))
	inVals := make([]uint64, len(snarkInputs))
	inRand := make([][32]byte, len(snarkInputs))
	defer clear(inRand)
	for i, in := range snarkInputs {
		if len(in.CommitmentBytes) != 32 {
			return nil, errors.Errorf("action prover: binius64 input %d commitment must be 32 bytes, got %d", i, len(in.CommitmentBytes))
		}
		copy(cmIn[i][:], in.CommitmentBytes)
		inVals[i] = in.Value
		inRand[i] = toRaw32(in.RandomnessBytes)
	}

	cmOut := make([][32]byte, len(outputs))
	outVals := make([]uint64, len(outputs))
	outRand := make([][32]byte, len(outputs))
	defer clear(outRand)
	for j, out := range outputs {
		if len(out.CommitmentBytes) != 32 {
			return nil, errors.Errorf("action prover: binius64 output %d commitment must be 32 bytes, got %d", j, len(out.CommitmentBytes))
		}
		copy(cmOut[j][:], out.CommitmentBytes)
		outVals[j] = out.Value
		outRand[j] = toRaw32(out.RandomnessBytes)
	}

	pub := &biniusaction.PublicInputs{
		CommitmentsIn:    cmIn,
		CommitmentsOut:   cmOut,
		TypeCommitment:   toRaw32(typeCommitment),
		PublicValueDelta: publicValueDelta,
		ActionHash:       toRaw32(actionHash),
	}
	wit := &biniusaction.Witness{
		InValues:  inVals,
		InRand:    inRand,
		OutValues: outVals,
		OutRand:   outRand,
		TokenType: toRaw32(poseidon2.TokenTypeBytes(tokenType)),
		TypeRand:  toRaw32(typeRandomnessBytes),
	}
	defer wit.Wipe()

	bundle, err := p.prepared.BiniusBundle(len(snarkInputs), len(outputs))
	if err != nil {
		return nil, errors.Wrapf(err, "action prover: binius64 bundle (%d, %d) failed", len(snarkInputs), len(outputs))
	}
	proof, err := bundle.Prove(pub, wit, nil)
	if err != nil {
		return nil, errors.Wrap(err, "action prover: binius64 proof generation failed")
	}

	return proof, nil
}
