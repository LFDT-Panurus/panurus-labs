/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"context"

	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
)

// DLogUpgradeInput is a ZKAT-DLOG output redeemed by an upgrade issuance.
type DLogUpgradeInput struct {
	// ID is the ledger identifier of the redeemed token.
	ID token2.ID
	// Token is the serialized ZKAT-DLOG output, exactly as stored on the ledger.
	Token []byte
	// Opening is the opening of Token's commitment (see token.OpenDLogOutput).
	Opening *snarktoken.DLogOpening
}

// BuildDLogUpgradeIssueAction builds an upgrade issuance redeeming the passed
// ZKAT-DLOG outputs and minting outputs of the same type and total value.
//
// Each ZKAT-DLOG input gets a MigrationCircuit proof, and a single monolithic
// ActionCircuit(0, len(inputs), len(outputs)) proof binds all migration value
// hashes, all newly minted outputs, type homogeneity, and value conservation
// under ActionTypeIssueMigration. All proofs run concurrently.
func (o *Orchestrator) BuildDLogUpgradeIssueAction(
	_ context.Context,
	issuer []byte,
	inputs []DLogUpgradeInput,
	outputs []OutputRequest,
	tokenType string,
	publicParams *pp.PublicParams,
	metadata map[string][]byte,
) (*snarktoken.IssueAction, []*snarktoken.Note, error) {
	if len(inputs) == 0 {
		return nil, nil, errors.New("orchestrator: ZKAT-DLOG upgrade issue action requires at least one input")
	}
	if len(outputs) == 0 {
		return nil, nil, errors.New("orchestrator: issue action requires at least one output")
	}
	if o.migrationProver == nil {
		return nil, nil, errors.New("orchestrator: migration prover not configured, call SetMigrationProver")
	}
	for i, in := range inputs {
		if in.Opening == nil {
			return nil, nil, errors.Errorf("orchestrator: input %d has no opening", i)
		}
		if string(in.Opening.Type) != tokenType {
			return nil, nil, errors.Errorf("orchestrator: input %d has type [%s], expected [%s]", i, in.Opening.Type, tokenType)
		}
	}
	for j, out := range outputs {
		if out.TokenType != tokenType {
			return nil, nil, errors.Errorf("orchestrator: output %d has type [%s], expected [%s]", j, out.TokenType, tokenType)
		}
	}

	cc, err := newCurveCtx(publicParams.Curve, publicParams.CommitmentScheme)
	if err != nil {
		return nil, nil, errors.Wrap(err, "orchestrator: curve context failed")
	}
	typeRandomness, err := cc.randomFieldElement()
	if err != nil {
		return nil, nil, errors.Wrap(err, "orchestrator: type randomness generation failed")
	}
	typeCommitment, err := snarktoken.ComputeTypeCommitment(tokenType, typeRandomness, publicParams.Curve, publicParams.CommitmentScheme)
	if err != nil {
		return nil, nil, errors.Wrap(err, "orchestrator: type commitment computation failed")
	}

	// 1. Build migration & output witnesses
	actionInputs := make([]*snarktoken.IssueActionInput, len(inputs))
	inputResults := make([]ProofResult, len(inputs))
	migWitnesses := make([]MigWitness, len(inputs))
	migAssigns := make([]frontend.Circuit, len(inputs))

	for i, in := range inputs {
		mw, err := BuildMigrationWitness(in.Opening, publicParams)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "orchestrator: migration witness %d failed", i)
		}
		migAssigns[i] = mw.Assignment
		actionInputs[i] = &snarktoken.IssueActionInput{
			ID:        in.ID,
			Token:     in.Token,
			Migration: &snarktoken.MigrationDescription{ValueHashIn: mw.ValueHash},
		}
		inputResults[i] = ProofResult{Commitment: mw.PedersenXY, ValueHash: mw.ValueHash}
		migWitnesses[i] = MigWitness{
			Value:     mw.Value,
			SaltBytes: mw.ValueSalt,
			VHBytes:   mw.ValueHash,
		}
	}

	outputDescs := make([]snarktoken.OutputDescription, len(outputs))
	outputResults := make([]ProofResult, len(outputs))
	outputWitnesses := make([]NoteWitness, len(outputs))
	notes := make([]*snarktoken.Note, len(outputs))

	for j, req := range outputs {
		note, err := snarktoken.NewRandomNote(req.Value, req.TokenType, cc.id)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "orchestrator: new output note %d failed", j)
		}
		cm, err := note.Commitment(cc.id, cc.hashFunction)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "orchestrator: output %d commitment failed", j)
		}
		notes[j] = note
		outputDescs[j] = snarktoken.OutputDescription{
			CommitmentOut: cm,
			Recipient:     req.Recipient,
		}
		outputResults[j] = ProofResult{Commitment: cm, Recipient: req.Recipient}
		outputWitnesses[j] = NoteWitness{
			Value:           req.Value,
			RandomnessBytes: note.Randomness,
			CommitmentBytes: cm,
		}
	}

	// 2. Build single monolithic ActionCircuit witness
	actionHash := ComputeActionHash(snarktoken.ActionTypeIssueMigration, typeCommitment, 0, inputResults, outputResults)
	actionAssign, err := buildActionCircuitWitness(
		publicParams,
		tokenType, typeRandomness, typeCommitment,
		nil, migWitnesses, outputWitnesses,
		0, actionHash,
	)
	if err != nil {
		return nil, nil, errors.Wrap(err, "orchestrator: action witness failed")
	}

	balanceProof := &snarktoken.BalanceProof{}

	// 3. Execute ALL proofs concurrently
	jobs := make([]func() error, 0, len(inputs)+1)
	for i := range inputs {
		idx := i
		jobs = append(jobs, func() error {
			proof, err := o.migrationProver.Prove(migAssigns[idx])
			if err != nil {
				return errors.Wrapf(err, "orchestrator: migration proof %d failed", idx)
			}
			actionInputs[idx].Migration.MigrationProof = proof

			return nil
		})
	}
	jobs = o.appendActionJob(jobs, actionAssign, balanceProof)

	if err := runParallel(jobs); err != nil {
		return nil, nil, err
	}

	return &snarktoken.IssueAction{
		Issuer:         issuer,
		TokenType:      tokenType,
		TypeCommitment: typeCommitment,
		Outputs:        outputDescs,
		BalanceProof:   balanceProof,
		TotalValue:     make([]byte, (cc.modulus.BitLen()+7)/8),
		Metadata:       metadata,
		Inputs:         actionInputs,
		TypeRandomness: typeRandomness,
	}, notes, nil
}
