/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"context"
	"math"
	"math/big"
	"runtime"
	"sync"

	"github.com/consensys/gnark/frontend"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// Orchestrator drives proof generation for a single action (one unified
// ActionCircuit proof, plus one MigrationCircuit proof per ZKAT-DLOG input
// when migrating) and assembles the resulting wire-format Action.
type Orchestrator struct {
	actionProver    *ActionProver
	migrationProver *MigrationProver // nil when migration is not configured
}

// NewOrchestrator creates a new Orchestrator over already-prepared public
// parameters for a proving role.
func NewOrchestrator(p *prepared.Prover) *Orchestrator {
	var ap *ActionProver
	if p != nil {
		ap = NewActionProver(p)
	}

	return &Orchestrator{actionProver: ap}
}

// SetMigrationProver configures migration support.
func (o *Orchestrator) SetMigrationProver(mp *MigrationProver) {
	o.migrationProver = mp
}

// HasMigrationProver reports whether a migration prover is configured.
func (o *Orchestrator) HasMigrationProver() bool {
	return o.migrationProver != nil
}

// SpendRequest describes an input to spend in a transfer.
type SpendRequest struct {
	Note *snarktoken.Note
	// Upgraded marks a legacy fabtoken output upgraded in place: the spend
	// description then discloses the note randomness (UpgradeRandomness).
	Upgraded bool
	// DLogOpening marks a legacy ZKAT-DLOG output upgraded in place: the spend
	// description then carries a MigrationDescription proven with MigrationCircuit,
	// and the transfer action reveals TokenType and TypeRandomness.
	DLogOpening *snarktoken.DLogOpening
}

// OutputRequest describes an output to create.
type OutputRequest struct {
	Value     uint64
	TokenType string
	Recipient []byte
}

// runParallel executes all proving jobs concurrently across up to GOMAXPROCS
// workers and returns the first error encountered (after draining all jobs).
func runParallel(jobs []func() error) error {
	if len(jobs) == 0 {
		return nil
	}
	workers := min(runtime.GOMAXPROCS(0), len(jobs))
	ch := make(chan func() error, len(jobs))
	for _, j := range jobs {
		ch <- j
	}
	close(ch)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for range workers {
		wg.Go(func() {
			for job := range ch {
				if err := job(); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()

	return firstErr
}

// BuildTransferAction generates the single monolithic ActionCircuit proof
// (plus any ZKAT-DLOG MigrationCircuit proofs concurrently) and assembles
// the resulting TransferAction.
func (o *Orchestrator) BuildTransferAction(
	_ context.Context,
	inputs []SpendRequest,
	outputs []OutputRequest,
	tokenType string,
	publicParams *pp.PublicParams,
	metadata map[string][]byte,
) (*snarktoken.TransferAction, []*snarktoken.Note, error) {
	if len(inputs) == 0 && len(outputs) == 0 {
		return nil, nil, errors.New("orchestrator: transfer action requires at least one input or output")
	}

	var hasDLog bool
	for i, req := range inputs {
		if req.DLogOpening != nil {
			hasDLog = true
			if string(req.DLogOpening.Type) != tokenType {
				return nil, nil, errors.Errorf("orchestrator: input %d has type [%s], expected [%s]", i, req.DLogOpening.Type, tokenType)
			}
		}
	}
	if hasDLog && o.migrationProver == nil {
		return nil, nil, errors.New("orchestrator: migration prover not configured, call SetMigrationProver")
	}

	cc, err := newCurveCtx(publicParams.Curve, publicParams.CommitmentScheme)
	if err != nil {
		return nil, nil, errors.Wrap(err, "orchestrator: curve context failed")
	}
	typeRandomnessBytes, err := cc.randomFieldElement()
	if err != nil {
		return nil, nil, errors.Wrap(err, "orchestrator: type randomness generation failed")
	}
	typeCommitment, err := snarktoken.ComputeTypeCommitment(tokenType, typeRandomnessBytes, publicParams.Curve, publicParams.CommitmentScheme)
	if err != nil {
		return nil, nil, errors.Wrap(err, "orchestrator: type commitment computation failed")
	}

	// 1. Build input descriptors and witnesses
	inputDescs := make([]snarktoken.SpendDescription, len(inputs))
	inputResults := make([]ProofResult, len(inputs))
	snarkInputs := make([]NoteWitness, 0, len(inputs))
	migInputs := make([]MigWitness, 0)
	migAssigns := make([]frontend.Circuit, len(inputs))

	for i, req := range inputs {
		if req.DLogOpening != nil {
			mw, err := BuildMigrationWitness(req.DLogOpening, publicParams)
			if err != nil {
				return nil, nil, errors.Wrapf(err, "orchestrator: migration witness %d failed", i)
			}
			migAssigns[i] = mw.Assignment
			inputDescs[i] = snarktoken.SpendDescription{
				Migration: &snarktoken.MigrationDescription{ValueHashIn: mw.ValueHash},
			}
			inputResults[i] = ProofResult{Commitment: mw.PedersenXY, ValueHash: mw.ValueHash}
			migInputs = append(migInputs, MigWitness{
				Value:     mw.Value,
				SaltBytes: mw.ValueSalt,
				VHBytes:   mw.ValueHash,
			})

			continue
		}

		if req.Note == nil {
			return nil, nil, errors.Errorf("orchestrator: input %d has nil note", i)
		}
		if req.Note.TokenType != tokenType {
			return nil, nil, errors.Errorf("orchestrator: input %d has type [%s], expected [%s]", i, req.Note.TokenType, tokenType)
		}
		cm, err := req.Note.Commitment(cc.id, cc.hashFunction)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "orchestrator: input %d commitment failed", i)
		}
		desc := snarktoken.SpendDescription{CommitmentIn: cm}
		if req.Upgraded {
			if params.IsRaw32CommitmentScheme(publicParams.CommitmentScheme) {
				raw := toRaw32(req.Note.Randomness)
				desc.UpgradeRandomness = raw[:]
			} else {
				r, err := snarktoken.FieldElementFromBytes(req.Note.Randomness, publicParams.Curve)
				if err != nil {
					return nil, nil, errors.Wrapf(err, "orchestrator: upgrade randomness %d failed", i)
				}
				desc.UpgradeRandomness = r
			}
		}
		inputDescs[i] = desc
		inputResults[i] = ProofResult{Commitment: cm}
		snarkInputs = append(snarkInputs, NoteWitness{
			Value:           req.Note.Value,
			RandomnessBytes: req.Note.Randomness,
			CommitmentBytes: cm,
		})
	}

	// 2. Build output descriptors and witnesses
	outputDescs := make([]snarktoken.OutputDescription, len(outputs))
	outputResults := make([]ProofResult, len(outputs))
	outputWitnesses := make([]NoteWitness, len(outputs))
	newNotes := make([]*snarktoken.Note, len(outputs))

	for j, req := range outputs {
		if req.TokenType != tokenType {
			return nil, nil, errors.Errorf("orchestrator: output %d has type [%s], expected [%s]", j, req.TokenType, tokenType)
		}
		note, err := snarktoken.NewRandomNote(req.Value, req.TokenType, cc.id)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "orchestrator: new output note %d failed", j)
		}
		cm, err := note.Commitment(cc.id, cc.hashFunction)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "orchestrator: output %d commitment failed", j)
		}
		newNotes[j] = note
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

	// 3. Build single monolithic ActionCircuit witness (or prove directly via pure-Go Binius64+1)
	actionHash := ComputeActionHash(snarktoken.ActionTypeTransfer, typeCommitment, 0, inputResults, outputResults)
	balanceProof := &snarktoken.BalanceProof{}

	if publicParams.ProofSystem == params.ProofSystemBinius64 {
		proof, err := o.actionProver.ProveBinius64(
			tokenType, typeRandomnessBytes, typeCommitment,
			snarkInputs, migInputs, outputWitnesses,
			0, actionHash,
		)
		if err != nil {
			return nil, nil, errors.Wrap(err, "orchestrator: binius64 transfer proof failed")
		}
		balanceProof.Proof = proof
	} else {
		actionAssign, err := buildActionCircuitWitness(
			publicParams,
			tokenType, typeRandomnessBytes, typeCommitment,
			snarkInputs, migInputs, outputWitnesses,
			0, actionHash,
		)
		if err != nil {
			return nil, nil, errors.Wrap(err, "orchestrator: action witness failed")
		}

		// 4. Execute ActionCircuit proof (and any MigrationCircuit proofs) concurrently
		jobs := make([]func() error, 0, len(migInputs)+1)
		for i := range inputs {
			if migAssigns[i] != nil {
				idx := i
				jobs = append(jobs, func() error {
					proof, err := o.migrationProver.Prove(migAssigns[idx])
					if err != nil {
						return errors.Wrapf(err, "orchestrator: migration proof %d failed", idx)
					}
					inputDescs[idx].Migration.MigrationProof = proof

					return nil
				})
			}
		}
		jobs = o.appendActionJob(jobs, actionAssign, balanceProof)

		if err := runParallel(jobs); err != nil {
			return nil, nil, err
		}
	}

	action := &snarktoken.TransferAction{
		TypeCommitment: typeCommitment,
		Inputs:         inputDescs,
		Outputs:        outputDescs,
		BalanceProof:   balanceProof,
		Metadata:       metadata,
	}
	if hasDLog {
		action.TokenType = tokenType
		action.TypeRandomness = typeRandomnessBytes
	}

	return action, newNotes, nil
}

// BuildIssueAction generates a single ActionCircuit proof for newly issued
// tokens and assembles the resulting IssueAction.
func (o *Orchestrator) BuildIssueAction(
	_ context.Context,
	issuer []byte,
	outputs []OutputRequest,
	tokenType string,
	publicParams *pp.PublicParams,
	metadata map[string][]byte,
) (*snarktoken.IssueAction, []*snarktoken.Note, error) {
	action, notes, _, err := o.buildIssueAction(issuer, outputs, tokenType, publicParams, metadata)

	return action, notes, err
}

// BuildUpgradeIssueAction builds an upgrade issuance redeeming legacy fabtoken outputs.
func (o *Orchestrator) BuildUpgradeIssueAction(
	_ context.Context,
	issuer []byte,
	inputs []*snarktoken.IssueActionInput,
	outputs []OutputRequest,
	tokenType string,
	publicParams *pp.PublicParams,
	metadata map[string][]byte,
) (*snarktoken.IssueAction, []*snarktoken.Note, error) {
	if len(inputs) == 0 {
		return nil, nil, errors.New("orchestrator: upgrade issue action requires at least one input")
	}
	action, notes, typeRandomness, err := o.buildIssueAction(issuer, outputs, tokenType, publicParams, metadata)
	if err != nil {
		return nil, nil, err
	}
	action.Inputs = inputs
	action.TypeRandomness = typeRandomness

	return action, notes, nil
}

func (o *Orchestrator) buildIssueAction(
	issuer []byte,
	outputs []OutputRequest,
	tokenType string,
	publicParams *pp.PublicParams,
	metadata map[string][]byte,
) (*snarktoken.IssueAction, []*snarktoken.Note, []byte, error) {
	if len(outputs) == 0 {
		return nil, nil, nil, errors.New("orchestrator: issue action requires at least one output")
	}

	cc, err := newCurveCtx(publicParams.Curve, publicParams.CommitmentScheme)
	if err != nil {
		return nil, nil, nil, errors.Wrap(err, "orchestrator: curve context failed")
	}
	typeRandomnessBytes, err := cc.randomFieldElement()
	if err != nil {
		return nil, nil, nil, errors.Wrap(err, "orchestrator: type randomness generation failed")
	}
	typeCommitment, err := snarktoken.ComputeTypeCommitment(tokenType, typeRandomnessBytes, publicParams.Curve, publicParams.CommitmentScheme)
	if err != nil {
		return nil, nil, nil, errors.Wrap(err, "orchestrator: type commitment computation failed")
	}

	var totalValue uint64
	for j, req := range outputs {
		if req.TokenType != tokenType {
			return nil, nil, nil, errors.Errorf("orchestrator: output %d has type [%s], expected [%s]", j, req.TokenType, tokenType)
		}
		if req.Value > math.MaxUint64-totalValue {
			return nil, nil, nil, errors.New("orchestrator: total output value overflows uint64")
		}
		totalValue += req.Value
	}

	outputDescs := make([]snarktoken.OutputDescription, len(outputs))
	outputResults := make([]ProofResult, len(outputs))
	outputWitnesses := make([]NoteWitness, len(outputs))
	newNotes := make([]*snarktoken.Note, len(outputs))

	for j, req := range outputs {
		note, err := snarktoken.NewRandomNote(req.Value, req.TokenType, cc.id)
		if err != nil {
			return nil, nil, nil, errors.Wrapf(err, "orchestrator: new output note %d failed", j)
		}
		cm, err := note.Commitment(cc.id, cc.hashFunction)
		if err != nil {
			return nil, nil, nil, errors.Wrapf(err, "orchestrator: output %d commitment failed", j)
		}
		newNotes[j] = note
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

	actionHash := ComputeActionHash(snarktoken.ActionTypeIssue, typeCommitment, totalValue, nil, outputResults)
	var proof []byte
	if publicParams.ProofSystem == params.ProofSystemBinius64 {
		proof, err = o.actionProver.ProveBinius64(
			tokenType, typeRandomnessBytes, typeCommitment,
			nil, nil, outputWitnesses,
			totalValue, actionHash,
		)
		if err != nil {
			return nil, nil, nil, errors.Wrap(err, "orchestrator: binius64 issue proof failed")
		}
	} else {
		actionAssign, err := buildActionCircuitWitness(
			publicParams,
			tokenType, typeRandomnessBytes, typeCommitment,
			nil, nil, outputWitnesses,
			totalValue, actionHash,
		)
		if err != nil {
			return nil, nil, nil, errors.Wrap(err, "orchestrator: action witness failed")
		}

		proof, err = o.actionProver.Prove(actionAssign)
		if err != nil {
			return nil, nil, nil, errors.Wrap(err, "orchestrator: action proof failed")
		}
	}

	totalValueBytes := new(big.Int).SetUint64(totalValue).FillBytes(make([]byte, (cc.modulus.BitLen()+7)/8))

	action := &snarktoken.IssueAction{
		Issuer:         issuer,
		TokenType:      tokenType,
		TypeCommitment: typeCommitment,
		Outputs:        outputDescs,
		BalanceProof:   &snarktoken.BalanceProof{Proof: proof},
		TotalValue:     totalValueBytes,
		Metadata:       metadata,
	}

	return action, newNotes, typeRandomnessBytes, nil
}

func (o *Orchestrator) appendActionJob(
	jobs []func() error,
	assign frontend.Circuit,
	target *snarktoken.BalanceProof,
) []func() error {
	jobs = append(jobs, func() error {
		proof, err := o.actionProver.Prove(assign)
		if err != nil {
			return errors.Wrap(err, "orchestrator: action proof failed")
		}
		target.Proof = proof

		return nil
	})

	return jobs
}
