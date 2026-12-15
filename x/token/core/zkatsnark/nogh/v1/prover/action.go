/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
)

// ActionProver generates proofs for the unified variable-arity ActionCircuit
// via the ProofSystemBackend. Safe for concurrent use from multiple goroutines.
type ActionProver struct {
	prepared *prepared.Prover
}

// NewActionProver creates a new ActionProver over already-prepared public parameters.
func NewActionProver(p *prepared.Prover) *ActionProver {
	return &ActionProver{prepared: p}
}

// Prove generates a proof for the given ActionCircuit or PedersenActionCircuit
// assignment. The circuit and proving key for (snarkIn, migIn, out) are
// compiled/indexed on demand and cached in prepared.Prover.
func (p *ActionProver) Prove(assignment frontend.Circuit) ([]byte, error) {
	if p == nil || p.prepared == nil {
		return nil, errors.New("action prover: prepared prover is nil")
	}
	var snarkIn, migIn, out int
	switch a := assignment.(type) {
	case *circuit.ActionCircuit:
		if a == nil {
			return nil, errors.New("action prover: nil ActionCircuit assignment")
		}
		snarkIn, migIn, out = len(a.CommitmentsIn), len(a.MigValueHashIn), len(a.CommitmentsOut)
	case *circuit.PedersenActionCircuit:
		if a == nil {
			return nil, errors.New("action prover: nil PedersenActionCircuit assignment")
		}
		snarkIn, migIn, out = len(a.CommitmentsInX), len(a.MigValueCommitInX), len(a.CommitmentsOutX)
	default:
		return nil, errors.Errorf("action prover: unsupported assignment type %T", assignment)
	}
	cs, pk, err := p.prepared.ActionCircuitAndKey(snarkIn, migIn, out)
	if err != nil {
		return nil, errors.Wrapf(err, "action prover: preparing circuit/key failed")
	}

	witness, err := frontend.NewWitness(assignment, p.prepared.PP().Curve.ScalarField())
	if err != nil {
		return nil, errors.Wrapf(err, "action prover: witness construction failed")
	}

	proof, err := p.prepared.Backend().Prove(cs, pk, witness)
	if err != nil {
		return nil, errors.Wrapf(err, "action prover: proof generation failed")
	}

	return proof, nil
}
