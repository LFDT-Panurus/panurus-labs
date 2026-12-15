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

// Prove generates a proof for the given ActionCircuit assignment.
// The circuit and proving key for (len(CommitmentsIn), len(MigValueHashIn), len(CommitmentsOut))
// are compiled/indexed on demand and cached in prepared.Prover.
func (p *ActionProver) Prove(assignment *circuit.ActionCircuit) ([]byte, error) {
	if p == nil || p.prepared == nil {
		return nil, errors.New("action prover: prepared prover is nil")
	}
	cs, pk, err := p.prepared.ActionCircuitAndKey(
		len(assignment.CommitmentsIn),
		len(assignment.MigValueHashIn),
		len(assignment.CommitmentsOut),
	)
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
