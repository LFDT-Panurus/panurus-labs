/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func toSpendProofResult(d decodedSpend) prover.ProofResult {
	return prover.ProofResult{
		Commitment: d.CommitmentBytes,
		ValueHash:  d.ValueHashBytes,
	}
}

func toOutputProofResult(d decodedOutput) prover.ProofResult {
	return prover.ProofResult{
		Commitment: d.CommitmentBytes,
		Recipient:  d.RecipientBytes,
	}
}

// verifyActionProof recomputes the canonical ActionHash and verifies the
// single monolithic variable-arity ActionCircuit proof covering all SNARK
// inputs, ZKAT-DLOG migration value hashes, outputs, type homogeneity, value
// conservation, and action-hash binding.
func verifyActionProof(
	v *prepared.Verifier,
	actionType string,
	actionTC *big.Int,
	actionTCBytes []byte,
	snarkInputs []decodedSpend,
	migInputs []decodedSpend,
	decodedOutputs []decodedOutput,
	bp *snarktoken.BalanceProof,
	publicValueDelta uint64,
) error {
	if bp == nil {
		return errors.Wrap(ErrMalformedAction, "validator: nil balance proof")
	}
	curve := v.PP().Curve

	allInputResults := make([]prover.ProofResult, 0, len(snarkInputs)+len(migInputs))
	for i := range snarkInputs {
		allInputResults = append(allInputResults, toSpendProofResult(snarkInputs[i]))
	}
	for k := range migInputs {
		allInputResults = append(allInputResults, toSpendProofResult(migInputs[k]))
	}

	outputResults := make([]prover.ProofResult, len(decodedOutputs))
	for j := range decodedOutputs {
		outputResults[j] = toOutputProofResult(decodedOutputs[j])
	}

	actionHash := prover.ComputeActionHash(actionType, actionTCBytes, publicValueDelta, allInputResults, outputResults)
	hashHi, hashLo := prover.SplitActionHash(actionHash)

	pub := circuit.NewActionCircuit(len(snarkInputs), len(migInputs), len(decodedOutputs), v.PP().MaxBits)
	pub.TypeCommitment = actionTC
	pub.PublicValueDelta = new(big.Int).SetUint64(publicValueDelta)
	pub.ActionHashHi = hashHi
	pub.ActionHashLo = hashLo
	for i, d := range snarkInputs {
		pub.CommitmentsIn[i] = d.Commitment
	}
	for k, d := range migInputs {
		pub.MigValueHashIn[k] = d.ValueHash
	}
	for j, d := range decodedOutputs {
		pub.CommitmentsOut[j] = d.Commitment
	}

	pw, err := frontend.NewWitness(pub, curve.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return errors.Wrapf(err, "validator: building action public witness")
	}
	vk, err := v.ActionVerifyingKey(len(snarkInputs), len(migInputs), len(decodedOutputs))
	if err != nil {
		return errors.Wrapf(ErrInvalidBalanceProof, "action verifying key (%d, %d, %d): %s", len(snarkInputs), len(migInputs), len(decodedOutputs), err)
	}
	if err := v.Backend().Verify(vk, bp.Proof, pw); err != nil {
		return errors.Wrapf(ErrInvalidBalanceProof, "action proof: %s", err)
	}

	return nil
}
