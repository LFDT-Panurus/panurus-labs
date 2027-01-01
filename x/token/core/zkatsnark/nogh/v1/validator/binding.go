/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	biniusaction "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/binius64"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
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

	if v.PP().ProofSystem == setup.ProofSystemBinius64 {
		if len(migInputs) > 0 {
			return errors.Wrap(ErrInvalidBalanceProof, "binius64 does not support ZKAT-DLOG migration inputs")
		}
		if len(actionTCBytes) != 32 || len(actionHash) != 32 {
			return errors.Wrap(ErrInvalidBalanceProof, "binius64 requires 32-byte TypeCommitment and ActionHash")
		}
		cmIn := make([][32]byte, len(snarkInputs))
		for i, d := range snarkInputs {
			if len(d.CommitmentBytes) != 32 {
				return errors.Wrapf(ErrInvalidBalanceProof, "binius64 input %d commitment length %d != 32", i, len(d.CommitmentBytes))
			}
			copy(cmIn[i][:], d.CommitmentBytes)
		}
		cmOut := make([][32]byte, len(decodedOutputs))
		for j, d := range decodedOutputs {
			if len(d.CommitmentBytes) != 32 {
				return errors.Wrapf(ErrInvalidBalanceProof, "binius64 output %d commitment length %d != 32", j, len(d.CommitmentBytes))
			}
			copy(cmOut[j][:], d.CommitmentBytes)
		}
		var tc32, ah32 [32]byte
		copy(tc32[:], actionTCBytes)
		copy(ah32[:], actionHash)

		bundle, err := v.BiniusBundle(len(snarkInputs), len(decodedOutputs))
		if err != nil {
			return errors.Wrapf(ErrInvalidBalanceProof, "binius64 bundle (%d, %d): %s", len(snarkInputs), len(decodedOutputs), err)
		}
		if err := bundle.Verify(&biniusaction.PublicInputs{
			CommitmentsIn:    cmIn,
			CommitmentsOut:   cmOut,
			TypeCommitment:   tc32,
			PublicValueDelta: publicValueDelta,
			ActionHash:       ah32,
		}, bp.Proof); err != nil {
			return errors.Wrapf(ErrInvalidBalanceProof, "binius64 action proof: %s", err)
		}

		return nil
	}

	hashHi, hashLo := prover.SplitActionHash(actionHash)

	var pw witness.Witness
	if !params.IsPedersen(v.PP().CommitmentScheme) && curve == ecc.BN254 {
		// Zero-reflection BN254 public witness in ActionCircuit struct declaration order:
		// CommitmentsIn, MigValueHashIn, CommitmentsOut, TypeCommitment,
		// PublicValueDelta, ActionHashHi, ActionHashLo.
		vec := make(fr.Vector, len(snarkInputs)+len(migInputs)+len(decodedOutputs)+4)
		idx := 0
		for _, d := range snarkInputs {
			vec[idx].SetBigInt(d.Commitment)
			idx++
		}
		for _, d := range migInputs {
			vec[idx].SetBigInt(d.ValueHash)
			idx++
		}
		for _, d := range decodedOutputs {
			vec[idx].SetBigInt(d.Commitment)
			idx++
		}
		vec[idx].SetBigInt(actionTC)
		vec[idx+1].SetUint64(publicValueDelta)
		vec[idx+2].SetBigInt(hashHi)
		vec[idx+3].SetBigInt(hashLo)
		pw = prover.NewBN254PublicWitness(vec)
	} else {
		var pub frontend.Circuit
		if params.IsPedersen(v.PP().CommitmentScheme) {
			tcX, tcY, err := decodeCommitment(curve, v.PP().CommitmentScheme, actionTCBytes)
			if err != nil {
				return errors.Wrapf(err, "validator: Pedersen TypeCommitment")
			}
			pPub := circuit.NewPedersenActionCircuit(len(snarkInputs), len(migInputs), len(decodedOutputs), v.PP().MaxBits)
			pPub.TypeCommitmentX = tcX
			pPub.TypeCommitmentY = tcY
			pPub.PublicValueDelta = new(big.Int).SetUint64(publicValueDelta)
			pPub.ActionHashHi = hashHi
			pPub.ActionHashLo = hashLo
			for i, d := range snarkInputs {
				pPub.CommitmentsInX[i] = d.Commitment
				pPub.CommitmentsInY[i] = d.CommitmentY
			}
			for k, d := range migInputs {
				pPub.MigValueCommitInX[k] = d.ValueHash
				pPub.MigValueCommitInY[k] = d.ValueHashY
			}
			for j, d := range decodedOutputs {
				pPub.CommitmentsOutX[j] = d.Commitment
				pPub.CommitmentsOutY[j] = d.CommitmentY
			}
			pub = pPub
		} else {
			hPub := circuit.NewActionCircuit(len(snarkInputs), len(migInputs), len(decodedOutputs), v.PP().MaxBits)
			hPub.TypeCommitment = actionTC
			hPub.PublicValueDelta = new(big.Int).SetUint64(publicValueDelta)
			hPub.ActionHashHi = hashHi
			hPub.ActionHashLo = hashLo
			for i, d := range snarkInputs {
				hPub.CommitmentsIn[i] = d.Commitment
			}
			for k, d := range migInputs {
				hPub.MigValueHashIn[k] = d.ValueHash
			}
			for j, d := range decodedOutputs {
				hPub.CommitmentsOut[j] = d.Commitment
			}
			pub = hPub
		}

		var werr error
		pw, werr = frontend.NewWitness(pub, curve.ScalarField(), frontend.PublicOnly())
		if werr != nil {
			return errors.Wrapf(werr, "validator: building action public witness")
		}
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
