/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"encoding/binary"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	glfr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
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

	var pw witness.Witness
	if backend.IsGoldilocksProofSystem(v.PP().ProofSystem) {
		if len(migInputs) > 0 {
			return errors.Wrapf(ErrMalformedAction, "validator: ZKAT-DLOG migration inputs (%d) are not supported on Goldilocks", len(migInputs))
		}
		if len(actionHash) != 32 {
			return errors.Wrapf(ErrMalformedAction, "validator: expected 32-byte action hash, got %d", len(actionHash))
		}
		isSHA := v.PP().CommitmentScheme == params.CommitmentSHA256 || v.PP().CommitmentScheme == params.CommitmentSHA256Compact
		var pubVec []glfr.Element
		if isSHA {
			pubVec = make([]glfr.Element, 0, 8*len(snarkInputs)+8*len(decodedOutputs)+8+2+5)
			appendSHA := func(raw []byte, label string) error {
				if len(raw) != 32 {
					return errors.Wrapf(ErrInvalidEncoding, "validator: Goldilocks %s expected 32 bytes, got %d", label, len(raw))
				}
				for k := range 8 {
					var e glfr.Element
					e.SetUint64(uint64(binary.BigEndian.Uint32(raw[k*4 : (k+1)*4])))
					pubVec = append(pubVec, e)
				}

				return nil
			}
			for i, d := range snarkInputs {
				if err := appendSHA(d.CommitmentBytes, "input commitment"); err != nil {
					return errors.Wrapf(err, "input %d", i)
				}
			}
			for j, d := range decodedOutputs {
				if err := appendSHA(d.CommitmentBytes, "output commitment"); err != nil {
					return errors.Wrapf(err, "output %d", j)
				}
			}
			if err := appendSHA(actionTCBytes, "type commitment"); err != nil {
				return err
			}
		} else {
			pubVec = make([]glfr.Element, 0, 4*len(snarkInputs)+4*len(decodedOutputs)+4+2+5)
			for i, d := range snarkInputs {
				cm, err := snarkhash.UnmarshalGoldilocks4Canonical(d.CommitmentBytes)
				if err != nil {
					return errors.Wrapf(ErrInvalidEncoding, "validator: Goldilocks input %d commitment: %s", i, err)
				}
				pubVec = append(pubVec, cm[:]...)
			}
			for j, d := range decodedOutputs {
				cm, err := snarkhash.UnmarshalGoldilocks4Canonical(d.CommitmentBytes)
				if err != nil {
					return errors.Wrapf(ErrInvalidEncoding, "validator: Goldilocks output %d commitment: %s", j, err)
				}
				pubVec = append(pubVec, cm[:]...)
			}
			tc, err := snarkhash.UnmarshalGoldilocks4Canonical(actionTCBytes)
			if err != nil {
				return errors.Wrapf(ErrInvalidEncoding, "validator: Goldilocks type commitment: %s", err)
			}
			pubVec = append(pubVec, tc[:]...)
		}
		var dLo, dHi glfr.Element
		dLo.SetUint64(publicValueDelta & 0xffffffff)
		dHi.SetUint64(publicValueDelta >> 32)
		pubVec = append(pubVec, dLo, dHi)
		var h32 [32]byte
		copy(h32[:], actionHash)
		ahLimbs := gadgets.GoldilocksSplitActionHash(h32)
		pubVec = append(pubVec, ahLimbs[:]...)

		var werr error
		pw, werr = backend.NewGoldilocksWitness(len(pubVec), 0, pubVec)
		if werr != nil {
			return errors.Wrapf(werr, "validator: building Goldilocks action public witness")
		}
	} else if !params.IsPedersen(v.PP().CommitmentScheme) && curve == ecc.BN254 {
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
