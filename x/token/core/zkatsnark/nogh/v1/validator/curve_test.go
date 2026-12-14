/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func bn254SpendBytes(t *testing.T) snarktoken.SpendDescription {
	t.Helper()
	s, err := poseidon2.ForCurve(ecc.BN254)
	require.NoError(t, err)
	cm, err := s.RandomFieldElement()
	require.NoError(t, err)

	return snarktoken.SpendDescription{
		CommitmentIn: cm,
	}
}

func TestDecodeSpendDescription_BN254(t *testing.T) {
	d := bn254SpendBytes(t)
	_, err := decodeSpendDescription(0, d, ecc.BN254)
	require.NoError(t, err)

	// Canonical for BLS12-381 but >= BN254 modulus must be rejected under BN254.
	bigSpend := validSpendBytes(t)
	_, err = decodeSpendDescription(0, bigSpend, ecc.BLS12_381)
	require.NoError(t, err)
	bigSpend.CommitmentIn = fr.Modulus().Bytes()
	bigSpend.CommitmentIn[len(bigSpend.CommitmentIn)-1]-- // r-1: canonical BLS12-381
	_, err = decodeSpendDescription(0, bigSpend, ecc.BN254)
	require.ErrorIs(t, err, ErrInvalidEncoding)
}

func TestVerifyActionProof_BN254(t *testing.T) {
	pr, vr := setupBalanceTestPair(t, ecc.BN254)

	outNote, err := snarktoken.NewRandomNote(500, "USD", ecc.BN254)
	require.NoError(t, err)
	cm, err := outNote.Commitment(ecc.BN254)
	require.NoError(t, err)
	tr, tc := mustTypeCommitmentPair(t, ecc.BN254, "USD")
	tcInt := new(big.Int).SetBytes(tc)

	outRes := []prover.ProofResult{{Commitment: cm, Recipient: []byte("bob")}}
	actionHash := prover.ComputeActionHash("issue", tc, 500, nil, outRes)
	assign, err := prover.BuildActionWitness(
		ecc.BN254, 16, "USD", tr, tc,
		nil, nil,
		[]prover.NoteWitness{{Value: 500, RandomnessBytes: outNote.Randomness, CommitmentBytes: cm}},
		500, actionHash,
	)
	require.NoError(t, err)
	proofBytes, err := prover.NewActionProver(pr).Prove(assign)
	require.NoError(t, err)

	bp := &snarktoken.BalanceProof{Proof: proofBytes}
	decodedOut := []decodedOutput{{CommitmentBytes: cm, Commitment: new(big.Int).SetBytes(cm), RecipientBytes: []byte("bob")}}

	require.NoError(t, verifyActionProof(vr, "issue", tcInt, tc, nil, nil, decodedOut, bp, 500))
	require.ErrorIs(t, verifyActionProof(vr, "issue", tcInt, tc, nil, nil, decodedOut, bp, 499), ErrInvalidBalanceProof)
}
