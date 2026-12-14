/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

func mustTypeCommitmentPair(t *testing.T, curve ecc.ID, tokenType string) (tr, tc []byte) {
	t.Helper()
	s, err := poseidon2.ForCurve(curve)
	require.NoError(t, err)
	tr, err = s.RandomFieldElement()
	require.NoError(t, err)
	tc, err = snarktoken.ComputeTypeCommitment(tokenType, tr, curve)
	require.NoError(t, err)

	return tr, tc
}

func setupBalanceTestPair(t *testing.T, curve ecc.ID) (*prepared.Prover, *prepared.Verifier) {
	t.Helper()
	p := pp.DefaultPublicParams()
	p.Curve = curve
	p.MaxBits = 16
	_, err := setup.SetupAll(p)
	require.NoError(t, err)
	base, err := prepared.NewParams(p)
	require.NoError(t, err)
	pr, err := prepared.NewProverFrom(base)
	require.NoError(t, err)
	vr, err := prepared.NewVerifierFrom(base)
	require.NoError(t, err)

	return pr, vr
}

func TestVerifyActionProof_AgreesWithProverSideConstruction(t *testing.T) {
	pr, vr := setupBalanceTestPair(t, ecc.BLS12_381)

	inNote, err := snarktoken.NewRandomNote(100, "USD", ecc.BLS12_381)
	require.NoError(t, err)
	cm1, err := inNote.Commitment(ecc.BLS12_381)
	require.NoError(t, err)

	outNote, err := snarktoken.NewRandomNote(100, "USD", ecc.BLS12_381)
	require.NoError(t, err)
	cm2, err := outNote.Commitment(ecc.BLS12_381)
	require.NoError(t, err)

	tr, tc := mustTypeCommitmentPair(t, ecc.BLS12_381, "USD")
	tcInt := new(big.Int).SetBytes(tc)

	inRes := []prover.ProofResult{{Commitment: cm1}}
	outRes := []prover.ProofResult{{Commitment: cm2, Recipient: []byte("bob")}}
	actionHash := prover.ComputeActionHash("transfer", tc, 0, inRes, outRes)

	assign, err := prover.BuildActionWitness(
		ecc.BLS12_381, 16, "USD", tr, tc,
		[]prover.NoteWitness{{Value: 100, RandomnessBytes: inNote.Randomness, CommitmentBytes: cm1}},
		nil,
		[]prover.NoteWitness{{Value: 100, RandomnessBytes: outNote.Randomness, CommitmentBytes: cm2}},
		0, actionHash,
	)
	require.NoError(t, err)

	proofBytes, err := prover.NewActionProver(pr).Prove(assign)
	require.NoError(t, err)

	bp := &snarktoken.BalanceProof{Proof: proofBytes}
	decodedIn := []decodedSpend{{CommitmentBytes: cm1, Commitment: new(big.Int).SetBytes(cm1)}}
	decodedOut := []decodedOutput{{CommitmentBytes: cm2, Commitment: new(big.Int).SetBytes(cm2), RecipientBytes: []byte("bob")}}

	require.NoError(t, verifyActionProof(vr, "transfer", tcInt, tc, decodedIn, nil, decodedOut, bp, 0))

	// Wrong ActionType must fail
	require.ErrorIs(t, verifyActionProof(vr, "issue-migration", tcInt, tc, decodedIn, nil, decodedOut, bp, 0), ErrInvalidBalanceProof)

	// Tampered Recipient must fail
	badOut := []decodedOutput{{CommitmentBytes: cm2, Commitment: new(big.Int).SetBytes(cm2), RecipientBytes: []byte("mallory")}}
	require.ErrorIs(t, verifyActionProof(vr, "transfer", tcInt, tc, decodedIn, nil, badOut, bp, 0), ErrInvalidBalanceProof)

	// Wrong publicValueDelta must fail
	require.ErrorIs(t, verifyActionProof(vr, "transfer", tcInt, tc, decodedIn, nil, decodedOut, bp, 1), ErrInvalidBalanceProof)

	// Corrupted proof bytes must fail
	corrupted := &snarktoken.BalanceProof{Proof: make([]byte, len(proofBytes))}
	require.ErrorIs(t, verifyActionProof(vr, "transfer", tcInt, tc, decodedIn, nil, decodedOut, corrupted, 0), ErrInvalidBalanceProof)
}

func TestVerifyActionProof_WrongPublicValueDeltaFailsIssuance(t *testing.T) {
	pr, vr := setupBalanceTestPair(t, ecc.BLS12_381)

	outNote, err := snarktoken.NewRandomNote(500, "USD", ecc.BLS12_381)
	require.NoError(t, err)
	cm, err := outNote.Commitment(ecc.BLS12_381)
	require.NoError(t, err)
	tr, tc := mustTypeCommitmentPair(t, ecc.BLS12_381, "USD")
	tcInt := new(big.Int).SetBytes(tc)

	outRes := []prover.ProofResult{{Commitment: cm, Recipient: []byte("alice")}}
	actionHash := prover.ComputeActionHash("issue", tc, 500, nil, outRes)

	assign, err := prover.BuildActionWitness(
		ecc.BLS12_381, 16, "USD", tr, tc,
		nil, nil,
		[]prover.NoteWitness{{Value: 500, RandomnessBytes: outNote.Randomness, CommitmentBytes: cm}},
		500, actionHash,
	)
	require.NoError(t, err)
	proofBytes, err := prover.NewActionProver(pr).Prove(assign)
	require.NoError(t, err)

	bp := &snarktoken.BalanceProof{Proof: proofBytes}
	decodedOut := []decodedOutput{{CommitmentBytes: cm, Commitment: new(big.Int).SetBytes(cm), RecipientBytes: []byte("alice")}}

	require.NoError(t, verifyActionProof(vr, "issue", tcInt, tc, nil, nil, decodedOut, bp, 500))
	require.ErrorIs(t, verifyActionProof(vr, "issue", tcInt, tc, nil, nil, decodedOut, bp, 0), ErrInvalidBalanceProof)
}
