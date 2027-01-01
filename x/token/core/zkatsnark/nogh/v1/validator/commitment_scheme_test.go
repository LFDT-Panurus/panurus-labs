/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	putils "github.com/LFDT-Panurus/panurus/token/services/utils"
)

func TestEndToEnd_MiMCCommitmentScheme(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := pp.DefaultPublicParams()
	p.ProofSystem = setup.ProofSystemPlonk
	p.Curve = ecc.BN254
	p.CommitmentScheme = params.CommitmentMiMC
	p.MaxBits = 16
	p.PrecisionValue = 16
	p, err := setup.SetupAll(p)
	require.NoError(t, err)

	// Round-trip PublicParams through serialization to exercise the wire format.
	raw, err := p.Serialize()
	require.NoError(t, err)
	p, err = pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, params.CommitmentMiMC, p.CommitmentScheme)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)
	vr, err := prepared.NewVerifier(p)
	require.NoError(t, err)

	v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
	require.NoError(t, err)

	orch := prover.NewOrchestrator(pr)

	// 1. Issue 100 USD to alice.
	issueAction, issuedNotes, err := orch.BuildIssueAction(
		ctx,
		[]byte("issuer"),
		[]prover.OutputRequest{{Value: 100, TokenType: "USD", Recipient: []byte("alice")}},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, issuedNotes, 1)
	require.NoError(t, v.ValidateIssue(issueAction))

	// Verify commitment computed with the configured hash matches on-chain output.
	cm, err := issuedNotes[0].Commitment(p.Curve, p.CommitmentScheme)
	require.NoError(t, err)
	require.Equal(t, issueAction.Outputs[0].CommitmentOut, cm)

	// 2. Transfer 100 USD from alice to bob (70) + alice change (30).
	transferAction, transferNotes, err := orch.BuildTransferAction(
		ctx,
		[]prover.SpendRequest{{Note: issuedNotes[0]}},
		[]prover.OutputRequest{
			{Value: 70, TokenType: "USD", Recipient: []byte("bob")},
			{Value: 30, TokenType: "USD", Recipient: []byte("alice")},
		},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, transferNotes, 2)
	require.NoError(t, v.ValidateTransfer(transferAction))

	// 3. Cross-hash rejection: a verifier configured for poseidon2 must reject the action.
	pDefault := pp.DefaultPublicParams()
	pDefault.ProofSystem = setup.ProofSystemPlonk
	pDefault.Curve = ecc.BN254
	pDefault.CommitmentScheme = params.CommitmentPoseidon2
	pDefault.MaxBits = 16
	pDefault.PrecisionValue = 16
	pDefault, err = setup.SetupAll(pDefault)
	require.NoError(t, err)

	vrDefault, err := prepared.NewVerifier(pDefault)
	require.NoError(t, err)
	vDefault, err := NewValidator(vrDefault, nil, putils.DefaultResourceLimits())
	require.NoError(t, err)

	require.Error(t, vDefault.ValidateIssue(issueAction))
	require.Error(t, vDefault.ValidateTransfer(transferAction))

	// Sanity: Commitment with default poseidon2 differs from the configured hash.
	cmDefault, err := issuedNotes[0].Commitment(p.Curve)
	require.NoError(t, err)
	require.NotEqual(t, cm, cmDefault)
}

func TestActionCircuit_AllCommitmentSchemes_SolveAndRejectMismatch(t *testing.T) {
	t.Parallel()

	for _, hf := range []string{
		params.CommitmentPoseidon2,
		params.CommitmentMiMC,
		params.CommitmentSHA256,
		params.CommitmentSHA3,
		params.CommitmentKeccak256,
	} {
		t.Run(hf, func(t *testing.T) {
			t.Parallel()

			p := pp.DefaultPublicParams()
			p.ProofSystem = setup.ProofSystemPlonk
			p.Curve = ecc.BN254
			p.CommitmentScheme = hf
			p.MaxBits = 16

			cs, err := setup.CompileActionCircuit(p, 0, 0, 1)
			require.NoError(t, err)

			outNote, err := snarktoken.NewRandomNote(250, "USD", p.Curve)
			require.NoError(t, err)
			cm, err := outNote.Commitment(p.Curve, hf)
			require.NoError(t, err)
			tr, err := snarktoken.SampleFieldRandomness(p.Curve)
			require.NoError(t, err)
			tc, err := snarktoken.ComputeTypeCommitment("USD", tr, p.Curve, hf)
			require.NoError(t, err)

			actionHash := prover.ComputeActionHash("issue", tc, 250, nil, []prover.ProofResult{{Commitment: cm, Recipient: []byte("alice")}})
			assign, err := prover.BuildActionWitness(
				p.Curve, p.MaxBits, "USD", tr, tc,
				nil, nil,
				[]prover.NoteWitness{{Value: 250, RandomnessBytes: outNote.Randomness, CommitmentBytes: cm}},
				250, actionHash,
			)
			require.NoError(t, err)
			w, err := frontend.NewWitness(assign, p.Curve.ScalarField())
			require.NoError(t, err)
			require.NoError(t, cs.IsSolved(w))

			// Witness built with a different hash function must fail to solve.
			otherHF := params.CommitmentMiMC
			if hf == params.CommitmentMiMC {
				otherHF = params.CommitmentPoseidon2
			}
			badCM, err := outNote.Commitment(p.Curve, otherHF)
			require.NoError(t, err)
			badAssign, err := prover.BuildActionWitness(
				p.Curve, p.MaxBits, "USD", tr, tc,
				nil, nil,
				[]prover.NoteWitness{{Value: 250, RandomnessBytes: outNote.Randomness, CommitmentBytes: badCM}},
				250, actionHash,
			)
			require.NoError(t, err)
			badW, err := frontend.NewWitness(badAssign, p.Curve.ScalarField())
			require.NoError(t, err)
			require.Error(t, cs.IsSolved(badW))
		})
	}
}

func TestEndToEnd_PedersenCommitmentScheme(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		proofSystem string
		curve       ecc.ID
	}{
		{name: "plonk_bn254", proofSystem: setup.ProofSystemPlonk, curve: ecc.BN254},
		{name: "plonk_bls12_381", proofSystem: setup.ProofSystemPlonk, curve: ecc.BLS12_381},
		{name: "plonkfri_bn254", proofSystem: setup.ProofSystemPlonkFRI, curve: ecc.BN254},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			p := pp.DefaultPublicParams()
			p.ProofSystem = tc.proofSystem
			p.Curve = tc.curve
			p.CommitmentScheme = params.CommitmentPedersen
			p.MaxBits = 16
			p.PrecisionValue = 16
			p, err := setup.SetupAll(p)
			require.NoError(t, err)

			// Round-trip PublicParams through serialization.
			raw, err := p.Serialize()
			require.NoError(t, err)
			p, err = pp.DeserializePublicParams(raw)
			require.NoError(t, err)
			require.Equal(t, params.CommitmentPedersen, p.CommitmentScheme)

			pr, err := prepared.NewProver(p)
			require.NoError(t, err)
			vr, err := prepared.NewVerifier(p)
			require.NoError(t, err)
			v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
			require.NoError(t, err)
			orch := prover.NewOrchestrator(pr)

			// 1. Issue 100 USD to alice.
			issueAction, issuedNotes, err := orch.BuildIssueAction(
				ctx,
				[]byte("issuer"),
				[]prover.OutputRequest{{Value: 100, TokenType: "USD", Recipient: []byte("alice")}},
				"USD",
				p,
				nil,
			)
			require.NoError(t, err)
			require.Len(t, issuedNotes, 1)
			require.Len(t, issueAction.TypeCommitment, params.PedersenCommitmentByteLen)
			require.Len(t, issueAction.Outputs[0].CommitmentOut, params.PedersenCommitmentByteLen)
			require.NoError(t, issueAction.Validate())
			require.NoError(t, v.ValidateIssue(issueAction))

			// 2. Transfer 100 USD -> bob (70) + alice (30).
			transferAction, transferNotes, err := orch.BuildTransferAction(
				ctx,
				[]prover.SpendRequest{{Note: issuedNotes[0]}},
				[]prover.OutputRequest{
					{Value: 70, TokenType: "USD", Recipient: []byte("bob")},
					{Value: 30, TokenType: "USD", Recipient: []byte("alice")},
				},
				"USD",
				p,
				nil,
			)
			require.NoError(t, err)
			require.Len(t, transferNotes, 2)
			require.Len(t, transferAction.Inputs[0].CommitmentIn, params.PedersenCommitmentByteLen)
			require.NoError(t, v.ValidateTransfer(transferAction))

			// 3. Reject off-curve 64-byte point before proof verification.
			badOut := *issueAction
			badOut.Outputs = append([]snarktoken.OutputDescription(nil), issueAction.Outputs...)
			offCurve := make([]byte, params.PedersenCommitmentByteLen)
			offCurve[31] = 1
			offCurve[63] = 1
			badOut.Outputs[0].CommitmentOut = offCurve
			require.ErrorIs(t, v.ValidateIssue(&badOut), ErrInvalidEncoding)

			// 4. Reject 32-byte commitment under pedersen parameters.
			shortOut := *issueAction
			shortOut.Outputs = append([]snarktoken.OutputDescription(nil), issueAction.Outputs...)
			shortOut.Outputs[0].CommitmentOut = make([]byte, params.HashCommitmentByteLen)
			require.ErrorIs(t, v.ValidateIssue(&shortOut), ErrMalformedAction)
		})
	}
}

func TestEndToEnd_HyperPlonkJohnson_SHA256_Lookups(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := pp.DefaultPublicParams()
	p.ProofSystem = setup.ProofSystemHyperPlonkJohnson
	p.Curve = ecc.BN254
	p.CommitmentScheme = params.CommitmentSHA256
	p.UseLookups = true
	p.MaxBits = 16
	p.PrecisionValue = 16
	p, err := setup.SetupAll(p)
	require.NoError(t, err)

	// Round-trip PublicParams through serialization to exercise UseLookups on the wire.
	raw, err := p.Serialize()
	require.NoError(t, err)
	p, err = pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, params.CommitmentSHA256, p.CommitmentScheme)
	require.True(t, p.UseLookups)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)
	vr, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
	require.NoError(t, err)
	orch := prover.NewOrchestrator(pr)

	// 1. Issue 100 USD to alice.
	issueAction, issuedNotes, err := orch.BuildIssueAction(
		ctx,
		[]byte("issuer"),
		[]prover.OutputRequest{{Value: 100, TokenType: "USD", Recipient: []byte("alice")}},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, issuedNotes, 1)
	require.NoError(t, v.ValidateIssue(issueAction))

	// 2. Transfer 100 USD -> bob (70) + alice (30).
	transferAction, transferNotes, err := orch.BuildTransferAction(
		ctx,
		[]prover.SpendRequest{{Note: issuedNotes[0]}},
		[]prover.OutputRequest{
			{Value: 70, TokenType: "USD", Recipient: []byte("bob")},
			{Value: 30, TokenType: "USD", Recipient: []byte("alice")},
		},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, transferNotes, 2)
	require.NoError(t, v.ValidateTransfer(transferAction))

	// 3. Reject tampered commitment.
	tampered := *transferAction
	tampered.Outputs = append([]snarktoken.OutputDescription(nil), transferAction.Outputs...)
	tampered.Outputs[0].CommitmentOut = append([]byte(nil), transferAction.Outputs[0].CommitmentOut...)
	tampered.Outputs[0].CommitmentOut[0] ^= 0xFF
	require.Error(t, v.ValidateTransfer(&tampered))
}

func TestEndToEnd_HyperPlonkJohnson_SHA256_NativeLookups(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := pp.DefaultPublicParams()
	p.ProofSystem = setup.ProofSystemHyperPlonkJohnson
	p.Curve = ecc.BN254
	p.CommitmentScheme = params.CommitmentSHA256
	p.NativeLookups = true
	p.MaxBits = 16
	p.PrecisionValue = 16
	p, err := setup.SetupAll(p)
	require.NoError(t, err)

	// Round-trip PublicParams through serialization to exercise NativeLookups on the wire.
	raw, err := p.Serialize()
	require.NoError(t, err)
	p, err = pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, params.CommitmentSHA256, p.CommitmentScheme)
	require.True(t, p.NativeLookups)
	require.False(t, p.UseLookups)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)
	vr, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
	require.NoError(t, err)
	orch := prover.NewOrchestrator(pr)

	// 1. Issue 100 USD to alice.
	issueAction, issuedNotes, err := orch.BuildIssueAction(
		ctx,
		[]byte("issuer"),
		[]prover.OutputRequest{{Value: 100, TokenType: "USD", Recipient: []byte("alice")}},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, issuedNotes, 1)
	require.NoError(t, v.ValidateIssue(issueAction))

	// 2. Transfer 100 USD -> bob (70) + alice (30).
	transferAction, transferNotes, err := orch.BuildTransferAction(
		ctx,
		[]prover.SpendRequest{{Note: issuedNotes[0]}},
		[]prover.OutputRequest{
			{Value: 70, TokenType: "USD", Recipient: []byte("bob")},
			{Value: 30, TokenType: "USD", Recipient: []byte("alice")},
		},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, transferNotes, 2)
	require.NoError(t, v.ValidateTransfer(transferAction))

	// 3. Reject tampered commitment.
	tampered := *transferAction
	tampered.Outputs = append([]snarktoken.OutputDescription(nil), transferAction.Outputs...)
	tampered.Outputs[0].CommitmentOut = append([]byte(nil), transferAction.Outputs[0].CommitmentOut...)
	tampered.Outputs[0].CommitmentOut[0] ^= 0xFF
	require.Error(t, v.ValidateTransfer(&tampered))
}

func TestEndToEnd_HyperPlonkJohnson_SHA256Compact_NativeLookups(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := pp.DefaultPublicParams()
	p.ProofSystem = setup.ProofSystemHyperPlonkJohnson
	p.Curve = ecc.BN254
	p.CommitmentScheme = params.CommitmentSHA256Compact
	p.NativeLookups = true
	p.WHIRLogInvRate = 1
	p.MaxBits = 32
	p.PrecisionValue = 32
	p, err := setup.SetupAll(p)
	require.NoError(t, err)

	// Round-trip PublicParams through serialization to exercise sha256-compact + WHIRLogInvRate on the wire.
	raw, err := p.Serialize()
	require.NoError(t, err)
	p, err = pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, params.CommitmentSHA256Compact, p.CommitmentScheme)
	require.True(t, p.NativeLookups)
	require.Equal(t, 1, p.WHIRLogInvRate)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)
	vr, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
	require.NoError(t, err)
	orch := prover.NewOrchestrator(pr)

	// 1. Issue 100 USD to alice.
	issueAction, issuedNotes, err := orch.BuildIssueAction(
		ctx,
		[]byte("issuer"),
		[]prover.OutputRequest{{Value: 100, TokenType: "USD", Recipient: []byte("alice")}},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, issuedNotes, 1)
	require.NoError(t, v.ValidateIssue(issueAction))

	// 2. Transfer 100 USD -> bob (70) + alice (30).
	transferAction, transferNotes, err := orch.BuildTransferAction(
		ctx,
		[]prover.SpendRequest{{Note: issuedNotes[0]}},
		[]prover.OutputRequest{
			{Value: 70, TokenType: "USD", Recipient: []byte("bob")},
			{Value: 30, TokenType: "USD", Recipient: []byte("alice")},
		},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, transferNotes, 2)
	require.NoError(t, v.ValidateTransfer(transferAction))

	// 3. Reject tampered commitment.
	tampered := *transferAction
	tampered.Outputs = append([]snarktoken.OutputDescription(nil), transferAction.Outputs...)
	tampered.Outputs[0].CommitmentOut = append([]byte(nil), transferAction.Outputs[0].CommitmentOut...)
	tampered.Outputs[0].CommitmentOut[0] ^= 0xFF
	require.Error(t, v.ValidateTransfer(&tampered))
}
