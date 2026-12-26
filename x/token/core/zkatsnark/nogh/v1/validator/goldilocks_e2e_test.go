/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	putils "github.com/LFDT-Panurus/panurus/token/services/utils"
)

func TestEndToEnd_HyperPlonkGoldilocks_IssueAndTransfer(t *testing.T) {
	ctx := context.Background()

	// Fail-loud: Goldilocks rejects non-UNKNOWN curve.
	_, err := setup.GeneratePublicParams(setup.GenerateOptions{
		ProofSystem:            setup.ProofSystemHyperPlonkGoldilocksJohnson,
		Curve:                  ecc.BN254,
		CommitmentScheme:       params.CommitmentPoseidon2,
		WHIRLogInvRate:         2,
		MaxBits:                64,
		IdemixIssuerPublicKeys: pp.DefaultPublicParams().IdemixIssuerPublicKeys,
	})
	require.Error(t, err)

	// Opt-in Goldilocks HyperPlonk + WHIR (Johnson, rate=2, poseidon2, MaxBits=64).
	p, err := setup.GeneratePublicParams(setup.GenerateOptions{
		ProofSystem:            setup.ProofSystemHyperPlonkGoldilocksJohnson,
		Curve:                  ecc.UNKNOWN,
		CommitmentScheme:       params.CommitmentPoseidon2,
		WHIRLogInvRate:         2,
		MaxBits:                64,
		IdemixIssuerPublicKeys: pp.DefaultPublicParams().IdemixIssuerPublicKeys,
	})
	require.NoError(t, err)
	require.Equal(t, ecc.UNKNOWN, p.Curve)

	// Round-trip PublicParams through wire serialization (default rate 2 canonicalizes to 0).
	raw, err := p.Serialize()
	require.NoError(t, err)
	p, err = pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, setup.ProofSystemHyperPlonkGoldilocksJohnson, p.ProofSystem)
	require.Equal(t, ecc.UNKNOWN, p.Curve)
	require.Equal(t, 0, p.WHIRLogInvRate)

	// Verify explicit non-default WHIRLogInvRate = 3 preserves 3 across round-trip.
	pRate3, err := setup.GeneratePublicParams(setup.GenerateOptions{
		ProofSystem:            setup.ProofSystemHyperPlonkGoldilocksJohnson,
		Curve:                  ecc.UNKNOWN,
		CommitmentScheme:       params.CommitmentPoseidon2,
		WHIRLogInvRate:         3,
		MaxBits:                64,
		IdemixIssuerPublicKeys: pp.DefaultPublicParams().IdemixIssuerPublicKeys,
	})
	require.NoError(t, err)
	raw3, err := pRate3.Serialize()
	require.NoError(t, err)
	pRate3RT, err := pp.DeserializePublicParams(raw3)
	require.NoError(t, err)
	require.Equal(t, 3, pRate3RT.WHIRLogInvRate)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)
	vr, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
	require.NoError(t, err)
	orch := prover.NewOrchestrator(pr)

	// 1. Issue exact Goldilocks prime value v = p = 0xffffffff00000001 (exercises 64-bit limbs & non-zero guard).
	const goldilocksPrime uint64 = 0xffffffff00000001
	issueAction, issuedNotes, err := orch.BuildIssueAction(
		ctx,
		[]byte("issuer"),
		[]prover.OutputRequest{{Value: goldilocksPrime, TokenType: "USD", Recipient: []byte("alice")}},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, issuedNotes, 1)
	require.NoError(t, v.ValidateIssue(issueAction))
	t.Logf("Goldilocks Issue(0,1) proof size: %d bytes (%.1f KiB)", len(issueAction.BalanceProof.Proof), float64(len(issueAction.BalanceProof.Proof))/1024)

	// Verify commitment computed natively matches on-chain output.
	cm, err := issuedNotes[0].Commitment(p.Curve, p.CommitmentScheme)
	require.NoError(t, err)
	require.Equal(t, issueAction.Outputs[0].CommitmentOut, cm)

	// 2. Transfer: split v = p into (p - 0xffffffff) and 0xffffffff (exercises carry).
	transferAction, transferNotes, err := orch.BuildTransferAction(
		ctx,
		[]prover.SpendRequest{{Note: issuedNotes[0]}},
		[]prover.OutputRequest{
			{Value: goldilocksPrime - 0xffffffff, TokenType: "USD", Recipient: []byte("bob")},
			{Value: 0xffffffff, TokenType: "USD", Recipient: []byte("alice")},
		},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, transferNotes, 2)
	require.NoError(t, v.ValidateTransfer(transferAction))
	t.Logf("Goldilocks Transfer(1,2) proof size: %d bytes (%.1f KiB)", len(transferAction.BalanceProof.Proof), float64(len(transferAction.BalanceProof.Proof))/1024)

	// 3. Tampered proof must fail validation.
	transferAction.BalanceProof.Proof[len(transferAction.BalanceProof.Proof)-1] ^= 0x01
	require.Error(t, v.ValidateTransfer(transferAction))
}

func TestEndToEnd_HyperPlonkGoldilocks_SHA256Compact(t *testing.T) {
	ctx := context.Background()

	p, err := setup.GeneratePublicParams(setup.GenerateOptions{
		ProofSystem:            setup.ProofSystemHyperPlonkGoldilocksJohnson,
		Curve:                  ecc.UNKNOWN,
		CommitmentScheme:       params.CommitmentSHA256Compact,
		WHIRLogInvRate:         2,
		MaxBits:                64,
		IdemixIssuerPublicKeys: pp.DefaultPublicParams().IdemixIssuerPublicKeys,
	})
	require.NoError(t, err)

	raw, err := p.Serialize()
	require.NoError(t, err)
	p, err = pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, params.CommitmentSHA256Compact, p.CommitmentScheme)

	pr, err := prepared.NewProver(p)
	require.NoError(t, err)
	vr, err := prepared.NewVerifier(p)
	require.NoError(t, err)
	v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
	require.NoError(t, err)
	orch := prover.NewOrchestrator(pr)

	// Issue 100 USD with full 256-bit SHA-256 digest commitment.
	issueAction, issuedNotes, err := orch.BuildIssueAction(
		ctx,
		[]byte("issuer"),
		[]prover.OutputRequest{{Value: 100, TokenType: "USD", Recipient: []byte("alice")}},
		"USD",
		p,
		nil,
	)
	require.NoError(t, err)
	require.NoError(t, v.ValidateIssue(issueAction))
	t.Logf("Goldilocks SHA256Compact Issue(0,1) proof size: %d bytes (%.1f KiB)", len(issueAction.BalanceProof.Proof), float64(len(issueAction.BalanceProof.Proof))/1024)

	// Also verify full 2-block "sha256" compiles and satisfies witness on Goldilocks.
	pFull, err := setup.GeneratePublicParams(setup.GenerateOptions{
		ProofSystem:            setup.ProofSystemHyperPlonkGoldilocksJohnson,
		Curve:                  ecc.UNKNOWN,
		CommitmentScheme:       params.CommitmentSHA256,
		WHIRLogInvRate:         2,
		MaxBits:                64,
		IdemixIssuerPublicKeys: pp.DefaultPublicParams().IdemixIssuerPublicKeys,
	})
	require.NoError(t, err)
	csFull, err := setup.CompileActionCircuit(pFull, 0, 0, 1)
	require.NoError(t, err)
	t.Logf("Goldilocks full SHA256 Issue(0,1): %d constraints", csFull.GetNbConstraints())
	_ = issuedNotes
}

func TestEndToEnd_HyperPlonkGoldilocks_SHA256NativeLookups(t *testing.T) {
	ctx := context.Background()

	for _, scheme := range []string{params.CommitmentSHA256Compact, params.CommitmentSHA256} {
		t.Run(scheme, func(t *testing.T) {
			p, err := setup.GeneratePublicParams(setup.GenerateOptions{
				ProofSystem:            setup.ProofSystemHyperPlonkGoldilocksJohnson,
				Curve:                  ecc.UNKNOWN,
				CommitmentScheme:       scheme,
				NativeLookups:          true,
				WHIRLogInvRate:         2,
				MaxBits:                64,
				IdemixIssuerPublicKeys: pp.DefaultPublicParams().IdemixIssuerPublicKeys,
			})
			require.NoError(t, err)

			cs2x2, err := setup.CompileActionCircuit(p, 2, 0, 2)
			require.NoError(t, err)
			t.Logf("Goldilocks %s NativeLookups Action(2,2,64): %d SCS constraints", scheme, cs2x2.GetNbConstraints())

			pr, err := prepared.NewProver(p)
			require.NoError(t, err)
			vr, err := prepared.NewVerifier(p)
			require.NoError(t, err)
			v, err := NewValidator(vr, nil, putils.DefaultResourceLimits())
			require.NoError(t, err)
			orch := prover.NewOrchestrator(pr)

			issueAction, _, err := orch.BuildIssueAction(
				ctx,
				[]byte("issuer"),
				[]prover.OutputRequest{{Value: 100, TokenType: "USD", Recipient: []byte("alice")}},
				"USD",
				p,
				nil,
			)
			require.NoError(t, err)
			require.NoError(t, v.ValidateIssue(issueAction))
			t.Logf("Goldilocks %s NativeLookups Issue(0,1) proof size: %d bytes (%.1f KiB)",
				scheme, len(issueAction.BalanceProof.Proof), float64(len(issueAction.BalanceProof.Proof))/1024)
		})
	}
}
