// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	"context"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	putils "github.com/LFDT-Panurus/panurus/token/services/utils"
)

func TestBinius64EndToEndIssueAndTransfer(t *testing.T) {
	// 1. GeneratePublicParams + Serialize/Deserialize round-trip.
	pubParams, err := setup.GeneratePublicParams(setup.GenerateOptions{
		ProofSystem:      setup.ProofSystemBinius64,
		Curve:            ecc.BN254,
		CommitmentScheme: setup.CommitmentSHA256Binius,
		WHIRLogInvRate:   3, // rate 1/8, 128-bit security
		MaxBits:          64,
		PQIdemixIssuerPublicKeys: []*pp.PQIdemixIssuerPublicKey{
			{PublicKey: []byte("test-pqidemix-pk")},
		},
	})
	require.NoError(t, err)

	rawPP, err := pubParams.Serialize()
	require.NoError(t, err)
	deserPP, err := pp.DeserializePublicParams(rawPP)
	require.NoError(t, err)
	require.Equal(t, setup.ProofSystemBinius64, deserPP.ProofSystem)
	require.Equal(t, setup.CommitmentSHA256Binius, deserPP.CommitmentScheme)

	// 2. Prepare prover, orchestrator, and validator.
	prepProver, err := prepared.NewProver(deserPP)
	require.NoError(t, err)
	orch := prover.NewOrchestrator(prepProver)

	prepVerifier, err := prepared.NewVerifier(deserPP)
	require.NoError(t, err)
	val, err := NewValidator(prepVerifier, nil, putils.ResourceLimits{})
	require.NoError(t, err)

	ctx := context.Background()

	// 3. Issue 2 notes (700 + 300 = 1000) and verify via Validator.
	issueAction, issuedNotes, err := orch.BuildIssueAction(
		ctx,
		[]byte("issuer-1"),
		[]prover.OutputRequest{
			{Value: 700, TokenType: "USD", Recipient: []byte("alice")},
			{Value: 300, TokenType: "USD", Recipient: []byte("bob")},
		},
		"USD",
		deserPP,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, issuedNotes, 2)
	require.NoError(t, val.verifyIssueCrypto(issueAction))

	// Negative: tampered TotalValue on IssueAction must fail.
	badIssue := *issueAction
	badTotal := append([]byte(nil), issueAction.TotalValue...)
	badTotal[len(badTotal)-1] ^= 1
	badIssue.TotalValue = badTotal
	require.Error(t, val.verifyIssueCrypto(&badIssue))

	// 4. Transfer 2x2 (700 + 300 -> 600 + 400) and verify via Validator.
	transferAction, outNotes, err := orch.BuildTransferAction(
		ctx,
		[]prover.SpendRequest{
			{Note: issuedNotes[0]},
			{Note: issuedNotes[1]},
		},
		[]prover.OutputRequest{
			{Value: 600, TokenType: "USD", Recipient: []byte("carol")},
			{Value: 400, TokenType: "USD", Recipient: []byte("dave")},
		},
		"USD",
		deserPP,
		nil,
	)
	require.NoError(t, err)
	require.Len(t, outNotes, 2)
	require.NoError(t, val.ValidateTransfer(transferAction))

	// Negative: tampered Recipient (bound via ActionHash) must fail.
	badTransfer := *transferAction
	badOutputs := append([]snarktoken.OutputDescription(nil), transferAction.Outputs...)
	badOutputs[0].Recipient = []byte("eve")
	badTransfer.Outputs = badOutputs
	require.Error(t, val.ValidateTransfer(&badTransfer))

	// Negative: tampered proof byte must fail.
	badTransfer2 := *transferAction
	badProof := append([]byte(nil), transferAction.BalanceProof.Proof...)
	badProof[len(badProof)/2] ^= 0x01
	badTransfer2.BalanceProof = &snarktoken.BalanceProof{Proof: badProof}
	require.Error(t, val.ValidateTransfer(&badTransfer2))
}

func TestBinius64StrictParameterCoupling(t *testing.T) {
	base := pp.DefaultPublicParams()
	base.Curve = ecc.BN254

	// binius64 without sha256-binius must fail.
	p1 := *base
	p1.ProofSystem = setup.ProofSystemBinius64
	p1.CommitmentScheme = setup.CommitmentPoseidon2
	require.Error(t, p1.Validate())

	// sha256-binius without binius64 must fail.
	p2 := *base
	p2.ProofSystem = setup.ProofSystemHyperPlonk
	p2.CommitmentScheme = setup.CommitmentSHA256Binius
	require.Error(t, p2.Validate())

	// binius64 with UseLookups must fail.
	p3 := *base
	p3.ProofSystem = setup.ProofSystemBinius64
	p3.CommitmentScheme = setup.CommitmentSHA256Binius
	p3.UseLookups = true
	require.Error(t, p3.Validate())

	// binius64 with LegacyDLogPublicParams must fail.
	p4 := *base
	p4.ProofSystem = setup.ProofSystemBinius64
	p4.CommitmentScheme = setup.CommitmentSHA256Binius
	p4.LegacyDLogPublicParams = []byte("legacy")
	require.Error(t, p4.Validate())
}
