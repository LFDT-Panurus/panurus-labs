/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
)

func makeProofResult(t *testing.T, curve ecc.ID, recipient []byte) prover.ProofResult {
	t.Helper()
	s, err := poseidon2.ForCurve(curve)
	require.NoError(t, err)
	cm, err := s.RandomFieldElement()
	require.NoError(t, err)

	return prover.ProofResult{Commitment: cm, Recipient: recipient}
}

func TestComputeActionHash_DeterministicAndOrderIndependent(t *testing.T) {
	tc := make([]byte, 32)
	in1 := makeProofResult(t, ecc.BLS12_381, nil)
	in2 := makeProofResult(t, ecc.BLS12_381, nil)
	out1 := makeProofResult(t, ecc.BLS12_381, []byte("bob"))
	out2 := makeProofResult(t, ecc.BLS12_381, []byte("alice"))

	h1 := prover.ComputeActionHash("transfer", tc, 0, []prover.ProofResult{in1, in2}, []prover.ProofResult{out1, out2})
	h2 := prover.ComputeActionHash("transfer", tc, 0, []prover.ProofResult{in2, in1}, []prover.ProofResult{out2, out1})
	require.Equal(t, h1, h2, "ActionHash must be invariant to input/output ordering")

	hOtherType := prover.ComputeActionHash("issue-migration", tc, 0, []prover.ProofResult{in1, in2}, []prover.ProofResult{out1, out2})
	require.NotEqual(t, h1, hOtherType)

	hOtherDelta := prover.ComputeActionHash("transfer", tc, 1, []prover.ProofResult{in1, in2}, []prover.ProofResult{out1, out2})
	require.NotEqual(t, h1, hOtherDelta)

	out1Tampered := out1
	out1Tampered.Recipient = []byte("mallory")
	hOtherRecip := prover.ComputeActionHash("transfer", tc, 0, []prover.ProofResult{in1, in2}, []prover.ProofResult{out1Tampered, out2})
	require.NotEqual(t, h1, hOtherRecip)
}
