/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend_test

import (
	"crypto/sha256"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
)

type goldilocksPoseidon2ParityCircuit struct {
	In  [12]frontend.Variable
	Out [4]frontend.Variable `gnark:",public"`
}

func (c *goldilocksPoseidon2ParityCircuit) Define(api frontend.API) error {
	got := gadgets.GoldilocksCompress12Circuit(api, c.In)
	for i := range 4 {
		api.AssertIsEqual(got[i], c.Out[i])
	}

	return nil
}

func TestGoldilocksPoseidon2CircuitMatchesNative(t *testing.T) {
	gcs, err := backend.CompileGoldilocks(&goldilocksPoseidon2ParityCircuit{})
	require.NoError(t, err)
	t.Logf("Goldilocks width-12 Poseidon2 circuit: %d SparseR1C gates", gcs.GetNbConstraints())

	var in [12]fr.Element
	for i := range 12 {
		in[i].SetUint64(uint64(i*1000003 + 7))
	}
	want := gadgets.GoldilocksCompress12(in)

	vec := make([]fr.Element, 4+12)
	copy(vec[0:4], want[:])
	copy(vec[4:16], in[:])
	w, err := backend.NewGoldilocksWitness(4, 12, vec)
	require.NoError(t, err)
	require.NoError(t, gcs.SPR.IsSolved(w))

	// Flip 1 output limb -> must fail.
	one := fr.One()
	vec[0].Add(&vec[0], &one)
	badW, err := backend.NewGoldilocksWitness(4, 12, vec)
	require.NoError(t, err)
	require.Error(t, gcs.SPR.IsSolved(badW))
}

func buildGoldilocksActionWitness(
	t *testing.T,
	inVals, outVals []uint64,
	publicDelta uint64,
	tokenType string,
	actionDigest [32]byte,
) (fullVec []fr.Element, pubVec []fr.Element) {
	t.Helper()

	typeLimbs := gadgets.GoldilocksTokenTypeLimbs(tokenType)
	var typeRand [4]fr.Element
	for k := range 4 {
		typeRand[k].SetUint64(uint64(9000 + k))
	}
	typeCommit := gadgets.GoldilocksTypeCommitment(typeLimbs, typeRand)

	inRands := make([][4]fr.Element, len(inVals))
	inCommits := make([][4]fr.Element, len(inVals))
	var sumInLo uint64
	sumInLo += publicDelta & 0xffffffff
	for i, v := range inVals {
		for k := range 4 {
			inRands[i][k].SetUint64(uint64(1000 + i*10 + k))
		}
		inCommits[i] = gadgets.GoldilocksNoteCommitment(v, typeLimbs, inRands[i])
		sumInLo += v & 0xffffffff
	}

	outRands := make([][4]fr.Element, len(outVals))
	outCommits := make([][4]fr.Element, len(outVals))
	var sumOutLo uint64
	for j, v := range outVals {
		for k := range 4 {
			outRands[j][k].SetUint64(uint64(2000 + j*10 + k))
		}
		outCommits[j] = gadgets.GoldilocksNoteCommitment(v, typeLimbs, outRands[j])
		sumOutLo += v & 0xffffffff
	}

	// Compute biased carry: (sumInLo - sumOutLo) / 2^32 + len(outVals).
	// Equivalently: (sumInLo + nOut*2^32 - sumOutLo) >> 32.
	nOut := uint64(len(outVals))
	carryShifted := (sumInLo + (nOut << 32) - sumOutLo) >> 32

	actionLimbs := gadgets.GoldilocksSplitActionHash(actionDigest)

	// Public variables order in GoldilocksActionCircuit:
	// CommitmentsIn [nIn][4], CommitmentsOut [nOut][4], TypeCommitment [4],
	// PublicValueDelta [2], ActionHash [5]
	for _, cm := range inCommits {
		pubVec = append(pubVec, cm[:]...)
	}
	for _, cm := range outCommits {
		pubVec = append(pubVec, cm[:]...)
	}
	pubVec = append(pubVec, typeCommit[:]...)
	var dLo, dHi fr.Element
	dLo.SetUint64(publicDelta & 0xffffffff)
	dHi.SetUint64(publicDelta >> 32)
	pubVec = append(pubVec, dLo, dHi)
	pubVec = append(pubVec, actionLimbs[:]...)

	// Secret variables order in GoldilocksActionCircuit:
	// ValuesInLo [nIn], ValuesInHi [nIn], RandomnessIn [nIn][4],
	// ValuesOutLo [nOut], ValuesOutHi [nOut], RandomnessOut [nOut][4],
	// CarryShifted, TokenType [4], TypeRandomness [4]
	fullVec = append(fullVec, pubVec...)
	for _, v := range inVals {
		var lo fr.Element
		lo.SetUint64(v & 0xffffffff)
		fullVec = append(fullVec, lo)
	}
	for _, v := range inVals {
		var hi fr.Element
		hi.SetUint64(v >> 32)
		fullVec = append(fullVec, hi)
	}
	for _, r := range inRands {
		fullVec = append(fullVec, r[:]...)
	}
	for _, v := range outVals {
		var lo fr.Element
		lo.SetUint64(v & 0xffffffff)
		fullVec = append(fullVec, lo)
	}
	for _, v := range outVals {
		var hi fr.Element
		hi.SetUint64(v >> 32)
		fullVec = append(fullVec, hi)
	}
	for _, r := range outRands {
		fullVec = append(fullVec, r[:]...)
	}
	var cs fr.Element
	cs.SetUint64(carryShifted)
	fullVec = append(fullVec, cs)
	fullVec = append(fullVec, typeLimbs[:]...)
	fullVec = append(fullVec, typeRand[:]...)

	return fullVec, pubVec
}

func TestGoldilocksActionCircuitEndToEndViaBackend(t *testing.T) {
	// Reject non-UNKNOWN curve (fail-loud policy).
	_, err := backend.NewProofSystemBackendWithOptions(
		backend.SystemHyperPlonkGoldilocksJohnson,
		ecc.BN254,
		backend.BackendOptions{WHIRLogInvRate: 2},
	)
	require.Error(t, err)

	b, err := backend.NewProofSystemBackendWithOptions(
		backend.SystemHyperPlonkGoldilocksJohnson,
		ecc.UNKNOWN,
		backend.BackendOptions{WHIRLogInvRate: 2},
	)
	require.NoError(t, err)

	gcs, err := backend.CompileGoldilocks(circuit.NewGoldilocksActionCircuit(2, 2, 64))
	require.NoError(t, err)
	t.Logf("GoldilocksActionCircuit(2,2,64) poseidon2: %d constraints, %d pub, %d sec",
		gcs.GetNbConstraints(), gcs.GetNbPublicVariables(), gcs.GetNbSecretVariables())

	// Cross-backend fail-closed check: BN254 backend must reject Goldilocks CS.
	bnB, err := backend.NewProofSystemBackend("hyperplonk-johnson", ecc.BN254)
	require.NoError(t, err)
	_, _, err = bnB.Setup(gcs)
	require.Error(t, err)

	// SetupHandles via SetupWithSRS (transparent; srs=nil).
	pk, vk, err := backend.SetupWithSRS(b, gcs, nil)
	require.NoError(t, err)

	// Test case 1: exact value v = p = 2^64 - 2^32 + 1 (0xffffffff00000001)
	// AND negative carry (two outputs with lo = 0xffffffff, one input with hi = 2, lo = 0).
	const goldilocksPrime uint64 = 0xffffffff00000001
	actionHash := sha256.Sum256([]byte("goldilocks-test-action"))

	fullVec, pubVec := buildGoldilocksActionWitness(
		t,
		[]uint64{goldilocksPrime, 100},
		[]uint64{goldilocksPrime, 100},
		0,
		"USD",
		actionHash,
	)
	fullW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), gcs.GetNbSecretVariables(), fullVec)
	require.NoError(t, err)
	pubW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), 0, pubVec)
	require.NoError(t, err)

	proof, err := b.Prove(gcs, pk, fullW)
	require.NoError(t, err)
	t.Logf("GoldilocksActionCircuit(2,2,64) poseidon2 proof size: %d bytes (%.1f KiB)", len(proof), float64(len(proof))/1024)
	require.NoError(t, b.Verify(vk, proof, pubW))

	// Negative carry case: inputs = {2<<32, 2} (sumLo=2, sumHi=2), outputs = {0xffffffff, 0xffffffff + 4} (sumLo=0x100000001, c = -1).
	negFullVec, negPubVec := buildGoldilocksActionWitness(
		t,
		[]uint64{uint64(2) << 32, 2},
		[]uint64{0xffffffff, (uint64(1) << 32) + 3},
		0,
		"EUR",
		actionHash,
	)
	negFullW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), gcs.GetNbSecretVariables(), negFullVec)
	require.NoError(t, err)
	require.NoError(t, gcs.SPR.IsSolved(negFullW))
	_ = negPubVec

	// Tampered ActionHash must fail verification.
	badPub := append([]fr.Element(nil), pubVec...)
	one := fr.One()
	badPub[len(badPub)-1].Add(&badPub[len(badPub)-1], &one)
	badPubW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), 0, badPub)
	require.NoError(t, err)
	require.Error(t, b.Verify(vk, proof, badPubW))

	// Zero-value output must be rejected by circuit constraint.
	zeroFullVec, _ := buildGoldilocksActionWitness(
		t,
		[]uint64{50, 50},
		[]uint64{100, 0},
		0,
		"USD",
		actionHash,
	)
	zeroFullW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), gcs.GetNbSecretVariables(), zeroFullVec)
	require.NoError(t, err)
	require.Error(t, gcs.SPR.IsSolved(zeroFullW))

	// VK marshal/unmarshal round-trip via Setup + NewVerifyingKey.
	_, vkBytes, err := b.Setup(gcs)
	require.NoError(t, err)
	vk2, err := b.NewVerifyingKey(vkBytes)
	require.NoError(t, err)
	require.NoError(t, b.Verify(vk2, proof, pubW))

	// Regression test for B5: backend configured for WHIRLogInvRate=3 must reject
	// rate-2 VK bytes, rate-2 VK handle in Verify, and rate-2 PK handle in Prove.
	bRate3, err := backend.NewProofSystemBackendWithOptions(
		backend.SystemHyperPlonkGoldilocksJohnson,
		ecc.UNKNOWN,
		backend.BackendOptions{WHIRLogInvRate: 3},
	)
	require.NoError(t, err)
	_, err = bRate3.NewVerifyingKey(vkBytes)
	require.Error(t, err)
	require.Error(t, bRate3.Verify(vk, proof, pubW))
	_, err = bRate3.Prove(gcs, pk, fullW)
	require.Error(t, err)
}

func TestGoldilocksActionMultiOutputIssueExceedsMaxBits(t *testing.T) {
	// Regression test for B6: with MaxBits=16, two valid outputs of 50000 (< 2^16)
	// have TotalValue = PublicValueDelta = 100000 (> 2^16), which must be satisfiable.
	gcs, err := backend.CompileGoldilocks(circuit.NewGoldilocksActionCircuit(0, 2, 16))
	require.NoError(t, err)
	actionHash := sha256.Sum256([]byte("multi-output-issue-maxbits-16"))
	fullVec, _ := buildGoldilocksActionWitness(t, nil, []uint64{50000, 50000}, 100000, "USD", actionHash)
	fullW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), gcs.GetNbSecretVariables(), fullVec)
	require.NoError(t, err)
	require.NoError(t, gcs.SPR.IsSolved(fullW))
}

func BenchmarkGoldilocksAction2x2Poseidon2(b *testing.B) {
	bk, err := backend.NewProofSystemBackendWithOptions(
		backend.SystemHyperPlonkGoldilocksJohnson,
		ecc.UNKNOWN,
		backend.BackendOptions{WHIRLogInvRate: 2},
	)
	require.NoError(b, err)

	gcs, err := backend.CompileGoldilocks(circuit.NewGoldilocksActionCircuit(2, 2, 64))
	require.NoError(b, err)
	pk, vk, err := backend.SetupWithSRS(bk, gcs, nil)
	require.NoError(b, err)

	t := &testing.T{}
	actionHash := sha256.Sum256([]byte("bench-goldilocks-action"))
	fullVec, pubVec := buildGoldilocksActionWitness(t, []uint64{1000, 2000}, []uint64{1500, 1500}, 0, "USD", actionHash)
	fullW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), gcs.GetNbSecretVariables(), fullVec)
	require.NoError(b, err)
	pubW, err := backend.NewGoldilocksWitness(gcs.GetNbPublicVariables(), 0, pubVec)
	require.NoError(b, err)

	proof, err := bk.Prove(gcs, pk, fullW)
	require.NoError(b, err)
	require.NoError(b, bk.Verify(vk, proof, pubW))

	b.Run("Prove", func(b *testing.B) {
		b.ReportMetric(float64(len(proof)), "proof_bytes")
		b.ResetTimer()
		for range b.N {
			_, err := bk.Prove(gcs, pk, fullW)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Verify", func(b *testing.B) {
		b.ResetTimer()
		for range b.N {
			if err := bk.Verify(vk, proof, pubW); err != nil {
				b.Fatal(err)
			}
		}
	})
}
