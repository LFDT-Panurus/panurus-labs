/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package prover_test

import (
	"fmt"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/mimc"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils/dlogpp"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
)

type proverBenchEnv struct {
	pp           *pp.PublicParams
	proverParams *prepared.Prover
	verifier     *prepared.Verifier
	spendProver  *prover.SpendProver
	outputProver *prover.OutputProver
	orchestrator *prover.Orchestrator
	legacyDLog   *dlogsetup.PublicParams
	migProver    *prover.MigrationProver
}

func newProverBenchEnv(b *testing.B, target testutils.BenchmarkTarget, withMigration bool) *proverBenchEnv {
	b.Helper()

	p := pp.DefaultPublicParams()
	p.ProofSystem = target.ProofSystem
	p.Curve = target.Curve
	p.MaxBits = target.MaxBits
	p, err := setup.SetupAll(p)
	require.NoError(b, err)

	var legacy *dlogsetup.PublicParams
	if withMigration {
		legacy, err = dlogpp.Embed(p, dlogpp.DefaultCurve)
		require.NoError(b, err)
		p, err = setup.SetupMigration(p)
		require.NoError(b, err)
	}

	base, err := prepared.NewParams(p)
	require.NoError(b, err)
	proverParams, err := prepared.NewProverFrom(base)
	require.NoError(b, err)
	verifierParams, err := prepared.NewVerifierFrom(base)
	require.NoError(b, err)

	sp := prover.NewSpendProver(proverParams)
	op := prover.NewOutputProver(proverParams)
	orch := prover.NewOrchestrator(sp, op)

	var mp *prover.MigrationProver
	if withMigration {
		withMig, err := proverParams.WithMigration()
		require.NoError(b, err)
		mp, err = prover.NewMigrationProver(withMig)
		require.NoError(b, err)
		orch.SetMigrationProver(mp)
		proverParams = withMig
	}

	return &proverBenchEnv{
		pp:           p,
		proverParams: proverParams,
		verifier:     verifierParams,
		spendProver:  sp,
		outputProver: op,
		orchestrator: orch,
		legacyDLog:   legacy,
		migProver:    mp,
	}
}

func randomTypeRandomness(b *testing.B, curve ecc.ID) []byte {
	b.Helper()

	suite, err := mimc.ForCurve(curve)
	require.NoError(b, err)
	tr, err := suite.RandomFieldElement()
	require.NoError(b, err)

	return tr
}

func BenchmarkSpendProve(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			env := newProverBenchEnv(b, target, false)
			note, err := snarktoken.NewRandomNote(500, "USD", env.pp.Curve)
			require.NoError(b, err)
			tr := randomTypeRandomness(b, env.pp.Curve)
			witnessRes, err := prover.BuildSpendWitness(note, tr, env.pp)
			require.NoError(b, err)

			var proof []byte
			for b.Loop() {
				proof, err = env.spendProver.Prove(witnessRes.Assignment)
				require.NoError(b, err)
			}
			b.ReportMetric(float64(len(proof)), "proof_bytes")
		})
	}
}

func BenchmarkOutputProve(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			env := newProverBenchEnv(b, target, false)
			tr := randomTypeRandomness(b, env.pp.Curve)
			witnessRes, err := prover.BuildOutputWitness(500, "USD", env.pp, tr)
			require.NoError(b, err)

			var proof []byte
			for b.Loop() {
				proof, err = env.outputProver.Prove(witnessRes.Assignment)
				require.NoError(b, err)
			}
			b.ReportMetric(float64(len(proof)), "proof_bytes")
		})
	}
}

func migrationTargets(b *testing.B) []testutils.BenchmarkTarget {
	b.Helper()

	targets, err := testutils.BenchmarkTargets(mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	var eligible []testutils.BenchmarkTarget
	for _, target := range targets {
		if target.Curve == ecc.BLS12_381 && target.ProofSystem != "plonkfri" {
			eligible = append(eligible, target)
		}
	}
	if len(eligible) == 0 {
		b.Skip("migration benchmarks require BLS12_381 with groth16 or plonk")
	}

	return eligible
}

func BenchmarkMigrationProve(b *testing.B) {
	for _, target := range migrationTargets(b) {
		b.Run(target.Name(), func(b *testing.B) {
			env := newProverBenchEnv(b, target, true)
			ownerID, err := identity.WrapWithType(driver.X509IdentityType, []byte("alice"))
			require.NoError(b, err)
			minted, err := dlogpp.Mint(env.legacyDLog, ownerID, "USD", 500)
			require.NoError(b, err)
			opening, err := snarktoken.OpenDLogOutput(minted.Raw, minted.Metadata, env.legacyDLog)
			require.NoError(b, err)
			witnessRes, err := prover.BuildMigrationWitness(opening, env.pp)
			require.NoError(b, err)

			var proof []byte
			for b.Loop() {
				proof, err = env.migProver.Prove(witnessRes.Assignment)
				require.NoError(b, err)
			}
			b.ReportMetric(float64(len(proof)), "proof_bytes")
		})
	}
}

func BenchmarkSpendVerify(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			env := newProverBenchEnv(b, target, false)
			note, err := snarktoken.NewRandomNote(500, "USD", env.pp.Curve)
			require.NoError(b, err)
			tr := randomTypeRandomness(b, env.pp.Curve)
			witnessRes, err := prover.BuildSpendWitness(note, tr, env.pp)
			require.NoError(b, err)
			proof, err := env.spendProver.Prove(witnessRes.Assignment)
			require.NoError(b, err)

			w, err := frontend.NewWitness(witnessRes.Assignment, env.pp.Curve.ScalarField())
			require.NoError(b, err)
			pubW, err := w.Public()
			require.NoError(b, err)

			for b.Loop() {
				require.NoError(b, env.verifier.Backend().Verify(env.verifier.VKSpend(), proof, pubW))
			}
		})
	}
}

func BenchmarkOutputVerify(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			env := newProverBenchEnv(b, target, false)
			tr := randomTypeRandomness(b, env.pp.Curve)
			witnessRes, err := prover.BuildOutputWitness(500, "USD", env.pp, tr)
			require.NoError(b, err)
			proof, err := env.outputProver.Prove(witnessRes.Assignment)
			require.NoError(b, err)

			w, err := frontend.NewWitness(witnessRes.Assignment, env.pp.Curve.ScalarField())
			require.NoError(b, err)
			pubW, err := w.Public()
			require.NoError(b, err)

			for b.Loop() {
				require.NoError(b, env.verifier.Backend().Verify(env.verifier.VKOutput(), proof, pubW))
			}
		})
	}
}

func BenchmarkMigrationVerify(b *testing.B) {
	for _, target := range migrationTargets(b) {
		b.Run(target.Name(), func(b *testing.B) {
			env := newProverBenchEnv(b, target, true)
			ownerID, err := identity.WrapWithType(driver.X509IdentityType, []byte("alice"))
			require.NoError(b, err)
			minted, err := dlogpp.Mint(env.legacyDLog, ownerID, "USD", 500)
			require.NoError(b, err)
			opening, err := snarktoken.OpenDLogOutput(minted.Raw, minted.Metadata, env.legacyDLog)
			require.NoError(b, err)
			witnessRes, err := prover.BuildMigrationWitness(opening, env.pp)
			require.NoError(b, err)
			proof, err := env.migProver.Prove(witnessRes.Assignment)
			require.NoError(b, err)

			w, err := frontend.NewWitness(witnessRes.Assignment, env.pp.Curve.ScalarField())
			require.NoError(b, err)
			pubW, err := w.Public()
			require.NoError(b, err)

			for b.Loop() {
				require.NoError(b, env.verifier.Backend().Verify(env.verifier.VKMigration(), proof, pubW))
			}
		})
	}
}

func BenchmarkBuildIssueAction(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		env := newProverBenchEnv(b, target, false)
		for _, numOutputs := range []int{1, 2, 4, 8} {
			outputs := make([]prover.OutputRequest, numOutputs)
			for i := range outputs {
				outputs[i] = prover.OutputRequest{Value: 100, TokenType: "USD", Recipient: []byte("alice")}
			}
			b.Run(fmt.Sprintf("%s/out=%d", target.Name(), numOutputs), func(b *testing.B) {
				var rawLen int
				for b.Loop() {
					action, _, err := env.orchestrator.BuildIssueAction(b.Context(), []byte("issuer"), outputs, "USD", env.pp, nil)
					require.NoError(b, err)
					raw, err := action.Serialize()
					require.NoError(b, err)
					rawLen = len(raw)
				}
				b.ReportMetric(float64(rawLen), "action_bytes")
			})
		}
	}
}

func BenchmarkBuildTransferAction(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	fanouts := []struct {
		in  int
		out int
	}{
		{1, 1},
		{1, 2},
		{2, 2},
		{4, 2},
	}

	for _, target := range targets {
		env := newProverBenchEnv(b, target, false)
		for _, fo := range fanouts {
			inputs := make([]prover.SpendRequest, fo.in)
			for i := range inputs {
				note, err := snarktoken.NewRandomNote(100, "USD", env.pp.Curve)
				require.NoError(b, err)
				inputs[i] = prover.SpendRequest{Note: note}
			}
			outputs := make([]prover.OutputRequest, fo.out)
			totalIn := uint64(fo.in) * 100     // #nosec G115
			perOut := totalIn / uint64(fo.out) // #nosec G115
			rem := totalIn % uint64(fo.out)    // #nosec G115
			for i := range outputs {
				val := perOut
				if i == 0 {
					val += rem
				}
				outputs[i] = prover.OutputRequest{Value: val, TokenType: "USD", Recipient: []byte("bob")}
			}

			b.Run(fmt.Sprintf("%s/%din%dout", target.Name(), fo.in, fo.out), func(b *testing.B) {
				var rawLen int
				for b.Loop() {
					action, _, err := env.orchestrator.BuildTransferAction(b.Context(), inputs, outputs, "USD", env.pp, nil)
					require.NoError(b, err)
					raw, err := action.Serialize()
					require.NoError(b, err)
					rawLen = len(raw)
				}
				b.ReportMetric(float64(rawLen), "action_bytes")
			})
		}
	}
}

func BenchmarkBuildDLogUpgradeIssueAction(b *testing.B) {
	for _, target := range migrationTargets(b) {
		env := newProverBenchEnv(b, target, true)
		for _, numInputs := range []int{1, 2} {
			inputs := make([]prover.DLogUpgradeInput, numInputs)
			var total uint64
			ownerID, err := identity.WrapWithType(driver.X509IdentityType, []byte("alice"))
			require.NoError(b, err)
			for i := range inputs {
				val := uint64(100 + i*10) // #nosec G115
				total += val
				minted, err := dlogpp.Mint(env.legacyDLog, ownerID, "USD", val)
				require.NoError(b, err)
				opening, err := snarktoken.OpenDLogOutput(minted.Raw, minted.Metadata, env.legacyDLog)
				require.NoError(b, err)
				inputs[i] = prover.DLogUpgradeInput{
					ID:      token2.ID{TxId: "dlog-tx", Index: uint64(i)}, // #nosec G115
					Token:   minted.Raw,
					Opening: opening,
				}
			}
			outputs := []prover.OutputRequest{{Value: total, TokenType: "USD", Recipient: []byte("alice")}}

			b.Run(fmt.Sprintf("%s/%din1out", target.Name(), numInputs), func(b *testing.B) {
				var rawLen int
				for b.Loop() {
					action, _, err := env.orchestrator.BuildDLogUpgradeIssueAction(b.Context(), []byte("issuer"), inputs, outputs, "USD", env.pp, nil)
					require.NoError(b, err)
					raw, err := action.Serialize()
					require.NoError(b, err)
					rawLen = len(raw)
				}
				b.ReportMetric(float64(rawLen), "action_bytes")
			})
		}
	}
}

func BenchmarkProverSizes(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			env := newProverBenchEnv(b, target, false)
			note, err := snarktoken.NewRandomNote(100, "USD", env.pp.Curve)
			require.NoError(b, err)
			tr := randomTypeRandomness(b, env.pp.Curve)

			spendW, err := prover.BuildSpendWitness(note, tr, env.pp)
			require.NoError(b, err)
			spendProof, err := env.spendProver.Prove(spendW.Assignment)
			require.NoError(b, err)

			outputW, err := prover.BuildOutputWitness(100, "USD", env.pp, tr)
			require.NoError(b, err)
			outputProof, err := env.outputProver.Prove(outputW.Assignment)
			require.NoError(b, err)

			issueAct, _, err := env.orchestrator.BuildIssueAction(b.Context(), []byte("issuer"), []prover.OutputRequest{
				{Value: 100, TokenType: "USD", Recipient: []byte("alice")},
			}, "USD", env.pp, nil)
			require.NoError(b, err)
			issueRaw, err := issueAct.Serialize()
			require.NoError(b, err)

			note2, err := snarktoken.NewRandomNote(50, "USD", env.pp.Curve)
			require.NoError(b, err)
			transferAct, _, err := env.orchestrator.BuildTransferAction(
				b.Context(),
				[]prover.SpendRequest{{Note: note}, {Note: note2}},
				[]prover.OutputRequest{
					{Value: 80, TokenType: "USD", Recipient: []byte("bob")},
					{Value: 70, TokenType: "USD", Recipient: []byte("alice")},
				},
				"USD",
				env.pp,
				nil,
			)
			require.NoError(b, err)
			transferRaw, err := transferAct.Serialize()
			require.NoError(b, err)

			b.ReportMetric(float64(len(spendProof)), "spend_proof_bytes")
			b.ReportMetric(float64(len(outputProof)), "output_proof_bytes")
			b.ReportMetric(float64(len(issueRaw)), "issue_1out_bytes")
			b.ReportMetric(float64(len(transferRaw)), "transfer_2in2out_bytes")
			b.Logf("sizes: spend_proof=%dB output_proof=%dB issue_1out=%dB transfer_2in2out=%dB",
				len(spendProof), len(outputProof), len(issueRaw), len(transferRaw))

			for b.Loop() {
				_ = len(transferRaw)
			}
		})
	}
}
