/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package setup_test

import (
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils/dlogpp"
)

func newBasePP(target testutils.BenchmarkTarget) *pp.PublicParams {
	p := pp.DefaultPublicParams()
	p.ProofSystem = target.ProofSystem
	p.Curve = target.Curve
	p.MaxBits = target.MaxBits

	return p
}

func BenchmarkCompileSpendCircuit(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			p := newBasePP(target)
			for b.Loop() {
				cs, err := setup.CompileSpendCircuit(p)
				require.NoError(b, err)
				require.NotNil(b, cs)
			}
		})
	}
}

func BenchmarkCompileOutputCircuit(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			p := newBasePP(target)
			for b.Loop() {
				cs, err := setup.CompileOutputCircuit(p)
				require.NoError(b, err)
				require.NotNil(b, cs)
			}
		})
	}
}

func BenchmarkCompileMigrationCircuit(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	var eligible []testutils.BenchmarkTarget
	for _, target := range targets {
		if target.Curve == ecc.BLS12_381 && target.ProofSystem != "plonkfri" {
			eligible = append(eligible, target)
		}
	}
	if len(eligible) == 0 {
		b.Skip("migration circuit requires BLS12_381 with groth16 or plonk")
	}

	legacy, _, err := dlogpp.New(dlogpp.DefaultCurve)
	require.NoError(b, err)
	gens, err := setup.PedersenGeneratorCoordsFromDLog(legacy)
	require.NoError(b, err)

	for _, target := range eligible {
		b.Run(target.Name(), func(b *testing.B) {
			p := newBasePP(target)
			for b.Loop() {
				cs, err := setup.CompileMigrationCircuit(p, gens)
				require.NoError(b, err)
				require.NotNil(b, cs)
			}
		})
	}
}

func BenchmarkSetupAll(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			for b.Loop() {
				p := newBasePP(target)
				out, err := setup.SetupAll(p)
				require.NoError(b, err)
				require.NotEmpty(b, out.PKSpend)
			}
		})
	}
}

func BenchmarkSetupMigration(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	var eligible []testutils.BenchmarkTarget
	for _, target := range targets {
		if target.Curve == ecc.BLS12_381 && target.ProofSystem != "plonkfri" {
			eligible = append(eligible, target)
		}
	}
	if len(eligible) == 0 {
		b.Skip("migration setup requires BLS12_381 with groth16 or plonk")
	}

	_, rawLegacy, err := dlogpp.New(dlogpp.DefaultCurve)
	require.NoError(b, err)

	for _, target := range eligible {
		b.Run(target.Name(), func(b *testing.B) {
			for b.Loop() {
				p := newBasePP(target)
				p.LegacyDLogPublicParams = rawLegacy
				out, err := setup.SetupMigration(p)
				require.NoError(b, err)
				require.NotEmpty(b, out.PKMigration)
			}
		})
	}
}

func BenchmarkSetupSizes(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			p := newBasePP(target)
			spendCS, err := setup.CompileSpendCircuit(p)
			require.NoError(b, err)
			outputCS, err := setup.CompileOutputCircuit(p)
			require.NoError(b, err)
			p, err = setup.SetupAll(p)
			require.NoError(b, err)
			ppBytes, err := p.Serialize()
			require.NoError(b, err)

			b.ReportMetric(float64(spendCS.GetNbConstraints()), "spend_constraints")
			b.ReportMetric(float64(outputCS.GetNbConstraints()), "output_constraints")
			b.ReportMetric(float64(len(p.PKSpend)), "pk_spend_bytes")
			b.ReportMetric(float64(len(p.VKSpend)), "vk_spend_bytes")
			b.ReportMetric(float64(len(p.PKOutput)), "pk_output_bytes")
			b.ReportMetric(float64(len(p.VKOutput)), "vk_output_bytes")
			b.ReportMetric(float64(len(ppBytes)), "pp_bytes")

			b.Logf("constraints: spend=%d (pub=%d, sec=%d) output=%d (pub=%d, sec=%d)",
				spendCS.GetNbConstraints(), spendCS.GetNbPublicVariables(), spendCS.GetNbSecretVariables(),
				outputCS.GetNbConstraints(), outputCS.GetNbPublicVariables(), outputCS.GetNbSecretVariables())
			b.Logf("sizes: pp=%dB pk_spend=%dB vk_spend=%dB pk_output=%dB vk_output=%dB",
				len(ppBytes), len(p.PKSpend), len(p.VKSpend), len(p.PKOutput), len(p.VKOutput))

			for b.Loop() {
				_ = len(ppBytes)
			}
		})
	}
}
