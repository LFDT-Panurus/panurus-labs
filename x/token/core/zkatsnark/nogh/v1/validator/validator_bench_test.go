/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package validator_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
	"github.com/LFDT-Panurus/panurus/token/driver"
	benchmark2 "github.com/LFDT-Panurus/panurus/token/services/benchmark"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
)

type validatorBenchBundle struct {
	cfg *testutils.SetupConfiguration
	env *testutils.Env
}

var (
	valBenchMu    sync.Mutex
	valBenchCache = map[string]*validatorBenchBundle{}
)

func getValidatorBenchBundle(tb testing.TB, proofSystem string, curve ecc.ID, maxBits int, legacyDLog bool) *validatorBenchBundle {
	tb.Helper()

	valBenchMu.Lock()
	defer valBenchMu.Unlock()

	key := fmt.Sprintf("%s/%s/%d/dlog=%v", proofSystem, curve, maxBits, legacyDLog)
	if bundle, ok := valBenchCache[key]; ok {
		return bundle
	}

	cfgs, err := testutils.NewSetupConfigurationsWithParams(testutils.SetupParams{
		IdemixTestdataPath: idemixTestdataPath,
		CurveIDs:           []ecc.ID{curve},
		OwnerIdentityType:  idemixnym.IdentityType,
		ProofSystem:        proofSystem,
		MaxBits:            maxBits,
		LegacyDLog:         legacyDLog,
	})
	require.NoError(tb, err)

	cfg, err := cfgs.GetSetupConfigurationFor(curve, proofSystem)
	require.NoError(tb, err)

	env, err := testutils.NewEnv(cfg)
	require.NoError(tb, err)

	bundle := &validatorBenchBundle{cfg: cfg, env: env}
	valBenchCache[key] = bundle

	return bundle
}

func benchmarkEnvRequest(b *testing.B, selectReq func(*testutils.Env) (string, []byte)) {
	b.Helper()

	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			bundle := getValidatorBenchBundle(b, target.ProofSystem, target.Curve, target.MaxBits, false)
			txID, raw := selectReq(bundle.env)

			for b.Loop() {
				_, _, err := bundle.env.Engine.VerifyTokenRequestFromRaw(
					b.Context(),
					bundle.env.Ledger.GetState,
					driver.TokenRequestAnchor(txID),
					raw,
				)
				require.NoError(b, err)
			}
		})
	}
}

// BenchmarkValidatorIssue benchmarks VerifyTokenRequestFromRaw on an issue token request.
func BenchmarkValidatorIssue(b *testing.B) {
	benchmarkEnvRequest(b, func(env *testutils.Env) (string, []byte) {
		return env.TRWithIssueTxID, env.TRWithIssueRaw
	})
}

// BenchmarkValidatorRedeem benchmarks VerifyTokenRequestFromRaw on a redeem token request.
func BenchmarkValidatorRedeem(b *testing.B) {
	benchmarkEnvRequest(b, func(env *testutils.Env) (string, []byte) {
		return env.TRWithRedeemTxID, env.TRWithRedeemRaw
	})
}

// BenchmarkValidatorSwap benchmarks VerifyTokenRequestFromRaw on an atomic swap token request.
func BenchmarkValidatorSwap(b *testing.B) {
	benchmarkEnvRequest(b, func(env *testutils.Env) (string, []byte) {
		return env.TRWithSwapTxID, env.TRWithSwapRaw
	})
}

// BenchmarkValidatorFabtokenUpgrade benchmarks VerifyTokenRequestFromRaw on a
// burn-and-re-issue fabtoken upgrade request.
func BenchmarkValidatorFabtokenUpgrade(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			bundle := getValidatorBenchBundle(b, target.ProofSystem, target.Curve, target.MaxBits, false)
			f, err := testutils.NewUpgradeFixture(bundle.cfg, []string{"0x10", "0x20"}, false)
			require.NoError(b, err)
			signed, err := f.Sign("tx")
			require.NoError(b, err)
			raw, err := signed.Bytes()
			require.NoError(b, err)

			for b.Loop() {
				_, _, err := f.Validator.VerifyTokenRequestFromRaw(b.Context(), nil, driver.TokenRequestAnchor("tx"), raw)
				require.NoError(b, err)
			}
		})
	}
}

// BenchmarkValidatorDLogMigration benchmarks VerifyTokenRequestFromRaw on a
// ZKAT-DLOG migration upgrade issuance (BLS12-381, groth16/plonk).
func BenchmarkValidatorDLogMigration(b *testing.B) {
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

	for _, target := range eligible {
		b.Run(target.Name(), func(b *testing.B) {
			bundle := getValidatorBenchBundle(b, target.ProofSystem, target.Curve, target.MaxBits, true)
			f, err := testutils.NewDLogUpgradeFixture(bundle.cfg, []uint64{100, 200})
			require.NoError(b, err)
			signed, err := f.Sign("tx")
			require.NoError(b, err)
			raw, err := signed.Bytes()
			require.NoError(b, err)

			for b.Loop() {
				_, _, err := f.Validator.VerifyTokenRequestFromRaw(b.Context(), nil, driver.TokenRequestAnchor("tx"), raw)
				require.NoError(b, err)
			}
		})
	}
}

// TestParallelBenchmarkValidatorIssue measures concurrent issue validation throughput.
func TestParallelBenchmarkValidatorIssue(t *testing.T) {
	proofSystem, err := benchmarkProofSystem()
	require.NoError(t, err)
	maxBits, err := benchmarkMaxBits()
	require.NoError(t, err)

	_, _, cases, err := benchmark2.GenerateCasesWithDefaults()
	require.NoError(t, err)

	test := benchmark2.NewTest[*testutils.Env](cases)
	test.RunBenchmark(t,
		func(c *benchmark2.Case) (*testutils.Env, error) {
			curve, err := curveFromCaseID(c.CurveID)
			if err != nil {
				return nil, err
			}
			bundle := getValidatorBenchBundle(t, proofSystem, curve, maxBits, false)

			return bundle.env, nil
		},
		func(ctx context.Context, env *testutils.Env) error {
			_, _, err := env.Engine.VerifyTokenRequestFromRaw(
				ctx,
				env.Ledger.GetState,
				driver.TokenRequestAnchor(env.TRWithIssueTxID),
				env.TRWithIssueRaw,
			)

			return err
		},
	)
}

// BenchmarkValidatorSizes logs and reports serialized TokenRequest sizes across
// issue, transfer, redeem, swap, and fabtoken upgrade requests.
func BenchmarkValidatorSizes(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			bundle := getValidatorBenchBundle(b, target.ProofSystem, target.Curve, target.MaxBits, false)
			f, err := testutils.NewUpgradeFixture(bundle.cfg, []string{"0x10", "0x20"}, false)
			require.NoError(b, err)
			upgradeTR, err := f.Sign("tx")
			require.NoError(b, err)
			upgradeRaw, err := upgradeTR.Bytes()
			require.NoError(b, err)

			env := bundle.env
			b.ReportMetric(float64(len(env.TRWithIssueRaw)), "tr_issue_bytes")
			b.ReportMetric(float64(len(env.TRWithTransferRaw)), "tr_transfer_bytes")
			b.ReportMetric(float64(len(env.TRWithRedeemRaw)), "tr_redeem_bytes")
			b.ReportMetric(float64(len(env.TRWithSwapRaw)), "tr_swap_bytes")
			b.ReportMetric(float64(len(upgradeRaw)), "tr_fabtoken_upgrade_bytes")
			b.Logf("TokenRequest sizes: issue=%dB transfer=%dB redeem=%dB swap=%dB fabtoken_upgrade=%dB",
				len(env.TRWithIssueRaw), len(env.TRWithTransferRaw), len(env.TRWithRedeemRaw),
				len(env.TRWithSwapRaw), len(upgradeRaw))

			for b.Loop() {
				_ = len(env.TRWithTransferRaw)
			}
		})
	}
}
