/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnark_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	zkatsnark "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1"
	zkatsnarkdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/driver/mock"
	benchmark2 "github.com/LFDT-Panurus/panurus/token/services/benchmark"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/token"
)

type issueBenchSetup struct {
	cfg *testutils.SetupConfiguration
	env *testutils.Env
}

var (
	issueSetupMu    sync.Mutex
	issueSetupCache = map[string]*issueBenchSetup{}
)

func getIssueBenchSetup(tb testing.TB, proofSystem string, curve ecc.ID, maxBits int, legacyDLog bool) *issueBenchSetup {
	tb.Helper()

	issueSetupMu.Lock()
	defer issueSetupMu.Unlock()

	key := fmt.Sprintf("%s/%s/%d/dlog=%v", proofSystem, curve, maxBits, legacyDLog)
	if s, ok := issueSetupCache[key]; ok {
		return s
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

	s := &issueBenchSetup{cfg: cfg, env: env}
	issueSetupCache[key] = s

	return s
}

func newMockIssueService(tb testing.TB, proofSystem string, curve ecc.ID, maxBits int) *zkatsnark.IssueService {
	tb.Helper()

	publicParams, orchestrator, val := setupOrchestratorFor(tb, proofSystem, curve, maxBits)
	ppm, err := common.NewPublicParamsManagerFromParams(publicParams)
	require.NoError(tb, err)

	ws := &mock.WalletService{}
	des := &mock.Deserializer{}
	des.GetAuditInfoReturns([]byte("audit"), nil)
	des.RecipientsReturns([]driver.Identity{[]byte("owner")}, nil)

	return zkatsnark.NewIssueService(
		logging.MustGetLogger(),
		ppm,
		ws,
		des,
		nil,
		nil,
		orchestrator,
		val,
	)
}

func newBenchAuditorService(tb testing.TB, cfg *testutils.SetupConfiguration, auditTokens map[string]*token.Token) *zkatsnark.AuditorService {
	tb.Helper()

	deserializer, err := zkatsnarkdriver.NewDeserializer(cfg.PP)
	require.NoError(tb, err)

	qe := &mock.QueryEngine{}
	qe.ListAuditTokensStub = func(_ context.Context, ids ...*token.ID) ([]*token.Token, error) {
		res := make([]*token.Token, len(ids))
		for i, id := range ids {
			tok, ok := auditTokens[id.String()]
			if !ok {
				return nil, fmt.Errorf("audit token not found: %s", id)
			}
			res[i] = tok
		}

		return res, nil
	}

	return zkatsnark.NewAuditorService(
		logging.MustGetLogger(),
		&upgradePPM{pp: cfg.PP},
		deserializer,
		qe,
		noop.NewTracerProvider(),
		common.AuditRetryConfig{NumRetries: 1},
		testutils.ResourceLimitsFor(cfg.ProofSystem),
	)
}

// BenchmarkIssueServiceIssue benchmarks IssueService.Issue across plain issuance
// output counts, fabtoken burn-and-re-issue, and ZKAT-DLOG migration.
func BenchmarkIssueServiceIssue(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	issuer := driver.Identity("issuer")
	for _, target := range targets {
		is := newMockIssueService(b, target.ProofSystem, target.Curve, target.MaxBits)

		for _, numOutputs := range []int{1, 2, 4} {
			values := make([]uint64, numOutputs)
			owners := make([][]byte, numOutputs)
			for i := range numOutputs {
				values[i] = uint64(100 + i) // #nosec G115
				owners[i] = []byte("alice")
			}

			b.Run(fmt.Sprintf("Plain/%s/out=%d", target.Name(), numOutputs), func(b *testing.B) {
				for b.Loop() {
					action, md, err := is.Issue(b.Context(), issuer, "ABC", values, owners, nil)
					require.NoError(b, err)
					require.NotNil(b, action)
					require.NotNil(b, md)
				}
			})
		}

		b.Run("FabtokenBurnAndReissue/"+target.Name(), func(b *testing.B) {
			setup := getIssueBenchSetup(b, target.ProofSystem, target.Curve, target.MaxBits, false)
			f, err := testutils.NewUpgradeFixture(setup.cfg, []string{"0x10", "0x20", "0x05"}, false)
			require.NoError(b, err)
			opts := &driver.IssueOptions{
				TokensUpgradeRequest: f.UpgradeRequest,
				Wallet:               f.IssuerWallet,
			}
			recipients := [][]byte{f.Recipient.ID}

			for b.Loop() {
				action, md, err := f.IssueService.Issue(b.Context(), nil, "", nil, recipients, opts)
				require.NoError(b, err)
				require.NotNil(b, action)
				require.NotNil(b, md)
			}
		})

		if target.Curve == ecc.BLS12_381 && target.ProofSystem != "plonkfri" {
			b.Run("DLogMigration/"+target.Name(), func(b *testing.B) {
				setup := getIssueBenchSetup(b, target.ProofSystem, target.Curve, target.MaxBits, true)
				f, err := testutils.NewDLogUpgradeFixture(setup.cfg, []uint64{100, 200})
				require.NoError(b, err)
				opts := &driver.IssueOptions{
					TokensUpgradeRequest: f.UpgradeRequest,
					Wallet:               f.IssuerWallet,
				}
				recipients := [][]byte{f.Recipient.ID}

				for b.Loop() {
					action, md, err := f.IssueService.Issue(b.Context(), nil, "", nil, recipients, opts)
					require.NoError(b, err)
					require.NotNil(b, action)
					require.NotNil(b, md)
				}
			})
		}
	}
}

type parallelIssueEnv struct {
	is     *zkatsnark.IssueService
	issuer driver.Identity
	values []uint64
	owners [][]byte
}

// TestParallelBenchmarkIssueServiceIssue measures concurrent IssueService.Issue throughput.
func TestParallelBenchmarkIssueServiceIssue(t *testing.T) {
	proofSystem, err := testutils.BenchmarkProofSystem()
	require.NoError(t, err)
	maxBits, err := testutils.BenchmarkMaxBits()
	require.NoError(t, err)

	_, _, cases, err := benchmark2.GenerateCasesWithDefaults()
	require.NoError(t, err)

	test := benchmark2.NewTest[*parallelIssueEnv](cases)
	test.RunBenchmark(t,
		func(c *benchmark2.Case) (*parallelIssueEnv, error) {
			curve, err := testutils.CurveFromCaseID(c.CurveID)
			if err != nil {
				return nil, err
			}
			is := newMockIssueService(t, proofSystem, curve, maxBits)
			values := make([]uint64, c.NumOutputs)
			owners := make([][]byte, c.NumOutputs)
			for i := range c.NumOutputs {
				values[i] = uint64(100 + i) // #nosec G115
				owners[i] = []byte("alice")
			}

			return &parallelIssueEnv{
				is:     is,
				issuer: driver.Identity("issuer"),
				values: values,
				owners: owners,
			}, nil
		},
		func(ctx context.Context, env *parallelIssueEnv) error {
			action, _, err := env.is.Issue(ctx, env.issuer, "ABC", env.values, env.owners, nil)
			if err != nil {
				return err
			}
			_, err = action.Serialize()

			return err
		},
	)
}

// BenchmarkAuditorCheck benchmarks AuditorService.AuditorCheck across issue,
// transfer, redeem, swap, fabtoken upgrade, and ZKAT-DLOG migration requests
// with real idemix(nym) and x509 identities.
func BenchmarkAuditorCheck(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		setup := getIssueBenchSetup(b, target.ProofSystem, target.Curve, target.MaxBits, false)
		env := setup.env

		cases := []struct {
			name   string
			tr     *driver.TokenRequest
			md     *driver.TokenRequestMetadata
			inputs map[string]*token.Token
			anchor string
		}{
			{"Issue", env.TRWithIssue, env.TRWithIssueMetadata, env.TRWithIssueInputs, env.TRWithIssueTxID},
			{"Transfer", env.TRWithTransfer, env.TRWithTransferMetadata, env.TRWithTransferInputs, env.TRWithTransferTxID},
			{"Redeem", env.TRWithRedeem, env.TRWithRedeemMetadata, env.TRWithRedeemInputs, env.TRWithRedeemTxID},
			{"Swap", env.TRWithSwap, env.TRWithSwapMetadata, env.TRWithSwapInputs, env.TRWithSwapTxID},
		}

		for _, tc := range cases {
			auditor := newBenchAuditorService(b, setup.cfg, tc.inputs)
			b.Run(fmt.Sprintf("%s/%s", tc.name, target.Name()), func(b *testing.B) {
				for b.Loop() {
					err := auditor.AuditorCheck(b.Context(), tc.tr, tc.md, driver.TokenRequestAnchor(tc.anchor))
					require.NoError(b, err)
				}
			})
		}

		b.Run("FabtokenUpgrade/"+target.Name(), func(b *testing.B) {
			f, err := testutils.NewUpgradeFixture(setup.cfg, []string{"0x10", "0x20"}, false)
			require.NoError(b, err)
			tr, md, err := f.Request()
			require.NoError(b, err)

			for b.Loop() {
				require.NoError(b, f.AuditorService.AuditorCheck(b.Context(), tr, md, "tx"))
			}
		})

		if target.Curve == ecc.BLS12_381 && target.ProofSystem != "plonkfri" {
			b.Run("DLogMigration/"+target.Name(), func(b *testing.B) {
				dlogSetup := getIssueBenchSetup(b, target.ProofSystem, target.Curve, target.MaxBits, true)
				f, err := testutils.NewDLogUpgradeFixture(dlogSetup.cfg, []uint64{100, 200})
				require.NoError(b, err)
				tr, md, err := f.Request()
				require.NoError(b, err)

				for b.Loop() {
					require.NoError(b, f.AuditorService.AuditorCheck(b.Context(), tr, md, "tx"))
				}
			})
		}
	}
}

var _ = pp.DefaultPublicParams
