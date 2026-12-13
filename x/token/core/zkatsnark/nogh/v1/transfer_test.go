/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnark_test

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"testing"

	mathlib "github.com/IBM/mathlib"
	zkatsnark "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/driver/mock"
	benchmark2 "github.com/LFDT-Panurus/panurus/token/services/benchmark"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

// MockTokenLoader is a mock implementation of the zkatsnark.TokenLoader interface.
type MockTokenLoader struct {
	LoadTokensStub func(ctx context.Context, ids []*token.ID) ([]common.LoadedToken[[]byte, []byte], error)
}

func (m *MockTokenLoader) LoadTokens(ctx context.Context, ids []*token.ID) ([]common.LoadedToken[[]byte, []byte], error) {
	return m.LoadTokensStub(ctx, ids)
}

type orchestratorBundle struct {
	pp           *pp.PublicParams
	orchestrator *prover.Orchestrator
	validator    *validator.Validator
}

// orchestratorBundles caches setupOrchestratorFor results by (proofSystem, curve, maxBits)
// because a real SetupAll takes seconds and can be shared across benchmark iterations.
var (
	orchestratorBundlesMu sync.Mutex
	orchestratorBundles   = map[string]*orchestratorBundle{}
)

func setupOrchestrator(tb testing.TB) (*pp.PublicParams, *prover.Orchestrator, *validator.Validator) {
	tb.Helper()

	return setupOrchestratorFor(tb, params.DefaultProofSystem, params.DefaultCurve, params.DefaultMaxBits)
}

func setupOrchestratorFor(tb testing.TB, proofSystem string, curve ecc.ID, maxBits int) (*pp.PublicParams, *prover.Orchestrator, *validator.Validator) {
	tb.Helper()

	orchestratorBundlesMu.Lock()
	defer orchestratorBundlesMu.Unlock()

	key := fmt.Sprintf("%s/%s/%d", proofSystem, curve, maxBits)
	if bundle, ok := orchestratorBundles[key]; ok {
		return bundle.pp, bundle.orchestrator, bundle.validator
	}

	p := pp.DefaultPublicParams()
	p.ProofSystem = proofSystem
	p.Curve = curve
	p.MaxBits = maxBits

	p, err := setup.SetupAll(p)
	require.NoError(tb, err)

	base, err := prepared.NewParams(p)
	require.NoError(tb, err)

	proverParams, err := prepared.NewProverFrom(base)
	require.NoError(tb, err)

	verifierParams, err := prepared.NewVerifierFrom(base)
	require.NoError(tb, err)

	val, err := validator.NewValidator(verifierParams, nil, testutils.ResourceLimitsFor(proofSystem))
	require.NoError(tb, err)

	spendProver := prover.NewSpendProver(proverParams)
	outputProver := prover.NewOutputProver(proverParams)
	orch := prover.NewOrchestrator(spendProver, outputProver)

	orchestratorBundles[key] = &orchestratorBundle{
		pp:           p,
		orchestrator: orch,
		validator:    val,
	}

	return p, orch, val
}

// BenchmarkTransferServiceTransfer benchmarks the Transfer method of the zkatsnark TransferService.
func BenchmarkTransferServiceTransfer(b *testing.B) {
	proofSystems, err := testutils.BenchmarkProofSystems()
	require.NoError(b, err)
	maxBits, err := testutils.BenchmarkMaxBits()
	require.NoError(b, err)

	_, _, cases, err := benchmark2.GenerateCasesWithDefaults()
	require.NoError(b, err)

	ran := 0
	for _, ps := range proofSystems {
		for _, tc := range cases {
			curve, err := testutils.CurveFromCaseID(tc.BenchmarkCase.CurveID)
			require.NoError(b, err)
			if !testutils.IsSupportedTarget(ps, curve) {
				continue
			}
			ran++
			publicParams, orchestrator, val := setupOrchestratorFor(b, ps, curve, maxBits)

			b.Run(fmt.Sprintf("%s/%s/bits%d", ps, tc.Name, maxBits), func(b *testing.B) {
				n := int(benchmark2.SetupSamples()) // #nosec G115
				if n == 0 {
					n = min(b.N, 1000)
				}
				env, err := newBenchmarkTransferEnv(n, tc.BenchmarkCase, publicParams, orchestrator, val)
				require.NoError(b, err)

				b.ResetTimer()
				i := 0
				for b.Loop() {
					e := env.Envs[i%len(env.Envs)]
					action, _, err := e.ts.Transfer(
						b.Context(),
						"an_anchor",
						nil,
						e.ids,
						e.outputs,
						nil,
					)
					require.NoError(b, err)
					require.NotNil(b, action)
					i++
				}
			})
		}
	}
	require.Positive(b, ran, "no supported (proof_system, curve) benchmark combinations")
}

// BenchmarkTransferServiceTransfer_FabtokenInPlace benchmarks spending legacy
// fabtoken outputs in place through TransferService.Transfer.
func BenchmarkTransferServiceTransfer_FabtokenInPlace(b *testing.B) {
	targets, err := testutils.BenchmarkTargets(mathlib.BN254, mathlib.BLS12_381_BBS_GURVY)
	require.NoError(b, err)

	for _, target := range targets {
		b.Run(target.Name(), func(b *testing.B) {
			cfgs, err := testutils.NewSetupConfigurationsWithParams(testutils.SetupParams{
				IdemixTestdataPath: idemixTestdataPath,
				CurveIDs:           []ecc.ID{target.Curve},
				OwnerIdentityType:  idemixnym.IdentityType,
				ProofSystem:        target.ProofSystem,
				MaxBits:            target.MaxBits,
			})
			require.NoError(b, err)
			cfg, err := cfgs.GetSetupConfigurationFor(target.Curve, target.ProofSystem)
			require.NoError(b, err)

			f, err := testutils.NewInPlaceFixture(cfg, []string{"0x10", "0x20"})
			require.NoError(b, err)
			outs := []*token.Token{{
				Owner:    f.Owner.ID,
				Type:     testutils.UpgradeTokenType,
				Quantity: "0x30",
			}}

			for b.Loop() {
				action, _, err := f.TransferService.Transfer(b.Context(), "an_anchor", nil, f.IDs, outs, nil)
				require.NoError(b, err)
				require.NotNil(b, action)
			}
		})
	}
}

// TestParallelBenchmarkTransferServiceTransfer runs the transfer benchmark in parallel.
func TestParallelBenchmarkTransferServiceTransfer(t *testing.T) {
	proofSystem, err := testutils.BenchmarkProofSystem()
	require.NoError(t, err)
	maxBits, err := testutils.BenchmarkMaxBits()
	require.NoError(t, err)

	_, _, cases, err := benchmark2.GenerateCasesWithDefaults()
	require.NoError(t, err)

	test := benchmark2.NewTest[*benchmarkTransferEnv](cases)
	test.RunBenchmark(t,
		func(c *benchmark2.Case) (*benchmarkTransferEnv, error) {
			curve, err := testutils.CurveFromCaseID(c.CurveID)
			if err != nil {
				return nil, err
			}
			publicParams, orchestrator, val := setupOrchestratorFor(t, proofSystem, curve, maxBits)

			return newBenchmarkTransferEnv(1, c, publicParams, orchestrator, val)
		},
		func(ctx context.Context, env *benchmarkTransferEnv) error {
			action, _, err := env.Envs[0].ts.Transfer(
				ctx,
				"an_anchor",
				nil,
				env.Envs[0].ids,
				env.Envs[0].outputs,
				nil,
			)
			if err != nil {
				return err
			}
			_, err = action.Serialize()

			return err
		},
	)
}

// transferEnv holds the environment for testing transfers, including the service, outputs, and IDs.
type transferEnv struct {
	ts      *zkatsnark.TransferService
	outputs []*token.Token
	ids     []*token.ID
}

// newTransferEnv creates a new transfer environment for a given benchmark case.
func newTransferEnv(benchmarkCase *benchmark2.Case, publicParams *pp.PublicParams, orchestrator *prover.Orchestrator, val *validator.Validator) (*transferEnv, error) {
	logger := logging.MustGetLogger("test")

	ppm, err := common.NewPublicParamsManagerFromParams(publicParams)
	if err != nil {
		return nil, err
	}

	ws := &mock.WalletService{}
	des := &mock.Deserializer{}
	des.GetAuditInfoReturns([]byte("audit"), nil)
	des.RecipientsReturns([]driver.Identity{[]byte("owner2")}, nil)
	tokensService := &mock.TokensService{}
	tl := &MockTokenLoader{}

	outputs := make([]*token.Token, benchmarkCase.NumOutputs)
	for i := range outputs {
		outputs[i] = &token.Token{
			Owner:    []byte("owner2"),
			Type:     "ABC",
			Quantity: token.NewQuantityFromUInt64(uint64(i)*10 + 10).Hex(),
		}
	}

	ids := make([]*token.ID, benchmarkCase.NumInputs)
	loadedTokens := make([]common.LoadedToken[[]byte, []byte], benchmarkCase.NumInputs)
	for i := range ids {
		ids[i] = &token.ID{TxId: strconv.Itoa(i), Index: 0}

		note, err := snarktoken.NewRandomNote(uint64(i)*10+10, "ABC", publicParams.Curve)
		if err != nil {
			return nil, err
		}
		noteBytes, err := note.Serialize()
		if err != nil {
			return nil, err
		}

		outputDesc := &snarktoken.OutputDescription{Recipient: []byte("owner1")}
		outputBytes, err := outputDesc.Serialize()
		if err != nil {
			return nil, err
		}

		loadedTokens[i] = common.LoadedToken[[]byte, []byte]{
			TokenFormat: "zkatsnark",
			Token:       outputBytes,
			Metadata:    noteBytes,
		}
	}
	tl.LoadTokensStub = func(ctx context.Context, ids []*token.ID) ([]common.LoadedToken[[]byte, []byte], error) {
		return loadedTokens, nil
	}

	ts := zkatsnark.NewTransferService(
		logger,
		ppm,
		ws,
		tl,
		des,
		noop.NewTracerProvider(),
		tokensService,
		orchestrator,
		val,
	)

	return &transferEnv{
		ts:      ts,
		outputs: outputs,
		ids:     ids,
	}, nil
}

// benchmarkTransferEnv holds a collection of transfer environments for benchmarking.
type benchmarkTransferEnv struct {
	Envs []*transferEnv
}

// newBenchmarkTransferEnv creates a new benchmark transfer environment with 'n' transfer environments.
func newBenchmarkTransferEnv(n int, benchmarkCase *benchmark2.Case, publicParams *pp.PublicParams, orchestrator *prover.Orchestrator, val *validator.Validator) (*benchmarkTransferEnv, error) {
	envs := make([]*transferEnv, n)
	for i := range n {
		env, err := newTransferEnv(benchmarkCase, publicParams, orchestrator, val)
		if err != nil {
			return nil, err
		}
		envs[i] = env
	}

	return &benchmarkTransferEnv{Envs: envs}, nil
}
