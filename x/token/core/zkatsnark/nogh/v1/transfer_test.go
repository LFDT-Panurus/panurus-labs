/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnark_test

import (
	"context"
	"flag"
	"strconv"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"

	zkatsnark "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	zkatsnarkdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver/mock"
	benchmark2 "github.com/LFDT-Panurus/panurus/token/services/benchmark"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/token"
)

// MockTokenLoader is a mock implementation of the zkatsnark.TokenLoader interface.
type MockTokenLoader struct {
	LoadTokensStub func(ctx context.Context, ids []*token.ID) ([]common.LoadedToken[[]byte, []byte], error)
}

func (m *MockTokenLoader) LoadTokens(ctx context.Context, ids []*token.ID) ([]common.LoadedToken[[]byte, []byte], error) {
	return m.LoadTokensStub(ctx, ids)
}

var (
	benchProofSystem      = flag.String("proof_system", "", "ZK proof system to benchmark: plonk, plonkfri, hyperplonk or hyperplonk-johnson (default plonk)")
	benchCommitmentScheme = flag.String("commitment_scheme", "", "commitment scheme to benchmark: poseidon2, mimc, sha256, sha3, keccak256 or pedersen (default poseidon2)")
	benchUseLookups       = flag.Bool("lookups", false, "enable LogUp lookup tables for in-circuit SHA-256 (supported by plonk, hyperplonk, hyperplonk-johnson)")
	benchNativeLookups    = flag.Bool("native_lookups", false, "enable native LogUp-GKR lookup tables for in-circuit SHA-256 (supported by hyperplonk, hyperplonk-johnson; mutually exclusive with -lookups)")
	benchWHIRLogInvRate   = flag.Int("whir_log_inv_rate", 0, "override WHIR log2(1/ρ) for hyperplonk / hyperplonk-johnson (0 = default 3; supported: 1, 2, 3)")
	benchMaskPool         = flag.Int("mask_pool", 0, "optional offline WHIR mask pool capacity for hyperplonk (0 = disabled)")
	benchOctopus          = flag.Bool("octopus", true, "Octopus batched Merkle multi-proofs (versionV9/v11/v12/v13 compact wire format) for hyperplonk")
	benchBatchedStatement = flag.Bool("batched_statement", true, "single-absorb batched WHIR statement binding (versionV12/v13 wire format) for hyperplonk")
	benchLocalVK          = flag.Bool("local_vk", false, "omit Round-0 tree-0 VK leaves/co-paths on pinned arities (versionV13 local-VK wire format) for hyperplonk")
	benchMaxFinalVars     = flag.Int("max_final_vars", 0, "override WHIR MaxFinalVars early-stopping threshold for hyperplonk (0 = default 3)")
	benchMaxProvers       = flag.Int("max_provers", 0, "optional proveSem admission cap for hyperplonk (0 = GOMAXPROCS)")
)

func benchmarkProofSystem() (string, error) {
	str := *benchProofSystem
	if len(str) == 0 {
		return setup.ProofSystemPlonk, nil
	}

	return setup.ParseProofSystem(str)
}

func benchmarkCommitmentScheme() (string, error) {
	str := *benchCommitmentScheme
	if len(str) == 0 {
		return setup.CommitmentPoseidon2, nil
	}

	return setup.ParseCommitmentScheme(str)
}

func curveFromCaseID(id mathlib.CurveID) (ecc.ID, error) {
	switch id {
	case mathlib.BN254:
		return ecc.BN254, nil
	case mathlib.BLS12_381, mathlib.BLS12_381_GURVY, mathlib.BLS12_381_BBS, mathlib.BLS12_381_BBS_GURVY:
		return ecc.BLS12_381, nil
	default:
		return 0, errors.Errorf("unsupported curve ID [%d] for zkatsnark benchmarks: want BN254 or a BLS12_381 variant", id)
	}
}

// transferBenchmarkConfigurations builds one testutils.SetupConfigurations per
// distinct bit width selected by the benchmark cases (-bits, -curves,
// -proof_system, and -commitment_scheme).
func transferBenchmarkConfigurations(cases []benchmark2.TestCase) (map[uint64]*testutils.SetupConfigurations, error) {
	backend.SetHyperPlonkMaskPoolCapacity(*benchMaskPool)
	backend.SetHyperPlonkOctopusProofs(*benchOctopus)
	backend.SetHyperPlonkBatchedStatement(*benchBatchedStatement)
	backend.SetHyperPlonkLocalVKProofs(*benchLocalVK)
	if err := backend.SetHyperPlonkDefaultMaxFinalVars(*benchMaxFinalVars); err != nil {
		return nil, err
	}
	backend.SetHyperPlonkMaxConcurrentProvers(*benchMaxProvers)
	proofSystem, err := benchmarkProofSystem()
	if err != nil {
		return nil, err
	}
	hashFunction, err := benchmarkCommitmentScheme()
	if err != nil {
		return nil, err
	}

	curvesByBits := map[uint64][]ecc.ID{}
	seen := map[uint64]map[ecc.ID]struct{}{}
	for _, tc := range cases {
		curve, err := curveFromCaseID(tc.BenchmarkCase.CurveID)
		if err != nil {
			return nil, err
		}
		bits := tc.BenchmarkCase.Bits
		if bits == 0 || bits > 64 {
			return nil, errors.Errorf("unsupported bit width [%d]: want 1..64", bits)
		}
		if seen[bits] == nil {
			seen[bits] = map[ecc.ID]struct{}{}
		}
		if _, ok := seen[bits][curve]; ok {
			continue
		}
		seen[bits][curve] = struct{}{}
		curvesByBits[bits] = append(curvesByBits[bits], curve)
	}

	configs := make(map[uint64]*testutils.SetupConfigurations, len(curvesByBits))
	for bits, curves := range curvesByBits {
		cfg, err := testutils.NewSetupConfigurationsWithParams(testutils.SetupParams{
			IdemixTestdataPath: idemixTestdataPath,
			CurveIDs:           curves,
			OwnerIdentityType:  idemixnym.IdentityType,
			ProofSystem:        proofSystem,
			CommitmentScheme:   hashFunction,
			UseLookups:         *benchUseLookups,
			NativeLookups:      *benchNativeLookups,
			WHIRLogInvRate:     *benchWHIRLogInvRate,
			MaxBits:            int(bits), // #nosec G115 -- bounded to 1..64 above
		})
		if err != nil {
			return nil, err
		}
		configs[bits] = cfg
	}

	return configs, nil
}

// BenchmarkTransferServiceTransfer benchmarks the Transfer method of the zkatsnark TransferService.
func BenchmarkTransferServiceTransfer(b *testing.B) {
	_, _, cases, err := benchmark2.GenerateCasesWithDefaults()
	require.NoError(b, err)
	configurations, err := transferBenchmarkConfigurations(cases)
	require.NoError(b, err)

	for _, tc := range cases {
		b.Run(tc.Name, func(b *testing.B) {
			n := int(benchmark2.SetupSamples()) // #nosec G115
			if n == 0 {
				n = min(b.N, 1000)
			}
			env, err := newBenchmarkTransferEnv(n, tc.BenchmarkCase, configurations)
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

// TestParallelBenchmarkTransferServiceTransfer runs the transfer benchmark in parallel.
func TestParallelBenchmarkTransferServiceTransfer(t *testing.T) {
	_, _, cases, err := benchmark2.GenerateCasesWithDefaults()
	require.NoError(t, err)
	configurations, err := transferBenchmarkConfigurations(cases)
	require.NoError(t, err)

	test := benchmark2.NewTest[*benchmarkTransferEnv](cases)
	test.RunBenchmark(t,
		func(c *benchmark2.Case) (*benchmarkTransferEnv, error) {
			return newBenchmarkTransferEnv(1, c, configurations)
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

// TestBenchmarkTransferServiceEnvMatchesCase verifies that the TransferService
// benchmark harness honors CurveID, Bits, NumInputs, and NumOutputs (including
// asymmetric arities) and produces a verifiable TransferAction with valid
// on-ledger input OutputDescriptions.
func TestBenchmarkTransferServiceEnvMatchesCase(t *testing.T) {
	tc := benchmark2.TestCase{
		Name: "32bits/BN254/2in/3out",
		BenchmarkCase: &benchmark2.Case{
			Bits:       32,
			CurveID:    mathlib.BN254,
			NumInputs:  2,
			NumOutputs: 3,
			Workers:    1,
		},
	}
	configurations, err := transferBenchmarkConfigurations([]benchmark2.TestCase{tc})
	require.NoError(t, err)

	env, err := newTransferEnv(tc.BenchmarkCase, configurations)
	require.NoError(t, err)
	require.Equal(t, ecc.BN254, env.ts.PublicParametersManager.PublicParams().Curve)
	require.Equal(t, 32, env.ts.PublicParametersManager.PublicParams().MaxBits)

	action, meta, err := env.ts.Transfer(t.Context(), "an_anchor", nil, env.ids, env.outputs, nil)
	require.NoError(t, err)
	require.NotNil(t, action)

	ta, ok := action.(*snarktoken.TransferAction)
	require.True(t, ok)
	require.Len(t, ta.Inputs, 2)
	require.Len(t, ta.InputIDs, 2)
	require.Len(t, ta.InputTokens, 2)
	require.Len(t, ta.Outputs, 3)

	for i, rawIn := range ta.InputTokens {
		inDesc, err := snarktoken.DeserializeOutputDescription(rawIn)
		require.NoError(t, err)
		require.Equal(t, ta.Inputs[i].CommitmentIn, inDesc.CommitmentOut)
		require.NotEmpty(t, inDesc.Recipient)
	}

	require.NoError(t, env.ts.VerifyTransfer(t.Context(), action, meta.Outputs))
}

// transferEnv holds the environment for testing transfers, including the service, outputs, and IDs.
type transferEnv struct {
	ts      *zkatsnark.TransferService
	outputs []*token.Token
	ids     []*token.ID
}

// newTransferEnv creates a new transfer environment for a given benchmark case.
func newTransferEnv(benchmarkCase *benchmark2.Case, configurations map[uint64]*testutils.SetupConfigurations) (*transferEnv, error) {
	if benchmarkCase.NumInputs <= 0 {
		return nil, errors.Errorf("invalid number of inputs [%d]", benchmarkCase.NumInputs)
	}
	if benchmarkCase.NumOutputs <= 0 {
		return nil, errors.Errorf("invalid number of outputs [%d]", benchmarkCase.NumOutputs)
	}

	proofSystem, err := benchmarkProofSystem()
	if err != nil {
		return nil, err
	}
	curve, err := curveFromCaseID(benchmarkCase.CurveID)
	if err != nil {
		return nil, err
	}
	byBits, ok := configurations[benchmarkCase.Bits]
	if !ok {
		return nil, errors.Errorf("setup configuration not found for [%d] bits", benchmarkCase.Bits)
	}
	configuration, err := byBits.GetSetupConfigurationFor(curve, proofSystem)
	if err != nil {
		return nil, err
	}

	publicParams := configuration.PP
	logger := logging.MustGetLogger("test")

	ppm, err := common.NewPublicParamsManagerFromParams(publicParams)
	if err != nil {
		return nil, err
	}

	deserializer, err := zkatsnarkdriver.NewDeserializer(publicParams)
	if err != nil {
		return nil, err
	}

	val, err := validator.NewValidator(configuration.Verifier, deserializer, testutils.ResourceLimitsFor(configuration.ProofSystem))
	if err != nil {
		return nil, err
	}

	ws := &mock.WalletService{}
	ws.GetAuditInfoReturns(configuration.OwnerIdentity.AuditInfo, nil)
	tokensService := &mock.TokensService{}
	tl := &MockTokenLoader{}

	baseValue := uint64(max(500, benchmarkCase.NumOutputs))
	inValues := make([]uint64, benchmarkCase.NumInputs)
	var sumInputs uint64
	for i := range inValues {
		v := uint64(i*10) + baseValue
		inValues[i] = v
		sumInputs += v
	}

	outputValue := sumInputs / uint64(benchmarkCase.NumOutputs)
	outValues := make([]uint64, benchmarkCase.NumOutputs)
	var sumOutputs uint64
	for i := range outValues {
		outValues[i] = outputValue
		sumOutputs += outputValue
	}
	if delta := sumInputs - sumOutputs; delta > 0 {
		outValues[0] += delta
	}

	ownerID := configuration.OwnerIdentity.ID
	outputs := make([]*token.Token, benchmarkCase.NumOutputs)
	for i := range outputs {
		outputs[i] = &token.Token{
			Owner:    ownerID,
			Type:     "ABC",
			Quantity: token.NewQuantityFromUInt64(outValues[i]).Hex(),
		}
	}

	ids := make([]*token.ID, benchmarkCase.NumInputs)
	loadedTokens := make([]common.LoadedToken[[]byte, []byte], benchmarkCase.NumInputs)
	for i := range ids {
		ids[i] = &token.ID{TxId: strconv.Itoa(i), Index: 0}

		note, err := snarktoken.NewRandomNote(inValues[i], "ABC", publicParams.Curve)
		if err != nil {
			return nil, err
		}
		noteBytes, err := note.Serialize()
		if err != nil {
			return nil, err
		}
		cm, err := note.Commitment(publicParams.Curve, publicParams.CommitmentScheme)
		if err != nil {
			return nil, err
		}

		outputDesc := &snarktoken.OutputDescription{
			CommitmentOut: cm,
			Recipient:     ownerID,
		}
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
		deserializer,
		noop.NewTracerProvider(),
		tokensService,
		configuration.Orchestrator,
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
func newBenchmarkTransferEnv(n int, benchmarkCase *benchmark2.Case, configurations map[uint64]*testutils.SetupConfigurations) (*benchmarkTransferEnv, error) {
	envs := make([]*transferEnv, n)
	for i := range n {
		env, err := newTransferEnv(benchmarkCase, configurations)
		if err != nil {
			return nil, err
		}
		envs[i] = env
	}

	return &benchmarkTransferEnv{Envs: envs}, nil
}
