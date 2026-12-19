/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package setup_test

import (
	"math/big"
	"sync"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils/dlogpp"
)

var (
	setupOnce sync.Once
	sharedPP  *pp.PublicParams
	setupErr  error
)

func setupSharedPP(t *testing.T) *pp.PublicParams {
	t.Helper()
	setupOnce.Do(func() {
		p := pp.DefaultPublicParams()
		var err error
		p, err = setup.SetupAll(p)
		if err != nil {
			setupErr = errors.Wrap(err, "shared setup.SetupAll")

			return
		}
		sharedPP = p
	})
	if setupErr != nil {
		t.Fatalf("shared setup failed: %v", setupErr)
	}

	return sharedPP
}

func validGens() setup.PedersenGeneratorCoords {
	var g0, g1, g2 bls12381.G1Affine
	g0.ScalarMultiplicationBase(big.NewInt(1))
	g1.ScalarMultiplicationBase(big.NewInt(2))
	g2.ScalarMultiplicationBase(big.NewInt(3))

	return setup.PedersenGeneratorCoords{
		G0X: g0.X.BigInt(new(big.Int)), G0Y: g0.Y.BigInt(new(big.Int)),
		G1X: g1.X.BigInt(new(big.Int)), G1Y: g1.Y.BigInt(new(big.Int)),
		G2X: g2.X.BigInt(new(big.Int)), G2Y: g2.Y.BigInt(new(big.Int)),
	}
}

func TestCompileActionCircuit_Success(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		p := pp.DefaultPublicParams()
		p.Curve = curve
		cs, err := setup.CompileActionCircuit(p, 1, 0, 2)
		require.NoError(t, err)
		require.Positive(t, cs.GetNbConstraints())
	}
}

func TestCompileActionCircuit_Errors(t *testing.T) {
	p := pp.DefaultPublicParams()
	_, err := setup.CompileActionCircuit(p, 0, 0, 0)
	require.Error(t, err)

	p.MaxBits = 0
	_, err = setup.CompileActionCircuit(p, 0, 0, 1)
	require.Error(t, err)

	p = pp.DefaultPublicParams()
	p.MaxBits = -1
	_, err = setup.CompileActionCircuit(p, 0, 0, 1)
	require.Error(t, err)

	p = pp.DefaultPublicParams()
	p.Curve = ecc.BW6_761
	_, err = setup.CompileActionCircuit(p, 0, 0, 1)
	require.Error(t, err)

	p = pp.DefaultPublicParams()
	p.ProofSystem = "invalid"
	_, err = setup.CompileActionCircuit(p, 0, 0, 1)
	require.Error(t, err)
}

func TestCompileMigrationCircuit_Success(t *testing.T) {
	p := pp.DefaultPublicParams()
	cs, err := setup.CompileMigrationCircuit(p, validGens())
	require.NoError(t, err)
	require.Positive(t, cs.GetNbConstraints(), "MigrationCircuit must have constraints")
}

func TestCompileMigrationCircuit_ZeroMaxBits_Error(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.MaxBits = 0
	_, err := setup.CompileMigrationCircuit(p, validGens())
	require.Error(t, err)
}

func TestSetupAll_PopulatesSRS(t *testing.T) {
	p := setupSharedPP(t)
	require.NotEmpty(t, p.PlonkSRS, "PlonkSRS must be populated after SetupAll")
}

func TestSetupAll_UnsupportedProofSystem_Error(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.ProofSystem = "invalid-proof-system"
	_, err := setup.SetupAll(p)
	require.Error(t, err)
}

func TestLoadKeyBytes_Errors(t *testing.T) {
	p := setupSharedPP(t)
	_, err := setup.LoadProvingKeyBytes(p, "nonexistent-circuit")
	require.Error(t, err)
	_, err = setup.LoadVerifyingKeyBytes(p, "nonexistent-circuit")
	require.Error(t, err)

	// SetupAll does NOT populate migration keys.
	_, err = setup.LoadProvingKeyBytes(p, setup.CircuitMigration)
	require.ErrorIs(t, err, setup.ErrMissingKey)
	_, err = setup.LoadVerifyingKeyBytes(p, setup.CircuitMigration)
	require.ErrorIs(t, err, setup.ErrMissingKey)
}

func TestSetupMigration_Success(t *testing.T) {
	p := pp.DefaultPublicParams()
	_, err := dlogpp.Embed(p, dlogpp.DefaultCurve)
	require.NoError(t, err)
	p, err = setup.SetupMigration(p)
	require.NoError(t, err)
	require.NotEmpty(t, p.PKMigration)
	require.NotEmpty(t, p.VKMigration)
	require.NoError(t, p.Validate())
}

func TestSetupMigration_NoLegacyDLog(t *testing.T) {
	_, err := setup.SetupMigration(pp.DefaultPublicParams())
	require.ErrorIs(t, err, pp.ErrNoLegacyDLog)
}

func TestPedersenGeneratorCoordsFromDLog(t *testing.T) {
	bbs, _, err := dlogpp.New(mathlib.BLS12_381_BBS_GURVY)
	require.NoError(t, err)
	plain, _, err := dlogpp.New(mathlib.BLS12_381_GURVY)
	require.NoError(t, err)

	gBBS, err := setup.PedersenGeneratorCoordsFromDLog(bbs)
	require.NoError(t, err)
	gPlain, err := setup.PedersenGeneratorCoordsFromDLog(plain)
	require.NoError(t, err)
	require.NotZero(t, gBBS.G0X.Cmp(gPlain.G0X), "BBS and plain BLS12-381 generators must differ")

	var want bls12381.G1Affine
	_, err = want.SetBytes(bbs.PedersenGenerators[1].Bytes())
	require.NoError(t, err)
	require.Zero(t, gBBS.G1X.Cmp(want.X.BigInt(new(big.Int))))
	require.Zero(t, gBBS.G1Y.Cmp(want.Y.BigInt(new(big.Int))))

	p := pp.DefaultPublicParams()
	p.LegacyDLogPublicParams, err = bbs.Serialize()
	require.NoError(t, err)
	fromPP, err := setup.MigrationGenerators(p)
	require.NoError(t, err)
	require.Equal(t, gBBS, fromPP)

	_, err = setup.PedersenGeneratorCoordsFromDLog(nil)
	require.Error(t, err)

	bn, _, err := dlogpp.New(mathlib.BN254)
	require.NoError(t, err)
	_, err = setup.PedersenGeneratorCoordsFromDLog(bn)
	require.Error(t, err)

	short := *bbs
	short.PedersenGenerators = bbs.PedersenGenerators[:2]
	_, err = setup.PedersenGeneratorCoordsFromDLog(&short)
	require.Error(t, err)
}

// TestCompileMigrationCircuit_RejectsBN254AndPlonkFRI checks that the
// migration circuit is only compiled over the BLS12-381 scalar field, and not
// with plonkfri or hyperplonk.
func TestCompileMigrationCircuit_RejectsBN254AndPlonkFRI(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.Curve = ecc.BN254
	_, err := setup.CompileMigrationCircuit(p, validGens())
	require.Error(t, err)

	p = pp.DefaultPublicParams()
	p.ProofSystem = "plonkfri"
	_, err = setup.CompileMigrationCircuit(p, validGens())
	require.Error(t, err)

	p = pp.DefaultPublicParams()
	p.ProofSystem = "hyperplonk"
	_, err = setup.CompileMigrationCircuit(p, validGens())
	require.Error(t, err)

	p = pp.DefaultPublicParams()
	_, err = setup.CompileMigrationCircuit(p, setup.PedersenGeneratorCoords{})
	require.Error(t, err, "missing generators")
}

func TestSetupAll_ZeroMaxBitsError(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.MaxBits = 0
	_, err := setup.SetupAll(p)
	require.Error(t, err)
}

func TestSetupAll_BN254_And_PlonkFRI(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.Curve = ecc.BN254
	p, err := setup.SetupAll(p)
	require.NoError(t, err)
	require.NotEmpty(t, p.PlonkSRS)

	pf := pp.DefaultPublicParams()
	pf.ProofSystem = "plonkfri"
	pf.Curve = ecc.BN254
	pf, err = setup.SetupAll(pf)
	require.NoError(t, err)
	require.Empty(t, pf.PlonkSRS)

	cs, err := setup.CompileActionCircuit(pf, 1, 0, 2)
	require.NoError(t, err)
	require.Positive(t, cs.GetNbConstraints())

	badPF := pp.DefaultPublicParams()
	badPF.ProofSystem = "plonkfri"
	badPF.Curve = ecc.BLS12_381
	_, err = setup.SetupAll(badPF)
	require.Error(t, err)
}

// ── HyperPlonk compile/setup tests ──────────────────────────────────────────

func hyperPlonkPP() *pp.PublicParams {
	p := pp.DefaultPublicParams()
	p.ProofSystem = "hyperplonk"
	p.Curve = ecc.BN254

	return p
}

func TestCompileCircuits_HyperPlonk_Success(t *testing.T) {
	cs, err := setup.CompileActionCircuit(hyperPlonkPP(), 1, 0, 2)
	require.NoError(t, err)
	require.Positive(t, cs.GetNbConstraints(), "HyperPlonk ActionCircuit must have constraints")
}

func TestSetupAll_HyperPlonk_Transparent(t *testing.T) {
	p, err := setup.SetupAll(hyperPlonkPP())
	require.NoError(t, err)
	require.Empty(t, p.PlonkSRS, "HyperPlonk is transparent and must not populate PlonkSRS")
}

func TestSetupAll_HyperPlonk_UnsupportedCurve_Error(t *testing.T) {
	p := pp.DefaultPublicParams()
	p.ProofSystem = "hyperplonk"
	p.Curve = ecc.BLS12_381
	_, err := setup.SetupAll(p)
	require.Error(t, err)
}
