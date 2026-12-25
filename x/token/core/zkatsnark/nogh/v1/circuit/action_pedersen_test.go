/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit_test

import (
	"math/big"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/test"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/legacy"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

func TestPedersenActionCircuit_ValidTransferAndConstraints(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		t.Run(curve.String(), func(t *testing.T) {
			es, err := edwards.ForCurve(curve)
			require.NoError(t, err)

			tmpl := circuit.NewPedersenActionCircuit(2, 0, 2, 64)
			cs, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, tmpl)
			require.NoError(t, err)
			t.Logf("%s PedersenActionCircuit(2,0,2,64): %d SCS constraints (commitments=%d)",
				curve, cs.GetNbConstraints(), len(cs.GetCommitments().CommitmentIndexes()))
			require.Empty(t, cs.GetCommitments().CommitmentIndexes())

			tokBytes := poseidon2.TokenTypeBytes("USD")
			tokElem := new(big.Int).SetBytes(es.FieldElement(tokBytes))
			rIn0, err := es.RandomScalar()
			require.NoError(t, err)
			rIn1, err := es.RandomScalar()
			require.NoError(t, err)
			rOut0, err := es.RandomScalar()
			require.NoError(t, err)
			rOut1, err := es.RandomScalar()
			require.NoError(t, err)
			rType, err := es.RandomScalar()
			require.NoError(t, err)

			in0X, in0Y, err := es.CheckPointBytes(es.NoteCommit(60, tokBytes, rIn0))
			require.NoError(t, err)
			in1X, in1Y, err := es.CheckPointBytes(es.NoteCommit(40, tokBytes, rIn1))
			require.NoError(t, err)
			out0X, out0Y, err := es.CheckPointBytes(es.NoteCommit(75, tokBytes, rOut0))
			require.NoError(t, err)
			out1X, out1Y, err := es.CheckPointBytes(es.NoteCommit(25, tokBytes, rOut1))
			require.NoError(t, err)
			tcX, tcY, err := es.CheckPointBytes(es.TypeCommit(tokBytes, rType))
			require.NoError(t, err)

			assignment := &circuit.PedersenActionCircuit{
				CommitmentsInX:   []frontend.Variable{in0X, in1X},
				CommitmentsInY:   []frontend.Variable{in0Y, in1Y},
				CommitmentsOutX:  []frontend.Variable{out0X, out1X},
				CommitmentsOutY:  []frontend.Variable{out0Y, out1Y},
				TypeCommitmentX:  tcX,
				TypeCommitmentY:  tcY,
				PublicValueDelta: 0,
				ActionHashHi:     1,
				ActionHashLo:     2,
				InValues:         []frontend.Variable{60, 40},
				InRandomness:     []frontend.Variable{new(big.Int).SetBytes(rIn0), new(big.Int).SetBytes(rIn1)},
				OutValues:        []frontend.Variable{75, 25},
				OutRandomness:    []frontend.Variable{new(big.Int).SetBytes(rOut0), new(big.Int).SetBytes(rOut1)},
				TokenType:        tokElem,
				TypeRandomness:   new(big.Int).SetBytes(rType),
				MaxBits:          64,
			}
			require.NoError(t, test.IsSolved(tmpl, assignment, curve.ScalarField()))

			// Reject conservation violation
			bad := *assignment
			bad.PublicValueDelta = 1
			require.Error(t, test.IsSolved(tmpl, &bad, curve.ScalarField()))

			// Reject zero output
			badZero := *assignment
			badZero.OutValues = []frontend.Variable{100, 0}
			badZero.CommitmentsOutX = []frontend.Variable{out0X, out1X}
			require.Error(t, test.IsSolved(tmpl, &badZero, curve.ScalarField()))
		})
	}
}

func TestPedersenMigrationCircuit_ValidAndReject(t *testing.T) {
	gens := bbsGenerators()
	g0 := affine(t, gens[0])
	g1 := affine(t, gens[1])
	g2 := affine(t, gens[2])

	es, err := edwards.ForCurve(ecc.BLS12_381)
	require.NoError(t, err)
	vx, vy, _, _, rx, ry := es.GeneratorsBigInt()

	tmpl := &circuit.PedersenMigrationCircuit{
		MaxBits: migrationTestMaxBits,
		PedG1X:  g1.X.BigInt(new(big.Int)), PedG1Y: g1.Y.BigInt(new(big.Int)),
		PedG2X: g2.X.BigInt(new(big.Int)), PedG2Y: g2.Y.BigInt(new(big.Int)),
		GenVX: vx, GenVY: vy,
		GenRX: rx, GenRY: ry,
	}
	cs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, tmpl)
	require.NoError(t, err)
	t.Logf("PedersenMigrationCircuit(maxBits=%d): %d SCS constraints", migrationTestMaxBits, cs.GetNbConstraints())

	const val uint64 = 42
	tokTypePed := big.NewInt(7)
	bf := big.NewInt(1234567)

	// Build C = tokTypePed*G0 + val*G1 + bf*G2 on BLS12-381 G1.
	mc := mathlib.Curves[mathlib.BLS12_381_BBS_GURVY]
	cPt := gens[0].Mul(mc.NewZrFromInt(7))
	cPt.Add(gens[1].Mul(mc.NewZrFromInt(int64(val))))
	cPt.Add(gens[2].Mul(mc.NewZrFromInt(1234567)))
	cAff := affine(t, cPt)

	adjX, adjY, err := legacy.AdjustPedersenCommitmentShifted(
		cAff.X.BigInt(new(big.Int)), cAff.Y.BigInt(new(big.Int)),
		g0.X.BigInt(new(big.Int)), g0.Y.BigInt(new(big.Int)),
		tokTypePed,
		g1.X.BigInt(new(big.Int)), g1.Y.BigInt(new(big.Int)),
		migrationTestMaxBits,
	)
	require.NoError(t, err)

	salt, err := es.RandomScalar()
	require.NoError(t, err)
	vcX, vcY, err := es.CheckPointBytes(es.ValueCommitUint64(val, salt))
	require.NoError(t, err)

	assign := &circuit.PedersenMigrationCircuit{
		AdjustedCommitmentX: emulated.ValueOf[emulated.BLS12381Fp](adjX),
		AdjustedCommitmentY: emulated.ValueOf[emulated.BLS12381Fp](adjY),
		ValueCommitInX:      vcX,
		ValueCommitInY:      vcY,
		Value:               val,
		RandomnessPed:       bf,
		ValueSalt:           new(big.Int).SetBytes(salt),
		MaxBits:             migrationTestMaxBits,
		PedG1X:              g1.X.BigInt(new(big.Int)), PedG1Y: g1.Y.BigInt(new(big.Int)),
		PedG2X: g2.X.BigInt(new(big.Int)), PedG2Y: g2.Y.BigInt(new(big.Int)),
		GenVX: vx, GenVY: vy,
		GenRX: rx, GenRY: ry,
	}
	w, err := frontend.NewWitness(assign, ecc.BLS12_381.ScalarField())
	require.NoError(t, err)
	require.NoError(t, cs.IsSolved(w))

	// Wrong value commitment must fail.
	badVCX, badVCY, err := es.CheckPointBytes(es.ValueCommitUint64(val+1, salt))
	require.NoError(t, err)
	bad := *assign
	bad.ValueCommitInX = badVCX
	bad.ValueCommitInY = badVCY
	wBad, err := frontend.NewWitness(&bad, ecc.BLS12_381.ScalarField())
	require.NoError(t, err)
	require.Error(t, cs.IsSolved(wBad))
}

func TestPedersenActionCircuit_RejectsExcessiveMaxBits(t *testing.T) {
	c := &circuit.PedersenActionCircuit{
		CommitmentsOutX: make([]frontend.Variable, 1),
		CommitmentsOutY: make([]frontend.Variable, 1),
		OutValues:       make([]frontend.Variable, 1),
		OutRandomness:   make([]frontend.Variable, 1),
		MaxBits:         params.MaxAllowedBits + 1,
	}
	_, err := frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, c)
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds maximum allowed")
}
