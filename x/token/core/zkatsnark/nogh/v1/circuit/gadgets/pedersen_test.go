/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets_test

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

type pedersenNoteCircuit struct {
	Value      frontend.Variable
	TokenType  frontend.Variable
	Randomness frontend.Variable
	OutX       frontend.Variable `gnark:",public"`
	OutY       frontend.Variable `gnark:",public"`
	MaxBits    int
	VX, VY     *big.Int
	TX, TY     *big.Int
	RX, RY     *big.Int
}

func (c *pedersenNoteCircuit) Define(api frontend.API) error {
	ed, err := gadgets.NewEmbeddedEdwardsCurve(api)
	if err != nil {
		return err
	}
	vBits := api.ToBinary(c.Value, c.MaxBits)
	cv, err := gadgets.PedersenValueCommitBits(api, ed, c.VX, c.VY, c.RX, c.RY, vBits, c.Randomness)
	if err != nil {
		return err
	}
	tPt, err := gadgets.FixedBaseScalarMul(api, ed, c.TX, c.TY, c.TokenType)
	if err != nil {
		return err
	}
	cm := ed.Add(tPt, cv)
	api.AssertIsEqual(cm.X, c.OutX)
	api.AssertIsEqual(cm.Y, c.OutY)

	return nil
}

func TestPedersenGadget_CrossConsistencyAndConstraintCount(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BLS12_381, ecc.BN254} {
		t.Run(curve.String(), func(t *testing.T) {
			es, err := edwards.ForCurve(curve)
			require.NoError(t, err)
			vx, vy, tx, ty, rx, ry := es.GeneratorsBigInt()

			for _, maxBits := range []int{1, 16, 64} {
				tmpl := &pedersenNoteCircuit{
					MaxBits: maxBits,
					VX:      vx, VY: vy, TX: tx, TY: ty, RX: rx, RY: ry,
				}
				cs, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, tmpl)
				require.NoError(t, err)
				t.Logf("%s maxBits=%d: %d SCS constraints (commitments=%d)",
					curve, maxBits, cs.GetNbConstraints(), len(cs.GetCommitments().CommitmentIndexes()))
				require.Empty(t, cs.GetCommitments().CommitmentIndexes(), "must not emit api.Commit (PLONK-FRI compatibility)")

				for _, val := range []uint64{0, 1} {
					r, err := es.RandomScalar()
					require.NoError(t, err)
					tokBytes := poseidon2.TokenTypeBytes("USD")
					cmBytes := es.NoteCommit(val, tokBytes, r)
					outX, outY, err := es.CheckPointBytes(cmBytes)
					require.NoError(t, err)

					assignment := &pedersenNoteCircuit{
						Value:      val,
						TokenType:  new(big.Int).SetBytes(es.FieldElement(tokBytes)),
						Randomness: new(big.Int).SetBytes(r),
						OutX:       outX,
						OutY:       outY,
						MaxBits:    maxBits,
						VX:         vx, VY: vy, TX: tx, TY: ty, RX: rx, RY: ry,
					}
					require.NoError(t, test.IsSolved(tmpl, assignment, curve.ScalarField()))
				}
			}
		})
	}
}
