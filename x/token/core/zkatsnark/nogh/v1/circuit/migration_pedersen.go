/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
)

// PedersenMigrationCircuit is the specialized ZKAT-DLOG migration circuit used
// when PublicParams.CommitmentScheme == "pedersen".
//
// It proves the same BLS12-381 G1 Pedersen opening and range check as
// MigrationCircuit, and binds the redeemed Value to a Jubjub Pedersen value
// commitment (ValueCommitInX, ValueCommitInY) == Value·V + ValueSalt·R,
// reusing Value's bit decomposition from the G1 opening.
type PedersenMigrationCircuit struct {
	// Public inputs
	AdjustedCommitmentX emulated.Element[emulated.BLS12381Fp] `gnark:",public"`
	AdjustedCommitmentY emulated.Element[emulated.BLS12381Fp] `gnark:",public"`
	ValueCommitInX      frontend.Variable                     `gnark:",public"`
	ValueCommitInY      frontend.Variable                     `gnark:",public"`

	// Private inputs
	Value         frontend.Variable
	RandomnessPed frontend.Variable
	ValueSalt     frontend.Variable

	// Compile-time parameters
	MaxBits int
	PedG1X  *big.Int
	PedG1Y  *big.Int
	PedG2X  *big.Int
	PedG2Y  *big.Int
	GenVX   *big.Int
	GenVY   *big.Int
	GenRX   *big.Int
	GenRY   *big.Int
}

// Define encodes the PedersenMigrationCircuit constraints into the constraint system.
func (c *PedersenMigrationCircuit) Define(api frontend.API) error {
	vBits, err := defineLegacyPedersenOpening(
		api,
		&c.AdjustedCommitmentX, &c.AdjustedCommitmentY,
		c.Value, c.RandomnessPed,
		c.MaxBits,
		c.PedG1X, c.PedG1Y, c.PedG2X, c.PedG2Y,
	)
	if err != nil {
		return err
	}

	edCurve, err := gadgets.NewEmbeddedEdwardsCurve(api)
	if err != nil {
		return err
	}
	vx, vy, _, _, rx, ry, err := resolvePedersenGenerators(api, c.GenVX, c.GenVY, c.GenVX, c.GenVY, c.GenRX, c.GenRY)
	if err != nil {
		return err
	}

	vc, err := gadgets.PedersenValueCommitBits(api, edCurve, vx, vy, rx, ry, vBits, c.ValueSalt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(vc.X, c.ValueCommitInX)
	api.AssertIsEqual(vc.Y, c.ValueCommitInY)

	return nil
}
