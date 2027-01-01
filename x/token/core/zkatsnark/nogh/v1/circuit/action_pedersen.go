/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
)

// PedersenActionCircuit is the specialized variable-arity SNARK circuit used
// when PublicParams.CommitmentScheme == "pedersen".
//
// It enforces the exact same semantics as ActionCircuit, using embedded twisted
// Edwards Pedersen commitments (Jubjub on BLS12-381, Baby Jubjub on BN254):
//   - T_pt = TokenType · T is computed ONCE and shared across TypeCommitment
//     and every SNARK input / output NoteCommitment.
//   - NoteCommitment(v, t, r) = T_pt + v·V + r·R, reusing v's maxBits binary
//     range-check decomposition for v·V.
//   - TypeCommitment(t, r_t) = T_pt + r_t·R.
//   - MigValueCommit(v, s) = v·V + s·R.
//   - Conservation: Σ InValues + Σ MigValues + PublicValueDelta == Σ OutValues.
//   - Action binding: ActionHashHi, ActionHashLo are public inputs.
type PedersenActionCircuit struct {
	// Public inputs
	CommitmentsInX    []frontend.Variable `gnark:",public"`
	CommitmentsInY    []frontend.Variable `gnark:",public"`
	MigValueCommitInX []frontend.Variable `gnark:",public"`
	MigValueCommitInY []frontend.Variable `gnark:",public"`
	CommitmentsOutX   []frontend.Variable `gnark:",public"`
	CommitmentsOutY   []frontend.Variable `gnark:",public"`
	TypeCommitmentX   frontend.Variable   `gnark:",public"`
	TypeCommitmentY   frontend.Variable   `gnark:",public"`
	PublicValueDelta  frontend.Variable   `gnark:",public"`
	ActionHashHi      frontend.Variable   `gnark:",public"`
	ActionHashLo      frontend.Variable   `gnark:",public"`

	// Private inputs
	InValues       []frontend.Variable
	InRandomness   []frontend.Variable
	MigValues      []frontend.Variable
	MigSalts       []frontend.Variable
	OutValues      []frontend.Variable
	OutRandomness  []frontend.Variable
	TokenType      frontend.Variable
	TypeRandomness frontend.Variable

	// Compile-time parameters
	MaxBits int
	GenVX   *big.Int
	GenVY   *big.Int
	GenTX   *big.Int
	GenTY   *big.Int
	GenRX   *big.Int
	GenRY   *big.Int
}

// NewPedersenActionCircuit returns an empty PedersenActionCircuit sized for
// (snarkInArity, migInArity, outArity) and maxBits. Generators are derived from
// the compile-time curve automatically if left nil, or may be injected by setup.
func NewPedersenActionCircuit(snarkInArity, migInArity, outArity, maxBits int) *PedersenActionCircuit {
	return &PedersenActionCircuit{
		CommitmentsInX:    make([]frontend.Variable, snarkInArity),
		CommitmentsInY:    make([]frontend.Variable, snarkInArity),
		MigValueCommitInX: make([]frontend.Variable, migInArity),
		MigValueCommitInY: make([]frontend.Variable, migInArity),
		CommitmentsOutX:   make([]frontend.Variable, outArity),
		CommitmentsOutY:   make([]frontend.Variable, outArity),
		InValues:          make([]frontend.Variable, snarkInArity),
		InRandomness:      make([]frontend.Variable, snarkInArity),
		MigValues:         make([]frontend.Variable, migInArity),
		MigSalts:          make([]frontend.Variable, migInArity),
		OutValues:         make([]frontend.Variable, outArity),
		OutRandomness:     make([]frontend.Variable, outArity),
		MaxBits:           maxBits,
	}
}

func resolvePedersenGenerators(api frontend.API, vx, vy, tx, ty, rx, ry *big.Int) (
	outVX, outVY, outTX, outTY, outRX, outRY *big.Int, err error,
) {
	if vx != nil && vy != nil && tx != nil && ty != nil && rx != nil && ry != nil {
		return vx, vy, tx, ty, rx, ry, nil
	}
	eccID, err := gadgets.FieldToCurveID(api)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	es, err := edwards.ForCurve(eccID)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	outVX, outVY, outTX, outTY, outRX, outRY = es.GeneratorsBigInt()

	return outVX, outVY, outTX, outTY, outRX, outRY, nil
}

// Define encodes the PedersenActionCircuit constraints into the constraint system.
func (c *PedersenActionCircuit) Define(api frontend.API) error {
	snarkIn := len(c.CommitmentsInX)
	migIn := len(c.MigValueCommitInX)
	outArity := len(c.CommitmentsOutX)
	if snarkIn+migIn+outArity == 0 {
		return errors.New("pedersen action circuit: at least one input or output is required")
	}
	if len(c.CommitmentsInY) != snarkIn || len(c.InValues) != snarkIn || len(c.InRandomness) != snarkIn {
		return errors.Errorf("pedersen action circuit: snark input slice length mismatch")
	}
	if len(c.MigValueCommitInY) != migIn || len(c.MigValues) != migIn || len(c.MigSalts) != migIn {
		return errors.Errorf("pedersen action circuit: migration input slice length mismatch")
	}
	if len(c.CommitmentsOutY) != outArity || len(c.OutValues) != outArity || len(c.OutRandomness) != outArity {
		return errors.Errorf("pedersen action circuit: output slice length mismatch")
	}

	maxBits := c.MaxBits
	if maxBits <= 0 {
		maxBits = params.DefaultMaxBits
	}
	if maxBits > params.MaxAllowedBits {
		return errors.Errorf("pedersen action circuit: MaxBits %d exceeds maximum allowed %d", maxBits, params.MaxAllowedBits)
	}

	edCurve, err := gadgets.NewEmbeddedEdwardsCurve(api)
	if err != nil {
		return err
	}
	vx, vy, tx, ty, rx, ry, err := resolvePedersenGenerators(api, c.GenVX, c.GenVY, c.GenTX, c.GenTY, c.GenRX, c.GenRY)
	if err != nil {
		return err
	}

	// Compute T_pt = TokenType · T ONCE and reuse across TypeCommitment and all notes.
	tPt, err := gadgets.FixedBaseScalarMul(api, edCurve, tx, ty, c.TokenType)
	if err != nil {
		return err
	}

	var sumIn frontend.Variable = 0
	for i := range snarkIn {
		vBits := api.ToBinary(c.InValues[i], maxBits)
		cv, err := gadgets.PedersenValueCommitBits(api, edCurve, vx, vy, rx, ry, vBits, c.InRandomness[i])
		if err != nil {
			return err
		}
		cm := edCurve.Add(tPt, cv)
		api.AssertIsEqual(cm.X, c.CommitmentsInX[i])
		api.AssertIsEqual(cm.Y, c.CommitmentsInY[i])
		sumIn = api.Add(sumIn, c.InValues[i])
	}

	for k := range migIn {
		vBits := api.ToBinary(c.MigValues[k], maxBits)
		vc, err := gadgets.PedersenValueCommitBits(api, edCurve, vx, vy, rx, ry, vBits, c.MigSalts[k])
		if err != nil {
			return err
		}
		api.AssertIsEqual(vc.X, c.MigValueCommitInX[k])
		api.AssertIsEqual(vc.Y, c.MigValueCommitInY[k])
		sumIn = api.Add(sumIn, c.MigValues[k])
	}

	var sumOut frontend.Variable = 0
	for j := range outArity {
		vBits := api.ToBinary(c.OutValues[j], maxBits)
		api.AssertIsDifferent(c.OutValues[j], 0)
		cv, err := gadgets.PedersenValueCommitBits(api, edCurve, vx, vy, rx, ry, vBits, c.OutRandomness[j])
		if err != nil {
			return err
		}
		cm := edCurve.Add(tPt, cv)
		api.AssertIsEqual(cm.X, c.CommitmentsOutX[j])
		api.AssertIsEqual(cm.Y, c.CommitmentsOutY[j])
		sumOut = api.Add(sumOut, c.OutValues[j])
	}

	// Conservation: Σ InValues + Σ MigValues + PublicValueDelta == Σ OutValues
	api.AssertIsEqual(api.Add(sumIn, c.PublicValueDelta), sumOut)

	// Shared TypeCommitment = TokenType·T + TypeRandomness·R
	rtPt, err := gadgets.FixedBaseScalarMul(api, edCurve, rx, ry, c.TypeRandomness)
	if err != nil {
		return err
	}
	tc := edCurve.Add(tPt, rtPt)
	api.AssertIsEqual(tc.X, c.TypeCommitmentX)
	api.AssertIsEqual(tc.Y, c.TypeCommitmentY)

	return nil
}
