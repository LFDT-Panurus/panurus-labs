/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package legacy holds checks on data that originates in the legacy zkatdlog
// driver, whose Pedersen commitments live on BLS12-381 G1 regardless of the
// curve a zkatsnark deployment is configured with.
package legacy

import (
	"math/big"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// PedersenCoordinateSize is the byte length of a G1 base-field coordinate.
const PedersenCoordinateSize = fp.Bytes

// ErrNotOnCurve is returned when a Pedersen commitment is not a valid G1 point.
var ErrNotOnCurve = errors.New("legacy: Pedersen commitment point not on BLS12-381 G1")

// CheckPedersenPoint fails unless x and y are canonical Fp elements and
// (x, y) is a non-infinity point in the BLS12-381 G1 prime-order subgroup.
func CheckPedersenPoint(x, y []byte) error {
	var px, py fp.Element
	if err := px.SetBytesCanonical(x); err != nil {
		return errors.Wrapf(err, "legacy: Pedersen X not canonical")
	}
	if err := py.SetBytesCanonical(y); err != nil {
		return errors.Wrapf(err, "legacy: Pedersen Y not canonical")
	}
	if p := (bls12381.G1Affine{X: px, Y: py}); p.IsInfinity() || !p.IsOnCurve() || !p.IsInSubGroup() {
		return ErrNotOnCurve
	}

	return nil
}

// AdjustPedersenCommitment computes C' = C - tokenTypePed · G0 on BLS12-381 G1,
// offloading the public type-generator scalar multiplication from MigrationCircuit.
// Returns an error if C or G0 is not a valid G1 point or if the adjusted point is
// the point at infinity.
func AdjustPedersenCommitment(pedX, pedY, g0X, g0Y, tokenTypePed *big.Int) (*big.Int, *big.Int, error) {
	if pedX == nil || pedY == nil || g0X == nil || g0Y == nil || tokenTypePed == nil {
		return nil, nil, errors.New("legacy: nil input to AdjustPedersenCommitment")
	}
	var cAff, g0Aff bls12381.G1Affine
	cAff.X.SetBigInt(pedX)
	cAff.Y.SetBigInt(pedY)
	if cAff.IsInfinity() || !cAff.IsOnCurve() || !cAff.IsInSubGroup() {
		return nil, nil, ErrNotOnCurve
	}
	g0Aff.X.SetBigInt(g0X)
	g0Aff.Y.SetBigInt(g0Y)
	if g0Aff.IsInfinity() || !g0Aff.IsOnCurve() || !g0Aff.IsInSubGroup() {
		return nil, nil, errors.Wrap(ErrNotOnCurve, "generator G0")
	}

	var cJac, t0Jac bls12381.G1Jac
	cJac.FromAffine(&cAff)
	t0Jac.FromAffine(&g0Aff)
	t0Jac.ScalarMultiplication(&t0Jac, tokenTypePed)
	cJac.SubAssign(&t0Jac)

	var adjAff bls12381.G1Affine
	adjAff.FromJacobian(&cJac)
	if adjAff.IsInfinity() {
		return nil, nil, errors.New("legacy: adjusted Pedersen commitment is point at infinity")
	}

	return adjAff.X.BigInt(new(big.Int)), adjAff.Y.BigInt(new(big.Int)), nil
}

// AdjustPedersenCommitmentShifted computes
//
//	C'' = C - tokenTypePed · G0 + 2^maxBits · G1
//
// on BLS12-381 G1. Offloading both the public type term (-tokenTypePed·G0) and
// the constant shift (+2^maxBits·G1) allows MigrationCircuit's short fixed-base
// comb for Value·G1 to use incomplete implicit-y additions across every window
// without any x-coordinate collision or AddUnified overhead.
func AdjustPedersenCommitmentShifted(
	pedX, pedY, g0X, g0Y, tokenTypePed, g1X, g1Y *big.Int,
	maxBits int,
) (*big.Int, *big.Int, error) {
	if pedX == nil || pedY == nil || g0X == nil || g0Y == nil || tokenTypePed == nil || g1X == nil || g1Y == nil {
		return nil, nil, errors.New("legacy: nil input to AdjustPedersenCommitmentShifted")
	}
	if maxBits <= 0 {
		return nil, nil, errors.Errorf("legacy: maxBits must be positive, got %d", maxBits)
	}
	var cAff, g0Aff, g1Aff bls12381.G1Affine
	cAff.X.SetBigInt(pedX)
	cAff.Y.SetBigInt(pedY)
	if cAff.IsInfinity() || !cAff.IsOnCurve() || !cAff.IsInSubGroup() {
		return nil, nil, ErrNotOnCurve
	}
	g0Aff.X.SetBigInt(g0X)
	g0Aff.Y.SetBigInt(g0Y)
	if g0Aff.IsInfinity() || !g0Aff.IsOnCurve() || !g0Aff.IsInSubGroup() {
		return nil, nil, errors.Wrap(ErrNotOnCurve, "generator G0")
	}
	g1Aff.X.SetBigInt(g1X)
	g1Aff.Y.SetBigInt(g1Y)
	if g1Aff.IsInfinity() || !g1Aff.IsOnCurve() || !g1Aff.IsInSubGroup() {
		return nil, nil, errors.Wrap(ErrNotOnCurve, "generator G1")
	}

	var cJac, t0Jac, s1Jac bls12381.G1Jac
	cJac.FromAffine(&cAff)
	t0Jac.FromAffine(&g0Aff)
	t0Jac.ScalarMultiplication(&t0Jac, tokenTypePed)
	cJac.SubAssign(&t0Jac)

	shift := new(big.Int).Lsh(big.NewInt(1), uint(maxBits))
	s1Jac.FromAffine(&g1Aff)
	s1Jac.ScalarMultiplication(&s1Jac, shift)
	cJac.AddAssign(&s1Jac)

	var adjAff bls12381.G1Affine
	adjAff.FromJacobian(&cJac)
	if adjAff.IsInfinity() {
		return nil, nil, errors.New("legacy: adjusted Pedersen commitment is point at infinity")
	}

	return adjAff.X.BigInt(new(big.Int)), adjAff.Y.BigInt(new(big.Int)), nil
}
