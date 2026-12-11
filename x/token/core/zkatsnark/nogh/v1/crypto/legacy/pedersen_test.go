/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package legacy_test

import (
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/legacy"
)

func TestCheckPedersenPoint(t *testing.T) {
	_, _, g1Gen, _ := bls12381.Generators()
	gx := g1Gen.X.Bytes()
	gy := g1Gen.Y.Bytes()

	require.NoError(t, legacy.CheckPedersenPoint(gx[:], gy[:]))

	// Reject point at infinity (0, 0).
	zero := make([]byte, legacy.PedersenCoordinateSize)
	require.ErrorIs(t, legacy.CheckPedersenPoint(zero, zero), legacy.ErrNotOnCurve)

	// Reject off-curve point (0, 1).
	one := make([]byte, legacy.PedersenCoordinateSize)
	one[len(one)-1] = 1
	require.ErrorIs(t, legacy.CheckPedersenPoint(zero, one), legacy.ErrNotOnCurve)

	// Reject non-canonical coordinates.
	allFF := make([]byte, legacy.PedersenCoordinateSize)
	for i := range allFF {
		allFF[i] = 0xff
	}
	require.Error(t, legacy.CheckPedersenPoint(allFF, gy[:]))
	require.Error(t, legacy.CheckPedersenPoint(gx[:], allFF))
}
