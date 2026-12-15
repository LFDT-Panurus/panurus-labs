/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package edwards_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
)

// FuzzCheckPointBytes fuzzes untrusted 64-byte Edwards point decoding on both
// Jubjub (BLS12-381) and Baby Jubjub (BN254).
func FuzzCheckPointBytes(f *testing.F) {
	blsSuite, err := edwards.ForCurve(ecc.BLS12_381)
	if err != nil {
		f.Fatal(err)
	}
	bnSuite, err := edwards.ForCurve(ecc.BN254)
	if err != nil {
		f.Fatal(err)
	}

	// Seed valid points, empty, truncated, off-curve, and all-0xff inputs.
	f.Add(blsSuite.ZeroValueCommit())
	f.Add(bnSuite.ZeroValueCommit())
	f.Add(blsSuite.NoteCommit(42, []byte("USD"), []byte{1}))
	f.Add(bnSuite.NoteCommit(42, []byte("USD"), []byte{1}))
	f.Add([]byte{})
	f.Add(make([]byte, 32))
	f.Add(make([]byte, 64))
	allFF := make([]byte, 64)
	for i := range allFF {
		allFF[i] = 0xff
	}
	f.Add(allFF)

	f.Fuzz(func(_ *testing.T, raw []byte) {
		_, _, _ = blsSuite.CheckPointBytes(raw)
		_, _, _ = bnSuite.CheckPointBytes(raw)
	})
}
