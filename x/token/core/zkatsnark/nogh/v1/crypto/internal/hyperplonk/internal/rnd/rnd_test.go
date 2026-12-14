/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package rnd

import (
	"crypto/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func TestReduce48MatchesSetBytes(t *testing.T) {
	var cases [][48]byte
	// Zero
	cases = append(cases, [48]byte{})
	// All 0xFF
	var allFF [48]byte
	for i := range allFF {
		allFF[i] = 0xff
	}
	cases = append(cases, allFF)
	// Single bit at each top-4-bit boundary of lo and hi
	for top := range 16 {
		var b [48]byte
		b[16] = byte(top << 4)
		cases = append(cases, b)
	}
	// Random 48-byte inputs
	for range 256 {
		var b [48]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, b)
	}

	for i, c := range cases {
		var want fr.Element
		want.SetBytes(c[:])
		got := reduce48(c[:])
		if !got.Equal(&want) {
			t.Fatalf("case %d: reduce48=%v want=%v", i, got, want)
		}
	}
}
