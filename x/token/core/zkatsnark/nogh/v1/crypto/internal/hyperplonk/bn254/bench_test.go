/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"testing"

	cs "github.com/consensys/gnark/constraint/bn254"
)

// benchSetup builds the chain circuit with about 2^logRows rows.
func benchSetup(b *testing.B, logRows int, regime Regime) (fixture, *cs.SparseR1CS) {
	b.Helper()
	n := 1<<(logRows-1) - 8 // two constraints per step of the chain
	f := newFixtureFor(b, regime, &chain{N: n}, &chain{N: n, X: 3, Out: chainValue(3, n)})

	return f, f.spr
}

func BenchmarkProve16(b *testing.B) {
	f, _ := benchSetup(b, 16, UniqueDecoding)
	b.ResetTimer()
	for range b.N {
		if _, err := proveWires(f.pk, f.public, f.w); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify16(b *testing.B) {
	f, _ := benchSetup(b, 16, UniqueDecoding)
	proof, err := proveWires(f.pk, f.public, f.w)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if err := Verify(proof, f.vk, f.public); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkProve16Johnson(b *testing.B) {
	f, _ := benchSetup(b, 16, Johnson)
	b.ResetTimer()
	for range b.N {
		if _, err := proveWires(f.pk, f.public, f.w); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify16Johnson(b *testing.B) {
	f, _ := benchSetup(b, 16, Johnson)
	proof, err := proveWires(f.pk, f.public, f.w)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if err := Verify(proof, f.vk, f.public); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkProve16Capacity(b *testing.B) {
	f, _ := benchSetup(b, 16, Capacity)
	b.ResetTimer()
	for range b.N {
		if _, err := proveWires(f.pk, f.public, f.w); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify16Capacity(b *testing.B) {
	f, _ := benchSetup(b, 16, Capacity)
	proof, err := proveWires(f.pk, f.public, f.w)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if err := Verify(proof, f.vk, f.public); err != nil {
			b.Fatal(err)
		}
	}
}
