/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package fastsha256

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSum256Parity(t *testing.T) {
	lengths := []int{0, 1, 2, 31, 32, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255, 512, 1024, 65537}
	for _, n := range lengths {
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = byte((i*31 + 17) & 0xff)
		}
		want := sha256.Sum256(buf)
		got := Sum256(buf)
		require.Equal(t, want, got, "len=%d", n)
	}
}

func TestSum256TwoParity(t *testing.T) {
	p1Lens := []int{0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 164, 200}
	p2Lens := []int{0, 1, 7, 55, 56, 63, 64, 65, 127, 128, 1000, 110000}
	for _, n1 := range p1Lens {
		for _, n2 := range p2Lens {
			combined := make([]byte, n1+n2)
			for i := range combined {
				combined[i] = byte(((i*131 + 7) ^ (i >> 3)) & 0xff)
			}
			want := sha256.Sum256(combined)
			got := Sum256Two(combined[:n1], combined[n1:])
			require.Equal(t, want, got, "n1=%d n2=%d", n1, n2)
		}
	}
}

func TestSum256TwoPairParity(t *testing.T) {
	p1Lens := []int{0, 1, 55, 64, 164}
	p2Lens := []int{0, 1, 27, 28, 63, 64, 1000, 110000}
	for _, n1 := range p1Lens {
		for _, n2 := range p2Lens {
			a := make([]byte, n1)
			b := make([]byte, n1)
			p2 := make([]byte, n2)
			for i := range a {
				a[i] = byte((i*17 + 3) & 0xff)
				b[i] = byte((i*29 + 91) & 0xff)
			}
			for i := range p2 {
				p2[i] = byte(((i*131 + 7) ^ (i >> 3)) & 0xff)
			}
			wantA := sha256.Sum256(append(append([]byte(nil), a...), p2...))
			wantB := sha256.Sum256(append(append([]byte(nil), b...), p2...))
			gotA, gotB := Sum256TwoPair(a, b, p2)
			require.Equal(t, wantA, gotA, "A n1=%d n2=%d", n1, n2)
			require.Equal(t, wantB, gotB, "B n1=%d n2=%d", n1, n2)
		}
	}
}

func TestSum256PairParity(t *testing.T) {
	lengths := []int{0, 1, 31, 55, 56, 63, 64, 119, 120, 246, 247, 248, 512, 4096}
	for _, n := range lengths {
		a := make([]byte, n)
		b := make([]byte, n)
		for i := range n {
			a[i] = byte((i*41 + 13) & 0xff)
			b[i] = byte((i*67 + 29) & 0xff)
		}
		wantA := sha256.Sum256(a)
		wantB := sha256.Sum256(b)
		gotA, gotB := Sum256Pair(a, b)
		require.Equal(t, wantA, gotA, "A len=%d", n)
		require.Equal(t, wantB, gotB, "B len=%d", n)
	}
}
