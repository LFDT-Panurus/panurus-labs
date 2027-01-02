// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package cs

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBuilderSHA256FixedMatchesStdlib(t *testing.T) {
	lengths := []int{0, 1, 3, 4, 32, 55, 56, 64, 65, 97, 128}
	for _, n := range lengths {
		msg := make([]byte, n)
		for i := range n {
			msg[i] = byte(i*37 + 11) //nolint:gosec // deterministic test byte pattern
		}
		want := sha256.Sum256(msg)

		b := NewBuilder()
		nWords := (n + 3) / 4
		msgWires := make([]Wire, nWords)
		for i := range nWords {
			msgWires[i] = b.AddWitness()
			b.AssertHi32Zero(msgWires[i])
		}
		digWires := b.SHA256Fixed(msgWires, n)
		pubDig := make([]Wire, 8)
		for i := range 8 {
			pubDig[i] = b.AddInOut()
			b.AssertEq(digWires[i], pubDig[i])
		}
		circ := b.Build()

		wf := circ.NewWitnessFiller()
		for i := range nWords {
			var w uint32
			for j := range 4 {
				idx := 4*i + j
				if idx < n {
					w |= uint32(msg[idx]) << uint(8*(3-j))
				}
			}
			wf.Set(msgWires[i], uint64(w))
		}
		for i := range 8 {
			wf.Set(pubDig[i], uint64(binary.BigEndian.Uint32(want[4*i:4*i+4])))
		}
		require.NoError(t, wf.Populate())
		require.NoError(t, circ.CS.CheckWitness(wf.InOut, wf.Private), "len=%d", n)

		// Negative: flipping 1 bit in public digest must fail CheckWitness.
		badInOut := append([]uint64(nil), wf.InOut...)
		badInOut[0] ^= 1
		require.Error(t, circ.CS.CheckWitness(badInOut, wf.Private), "len=%d bad digest", n)
		wf.Wipe()
	}
}

func TestBuilderIAdd64AndNonZero(t *testing.T) {
	b := NewBuilder()
	x := b.AddWitness()
	y := b.AddWitness()
	sum, carry := b.IAdd64(x, y)
	pubSum := b.AddInOut()
	pubCarry := b.AddInOut()
	b.AssertEq(sum, pubSum)
	b.AssertEq(carry, pubCarry)
	b.AssertNonZero(x)
	circ := b.Build()

	// Valid overflow case: (2^64 - 1) + 5 = 4 with carry 1.
	wf := circ.NewWitnessFiller()
	wf.Set(x, ^uint64(0))
	wf.Set(y, 5)
	wf.Set(pubSum, 4)
	wf.Set(pubCarry, 1)
	require.NoError(t, wf.Populate())
	require.NoError(t, circ.CS.CheckWitness(wf.InOut, wf.Private))

	// Zero x must violate AssertNonZero!
	wf2 := circ.NewWitnessFiller()
	wf2.Set(x, 0)
	wf2.Set(y, 5)
	wf2.Set(pubSum, 5)
	wf2.Set(pubCarry, 0)
	require.NoError(t, wf2.Populate())
	require.Error(t, circ.CS.CheckWitness(wf2.InOut, wf2.Private))
}
