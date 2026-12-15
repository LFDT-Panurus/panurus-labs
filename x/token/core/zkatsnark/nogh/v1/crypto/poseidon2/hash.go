/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package poseidon2

import (
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	gposeidon2 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

var compressPerm = sync.OnceValue(func() *gposeidon2.Permutation {
	return gposeidon2.NewPermutation(CompressWidth, CompressFullRounds, CompressPartialRounds)
})

var noteCompressPerm = sync.OnceValue(func() *gposeidon2.Permutation {
	return gposeidon2.NewPermutation(NoteCompressWidth, CompressFullRounds, CompressPartialRounds)
})

// ErrInvalidInputCount is returned when the number of inputs is outside [1, MaxInputs].
var ErrInvalidInputCount = errors.Errorf("poseidon2: input count must be between 1 and %d", MaxInputs)

// MaxInputs is the maximum number of field elements Hash accepts.
// Covers note commitments (3), salted value hashes (3), and variable-arity
// balance binding tags (1 + inArity + outArity + 2).
const MaxInputs = 1024

// Hash computes the Poseidon2 Merkle-Damgard hash of 1 to MaxInputs BLS12-381
// scalar field elements using gnark-crypto's default Poseidon2 parameters.
//
// INVARIANT: Hash(a, b, ...) must return the exact same value as executing
// gadgets.HashCircuit(api, a, b, ...) inside a circuit compiled for BLS12-381.
func Hash(inputs ...fr.Element) (fr.Element, error) {
	n := len(inputs)
	if n == 0 || n > MaxInputs {
		return fr.Element{}, errors.Wrapf(ErrInvalidInputCount, "got %d", n)
	}

	h := gposeidon2.NewMerkleDamgardHasher()
	for i := range inputs {
		if _, err := h.Write(inputs[i].Marshal()); err != nil {
			return fr.Element{}, errors.Wrap(err, "poseidon2: write failed")
		}
	}

	var out fr.Element
	out.SetBytes(h.Sum(nil))

	return out, nil
}

// Compress computes the width-2 Poseidon2 Davies-Meyer compression of two
// BLS12-381 scalar field elements: Permute([left, right])[1] + right.
//
// INVARIANT: Compress(left, right) must return the exact same value as
// executing gadgets.CompressCircuit(api, left, right) inside a circuit
// compiled for BLS12-381.
func Compress(left, right fr.Element) fr.Element {
	state := [2]fr.Element{left, right}
	if err := compressPerm().Permutation(state[:]); err != nil {
		// Unreachable: compressPerm always has width 2.
		panic(err)
	}
	var out fr.Element
	out.Add(&state[1], &right)

	return out
}

// NoteCompress computes the width-3 Poseidon2 Davies-Meyer compression of three
// BLS12-381 scalar field elements: Permute([a, b, c])[2] + c.
//
// INVARIANT: NoteCompress(a, b, c) must return the exact same value as
// executing gadgets.NoteCompressCircuit(api, a, b, c) inside a circuit
// compiled for BLS12-381.
func NoteCompress(a, b, c fr.Element) fr.Element {
	state := [3]fr.Element{a, b, c}
	if err := noteCompressPerm().Permutation(state[:]); err != nil {
		// Unreachable: noteCompressPerm always has width 3.
		panic(err)
	}
	var out fr.Element
	out.Add(&state[2], &c)

	return out
}
