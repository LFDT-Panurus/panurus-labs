/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package bn254 provides Poseidon2 Merkle-Damgard hashing over the BN254 scalar field.
package bn254

import (
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	gposeidon2 "github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Spec-recommended Poseidon2 parameters (ePrint 2023/323, Table 1):
// t=2 (Compress) and t=3 (NoteCompress), d=5, rF=8, rP=56.
// Must match crypto/poseidon2.Compress* / NoteCompressWidth.
const (
	compressWidth         = 2
	noteCompressWidth     = 3
	compressFullRounds    = 8
	compressPartialRounds = 56
)

var compressPerm = sync.OnceValue(func() *gposeidon2.Permutation {
	return gposeidon2.NewPermutation(compressWidth, compressFullRounds, compressPartialRounds)
})

var noteCompressPerm = sync.OnceValue(func() *gposeidon2.Permutation {
	return gposeidon2.NewPermutation(noteCompressWidth, compressFullRounds, compressPartialRounds)
})

// ErrInvalidInputCount is returned when the number of inputs is outside [1, MaxInputs].
var ErrInvalidInputCount = errors.Errorf("poseidon2/bn254: input count must be between 1 and %d", MaxInputs)

// MaxInputs is the maximum number of field elements Hash accepts.
const MaxInputs = 1024

// Hash computes the Poseidon2 Merkle-Damgard hash of 1 to MaxInputs BN254
// scalar field elements using gnark-crypto's default Poseidon2 parameters.
//
// INVARIANT: Hash(a, b, ...) must return the exact same value as executing
// gadgets.HashCircuit(api, a, b, ...) inside a circuit compiled for BN254.
func Hash(inputs ...fr.Element) (fr.Element, error) {
	n := len(inputs)
	if n == 0 || n > MaxInputs {
		return fr.Element{}, errors.Wrapf(ErrInvalidInputCount, "got %d", n)
	}

	h := gposeidon2.NewMerkleDamgardHasher()
	for i := range inputs {
		if _, err := h.Write(inputs[i].Marshal()); err != nil {
			return fr.Element{}, errors.Wrap(err, "poseidon2/bn254: write failed")
		}
	}

	var out fr.Element
	out.SetBytes(h.Sum(nil))

	return out, nil
}

// Compress computes the width-2 Poseidon2 Davies-Meyer compression of two
// BN254 scalar field elements: Permute([left, right])[1] + right.
//
// INVARIANT: Compress(left, right) must return the exact same value as
// executing gadgets.CompressCircuit(api, left, right) inside a circuit
// compiled for BN254.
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
// BN254 scalar field elements: Permute([a, b, c])[2] + c.
//
// INVARIANT: NoteCompress(a, b, c) must return the exact same value as
// executing gadgets.NoteCompressCircuit(api, a, b, c) inside a circuit
// compiled for BN254.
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
