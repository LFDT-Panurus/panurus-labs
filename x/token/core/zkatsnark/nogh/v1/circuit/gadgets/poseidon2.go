/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"math/big"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	poseidonbls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
	poseidonbn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark/frontend"
	stdposeidon2 "github.com/consensys/gnark/std/hash/poseidon2"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

// MaxInputs is the maximum number of circuit variables HashCircuit accepts.
// Matches crypto/poseidon2.MaxInputs.
const MaxInputs = 1024

var (
	w2RoundKeysBLS12381 = sync.OnceValue(func() [][]big.Int {
		p := poseidonbls12381.NewParameters(
			poseidon2.CompressWidth,
			poseidon2.CompressFullRounds,
			poseidon2.CompressPartialRounds,
		)
		rk := make([][]big.Int, len(p.RoundKeys))
		for i := range rk {
			rk[i] = make([]big.Int, len(p.RoundKeys[i]))
			for j := range rk[i] {
				p.RoundKeys[i][j].BigInt(&rk[i][j])
			}
		}

		return rk
	})

	w2RoundKeysBN254 = sync.OnceValue(func() [][]big.Int {
		p := poseidonbn254.NewParameters(
			poseidon2.CompressWidth,
			poseidon2.CompressFullRounds,
			poseidon2.CompressPartialRounds,
		)
		rk := make([][]big.Int, len(p.RoundKeys))
		for i := range rk {
			rk[i] = make([]big.Int, len(p.RoundKeys[i]))
			for j := range rk[i] {
				p.RoundKeys[i][j].BigInt(&rk[i][j])
			}
		}

		return rk
	})

	w3RoundKeysBLS12381 = sync.OnceValue(func() [][]big.Int {
		p := poseidonbls12381.NewParameters(
			poseidon2.NoteCompressWidth,
			poseidon2.CompressFullRounds,
			poseidon2.CompressPartialRounds,
		)
		rk := make([][]big.Int, len(p.RoundKeys))
		for i := range rk {
			rk[i] = make([]big.Int, len(p.RoundKeys[i]))
			for j := range rk[i] {
				p.RoundKeys[i][j].BigInt(&rk[i][j])
			}
		}

		return rk
	})

	w3RoundKeysBN254 = sync.OnceValue(func() [][]big.Int {
		p := poseidonbn254.NewParameters(
			poseidon2.NoteCompressWidth,
			poseidon2.CompressFullRounds,
			poseidon2.CompressPartialRounds,
		)
		rk := make([][]big.Int, len(p.RoundKeys))
		for i := range rk {
			rk[i] = make([]big.Int, len(p.RoundKeys[i]))
			for j := range rk[i] {
				p.RoundKeys[i][j].BigInt(&rk[i][j])
			}
		}

		return rk
	})
)

func compressRoundKeys(field *big.Int) ([][]big.Int, error) {
	switch {
	case field.Cmp(ecc.BLS12_381.ScalarField()) == 0:
		return w2RoundKeysBLS12381(), nil
	case field.Cmp(ecc.BN254.ScalarField()) == 0:
		return w2RoundKeysBN254(), nil
	default:
		return nil, errors.Errorf("poseidon2 gadget: unsupported scalar field %s", field.String())
	}
}

func noteCompressRoundKeys(field *big.Int) ([][]big.Int, error) {
	switch {
	case field.Cmp(ecc.BLS12_381.ScalarField()) == 0:
		return w3RoundKeysBLS12381(), nil
	case field.Cmp(ecc.BN254.ScalarField()) == 0:
		return w3RoundKeysBN254(), nil
	default:
		return nil, errors.Errorf("poseidon2 gadget: unsupported scalar field %s", field.String())
	}
}

func sbox5(api frontend.API, x frontend.Variable) frontend.Variable {
	x2 := api.Mul(x, x)
	x4 := api.Mul(x2, x2)

	return api.Mul(x4, x)
}

// HashCircuit computes the Poseidon2 Merkle-Damgard hash of 1 to MaxInputs
// circuit variables.
func HashCircuit(api frontend.API, inputs ...frontend.Variable) (frontend.Variable, error) {
	n := len(inputs)
	if n == 0 || n > MaxInputs {
		return nil, errors.Errorf("poseidon2 gadget: input count must be between 1 and %d, got %d", MaxInputs, n)
	}

	h, err := stdposeidon2.New(api)
	if err != nil {
		return nil, errors.Wrap(err, "poseidon2 gadget: failed to create Poseidon2 instance")
	}

	h.Write(inputs...)

	return h.Sum(), nil
}

// CompressCircuit computes the width-2 Poseidon2 Davies-Meyer compression of
// two circuit variables: Permute([left, right])[1] + right.
//
// It merges round-key additions into the external/internal linear layers and
// omits lane 0 of the final external matrix multiplication, saving ~65 SCS
// constraints per call with exact mathematical equivalence to
// stdperm.NewPoseidon2FromParameters.
//
// This is the in-circuit counterpart of crypto/poseidon2.Compress (BLS12-381)
// and crypto/poseidon2/bn254.Compress (BN254).
func CompressCircuit(api frontend.API, left, right frontend.Variable) (frontend.Variable, error) {
	rk, err := compressRoundKeys(api.Compiler().Field())
	if err != nil {
		return nil, err
	}

	const (
		rf = poseidon2.CompressFullRounds / 2
		rp = poseidon2.CompressPartialRounds
	)

	s0, s1 := left, right

	// Width-2 external/internal matrix M = [[2, 1], [1, 2]]:
	// s0' = 2*s0 + s1 + k0, s1' = s0 + 2*s1 + k1.
	// Using sum = s0 + s1: s0' = sum + s0 + k0, s1' = sum + s1 + k1.
	mix := func(k0, k1 *big.Int) {
		sum := api.Add(s0, s1)
		if k0 != nil {
			s0 = api.Add(sum, s0, k0)
		} else {
			s0 = api.Add(sum, s0)
		}
		if k1 != nil {
			s1 = api.Add(sum, s1, k1)
		} else {
			s1 = api.Add(sum, s1)
		}
	}

	// Initial M_E + round key 0
	mix(&rk[0][0], &rk[0][1])

	// First half full rounds (0 .. rf-2)
	for i := range rf - 1 {
		s0 = sbox5(api, s0)
		s1 = sbox5(api, s1)
		mix(&rk[i+1][0], &rk[i+1][1])
	}

	// Last full round of first half -> first partial round (only lane 0 has a round key)
	s0 = sbox5(api, s0)
	s1 = sbox5(api, s1)
	mix(&rk[rf][0], nil)

	// Partial rounds (rf .. rf+rp-2): M_I = [[2, 1], [1, 3]] for width 2?
	// Check gnark-crypto: for width 2, M_I = [[2, 1], [1, 3]] (diag = [1, 2] + all-ones).
	intl := func(k0, k1 *big.Int) {
		sum := api.Add(s0, s1)
		if k0 != nil {
			s0 = api.Add(sum, s0, k0)
		} else {
			s0 = api.Add(sum, s0)
		}
		if k1 != nil {
			s1 = api.Add(sum, api.Mul(s1, 2), k1)
		} else {
			s1 = api.Add(sum, api.Mul(s1, 2))
		}
	}
	for i := rf; i < rf+rp-1; i++ {
		s0 = sbox5(api, s0)
		intl(&rk[i+1][0], nil)
	}

	// Last partial round -> first full round of second half
	s0 = sbox5(api, s0)
	intl(&rk[rf+rp][0], &rk[rf+rp][1])

	// Second half full rounds (rf+rp .. 2*rf+rp-2)
	for i := rf + rp; i < 2*rf+rp-1; i++ {
		s0 = sbox5(api, s0)
		s1 = sbox5(api, s1)
		mix(&rk[i+1][0], &rk[i+1][1])
	}

	// Final full round: only lane 1 of M_E * s (= s0 + 2*s1) is needed,
	// followed by Davies-Meyer feed-forward (+ right).
	s0 = sbox5(api, s0)
	s1 = sbox5(api, s1)

	return api.Add(s0, api.Mul(s1, 2), right), nil
}

// NoteCompressCircuit computes the width-3 Poseidon2 Davies-Meyer compression
// of three circuit variables: Permute([a, b, c])[2] + c.
//
// It merges round-key additions into the external/internal linear layers and
// omits the unused lanes of the final external matrix multiplication, saving
// 83 SCS constraints per call compared to gnark's unmerged width-3 permutation
// (and 132 SCS constraints per note compared to two chained width-2 compressions).
//
// This is the in-circuit counterpart of crypto/poseidon2.NoteCompress (BLS12-381)
// and crypto/poseidon2/bn254.NoteCompress (BN254).
func NoteCompressCircuit(api frontend.API, a, b, c frontend.Variable) (frontend.Variable, error) {
	rk, err := noteCompressRoundKeys(api.Compiler().Field())
	if err != nil {
		return nil, err
	}

	const (
		rf = poseidon2.CompressFullRounds / 2
		rp = poseidon2.CompressPartialRounds
	)

	s := [3]frontend.Variable{a, b, c}

	// External matrix M_E = circ(2, 1, 1): s_i' = sum + s_i + k_i.
	ext := func(k0, k1, k2 *big.Int) {
		sum := api.Add(s[0], s[1], s[2])
		if k0 != nil {
			s[0] = api.Add(sum, s[0], k0)
		} else {
			s[0] = api.Add(sum, s[0])
		}
		if k1 != nil {
			s[1] = api.Add(sum, s[1], k1)
		} else {
			s[1] = api.Add(sum, s[1])
		}
		if k2 != nil {
			s[2] = api.Add(sum, s[2], k2)
		} else {
			s[2] = api.Add(sum, s[2])
		}
	}

	// Internal matrix M_I = [[2,1,1],[1,2,1],[1,1,3]]:
	// s0' = sum + s0 + k0, s1' = sum + s1 + k1, s2' = sum + 2*s2 + k2.
	intl := func(k0, k1, k2 *big.Int) {
		sum := api.Add(s[0], s[1], s[2])
		if k0 != nil {
			s[0] = api.Add(sum, s[0], k0)
		} else {
			s[0] = api.Add(sum, s[0])
		}
		if k1 != nil {
			s[1] = api.Add(sum, s[1], k1)
		} else {
			s[1] = api.Add(sum, s[1])
		}
		if k2 != nil {
			s[2] = api.Add(sum, api.Mul(s[2], 2), k2)
		} else {
			s[2] = api.Add(sum, api.Mul(s[2], 2))
		}
	}

	// Initial M_E + round key 0
	ext(&rk[0][0], &rk[0][1], &rk[0][2])

	// First half full rounds (0 .. rf-2)
	for i := range rf - 1 {
		s[0] = sbox5(api, s[0])
		s[1] = sbox5(api, s[1])
		s[2] = sbox5(api, s[2])
		ext(&rk[i+1][0], &rk[i+1][1], &rk[i+1][2])
	}

	// Last full round of first half -> first partial round (only lane 0 has a round key)
	s[0] = sbox5(api, s[0])
	s[1] = sbox5(api, s[1])
	s[2] = sbox5(api, s[2])
	ext(&rk[rf][0], nil, nil)

	// Partial rounds (rf .. rf+rp-2)
	for i := rf; i < rf+rp-1; i++ {
		s[0] = sbox5(api, s[0])
		intl(&rk[i+1][0], nil, nil)
	}

	// Last partial round -> first full round of second half
	s[0] = sbox5(api, s[0])
	intl(&rk[rf+rp][0], &rk[rf+rp][1], &rk[rf+rp][2])

	// Second half full rounds (rf+rp .. 2*rf+rp-2)
	for i := rf + rp; i < 2*rf+rp-1; i++ {
		s[0] = sbox5(api, s[0])
		s[1] = sbox5(api, s[1])
		s[2] = sbox5(api, s[2])
		ext(&rk[i+1][0], &rk[i+1][1], &rk[i+1][2])
	}

	// Final full round: only lane 2 of M_E * s (= s0 + s1 + 2*s2) is needed,
	// followed by Davies-Meyer feed-forward (+ c).
	s[0] = sbox5(api, s[0])
	s[1] = sbox5(api, s[1])
	s[2] = sbox5(api, s[2])

	return api.Add(s[0], s[1], api.Mul(s[2], 2), c), nil
}

// NoteCommitmentCircuit computes NoteCompress(value + DomainNoteCommitShift, tokenType, randomness).
func NoteCommitmentCircuit(api frontend.API, value, tokenType, randomness frontend.Variable) (frontend.Variable, error) {
	return NoteCompressCircuit(api, api.Add(value, poseidon2.DomainNoteCommitShift()), tokenType, randomness)
}

// ValueHashCircuit computes Compress(value + DomainValueHashShift, salt).
func ValueHashCircuit(api frontend.API, value, salt frontend.Variable) (frontend.Variable, error) {
	return CompressCircuit(api, api.Add(value, poseidon2.DomainValueHashShift()), salt)
}

// TypeCommitmentCircuit computes Compress(tokenType, typeRandomness).
func TypeCommitmentCircuit(api frontend.API, tokenType, typeRandomness frontend.Variable) (frontend.Variable, error) {
	return CompressCircuit(api, tokenType, typeRandomness)
}
