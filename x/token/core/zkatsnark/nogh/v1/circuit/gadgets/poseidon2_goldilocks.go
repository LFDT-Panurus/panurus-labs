/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	gposeidon2 "github.com/consensys/gnark-crypto/field/goldilocks/poseidon2"
	"github.com/consensys/gnark/frontend"
)

// Goldilocks Poseidon2 domain separation tags in lane 0 of the width-12
// Davies-Meyer compression state (4-element = 256-bit = 32-byte digest).
const (
	GoldilocksDomainNoteCommit uint64 = 1
	GoldilocksDomainTypeCommit uint64 = 2
	GoldilocksDomainValueHash  uint64 = 3
)

var goldilocksPerm12 = sync.OnceValue(func() *gposeidon2.Permutation {
	params := gposeidon2.GetSpongeParameters()

	return gposeidon2.NewPermutation(params.Width, params.NbFullRounds, params.NbPartialRounds)
})

// GoldilocksCompress12 computes a 256-bit (4 canonical Goldilocks elements = 32 B)
// Davies-Meyer Poseidon2 digest natively in Go over a 12-element input state:
//
//	out[i] = Π_12(in)[i] + in[i]  for i = 0..3.
func GoldilocksCompress12(in [12]fr.Element) [4]fr.Element {
	state := in
	if err := goldilocksPerm12().Permutation(state[:]); err != nil {
		panic(err)
	}
	var out [4]fr.Element
	for i := range 4 {
		out[i].Add(&state[i], &in[i])
	}

	return out
}

// GoldilocksNoteCommitment computes the 32-byte (4 canonical < p limbs)
// Goldilocks Poseidon2 note commitment natively in Go.
func GoldilocksNoteCommitment(value uint64, tokenType [4]fr.Element, randomness [4]fr.Element) [4]fr.Element {
	var in [12]fr.Element
	in[0].SetUint64(GoldilocksDomainNoteCommit)
	in[1].SetUint64(value & 0xffffffff)
	in[2].SetUint64(value >> 32)
	copy(in[3:7], tokenType[:])
	copy(in[7:11], randomness[:])

	return GoldilocksCompress12(in)
}

// GoldilocksTypeCommitment computes the 32-byte (4 canonical < p limbs)
// Goldilocks Poseidon2 type commitment natively in Go.
func GoldilocksTypeCommitment(tokenType [4]fr.Element, typeRand [4]fr.Element) [4]fr.Element {
	var in [12]fr.Element
	in[0].SetUint64(GoldilocksDomainTypeCommit)
	copy(in[3:7], tokenType[:])
	copy(in[7:11], typeRand[:])

	return GoldilocksCompress12(in)
}

// GoldilocksTokenTypeLimbs maps an arbitrary token type string to 4 canonical
// 62-bit Goldilocks elements (< 2^62 < p, 248-bit collision resistance).
func GoldilocksTokenTypeLimbs(tokenType string) [4]fr.Element {
	h := sha256.New()
	h.Write([]byte("zkatsnark/token-type/v1"))
	h.Write([]byte(tokenType))
	sum := h.Sum(nil)
	var out [4]fr.Element
	// Extract 4 disjoint 62-bit limbs from the 256-bit SHA-256 digest (248 bits total).
	for i := range 4 {
		u := binary.BigEndian.Uint64(sum[i*8:(i+1)*8]) & ((uint64(1) << 62) - 1)
		out[i].SetUint64(u)
	}

	return out
}

// GoldilocksSplitActionHash splits a 32-byte SHA-256 ActionHash into 5
// canonical limbs (4 * 62-bit + 1 * 8-bit = all 256 bits, zero reduction bias).
func GoldilocksSplitActionHash(hash [32]byte) [5]fr.Element {
	var out [5]fr.Element
	var topBits uint64
	for i := range 4 {
		u := binary.BigEndian.Uint64(hash[i*8 : (i+1)*8])
		out[i].SetUint64(u & ((uint64(1) << 62) - 1))
		topBits |= (u >> 62) << uint(2*i)
	}
	out[4].SetUint64(topBits) // 8 bits (< 256 < p)

	return out
}

// GoldilocksCompress12Circuit is the in-circuit counterpart of
// GoldilocksCompress12 over Goldilocks width-12 Poseidon2 (rF=6, rP=17, d=7).
// It uses Poseidon2's sparse O(t) external ((I+J)⊗M4) and internal (J+diag(d))
// linear layers rather than dense t×t matrix multiplication.
func GoldilocksCompress12Circuit(api frontend.API, in [12]frontend.Variable) [4]frontend.Variable {
	params := gposeidon2.GetSpongeParameters()
	intMat := params.InternalMatrix()

	// Extract diagonal d_i = M_I[i][i] - 1 (since M_I = J + diag(d)).
	one := fr.One()
	var diag [12]fr.Element
	for i := range 12 {
		diag[i].Sub(&intMat[i][i], &one)
	}

	var state [12]frontend.Variable
	copy(state[:], in[:])

	sbox7 := func(x frontend.Variable) frontend.Variable {
		x2 := api.Mul(x, x)
		x3 := api.Mul(x2, x)
		x6 := api.Mul(x3, x3)

		return api.Mul(x6, x)
	}

	// matMulExternal applies M_E = circ(2*M4, M4, M4) = (I + J) ⊗ M4 in O(t) gates.
	matMulExternal := func() {
		for b := 0; b < 12; b += 4 {
			x0, x1, x2, x3 := state[b], state[b+1], state[b+2], state[b+3]
			t0 := api.Add(x0, x1)
			t1 := api.Add(x2, x3)
			t2 := api.Add(api.Mul(x1, 2), t1)
			t3 := api.Add(api.Mul(x3, 2), t0)
			t4 := api.Add(api.Mul(t1, 4), t3)
			t5 := api.Add(api.Mul(t0, 4), t2)
			t6 := api.Add(t3, t5)
			t7 := api.Add(t2, t4)
			state[b], state[b+1], state[b+2], state[b+3] = t6, t5, t7, t4
		}
		var tmp [4]frontend.Variable
		for k := range 4 {
			tmp[k] = api.Add(state[k], state[4+k], state[8+k])
		}
		for i := range 12 {
			state[i] = api.Add(state[i], tmp[i&3])
		}
	}

	// matMulInternal applies M_I = J + diag(d) in O(t) gates.
	matMulInternal := func() {
		sum := api.Add(
			state[0], state[1], state[2], state[3],
			state[4], state[5], state[6], state[7],
			state[8], state[9], state[10], state[11],
		)
		for i := range 12 {
			state[i] = api.Add(sum, api.Mul(state[i], diag[i]))
		}
	}

	// Initial external linear layer (Poseidon2 spec).
	matMulExternal()

	halfF := params.NbFullRounds / 2
	round := 0

	// First half full rounds
	for range halfF {
		for i := range 12 {
			state[i] = sbox7(api.Add(state[i], params.RoundKeys[round][i]))
		}
		matMulExternal()
		round++
	}

	// Partial rounds (S-box on lane 0 only)
	for range params.NbPartialRounds {
		state[0] = sbox7(api.Add(state[0], params.RoundKeys[round][0]))
		matMulInternal()
		round++
	}

	// Second half full rounds
	for range halfF {
		for i := range 12 {
			state[i] = sbox7(api.Add(state[i], params.RoundKeys[round][i]))
		}
		matMulExternal()
		round++
	}

	var out [4]frontend.Variable
	for i := range 4 {
		out[i] = api.Add(state[i], in[i])
	}

	return out
}
