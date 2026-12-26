/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"math/big"
	"math/bits"

	"github.com/consensys/gnark/frontend"
)

var sha256IV = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

type word32 [32]frontend.Variable // LSB-first bits

// packedWord32 holds both the 32 LSB-first bits of a 32-bit word and its
// packed integer value Σ_{i=0}^{31} 2^i·bits[i], avoiding repeated FromBinary
// reconstructions across rounds and message-schedule steps.
type packedWord32 struct {
	bits word32
	val  frontend.Variable
}

func constPackedWord32(v uint32) packedWord32 {
	var w word32
	for i := range 32 {
		w[i] = (v >> uint(i)) & 1
	}

	return packedWord32{bits: w, val: v}
}

func rotr32(w word32, n int) word32 {
	var out word32
	for i := range 32 {
		out[i] = w[(i+n)&31]
	}

	return out
}

func shr32(w word32, n int) word32 {
	var out word32
	for i := range 32 - n {
		out[i] = w[i+n]
	}
	for i := 32 - n; i < 32; i++ {
		out[i] = 0
	}

	return out
}

func xor3Word32(api frontend.API, a, b, c word32) word32 {
	var out word32
	for i := range 32 {
		out[i] = api.Xor(api.Xor(a[i], b[i]), c[i])
	}

	return out
}

// packBits computes Σ_i 2^i·ws[i] without adding redundant AssertIsBoolean
// constraints (callers only pass already-constrained bits or signed bit diffs).
func packBits(api frontend.API, ws []frontend.Variable) frontend.Variable {
	if len(ws) == 0 {
		return 0
	}
	if len(ws) == 1 {
		return ws[0]
	}
	terms := make([]frontend.Variable, len(ws))
	for i, b := range ws {
		if i == 0 {
			terms[i] = b
		} else {
			terms[i] = api.Mul(b, uint64(1)<<uint(i))
		}
	}

	return api.Add(terms[0], terms[1], terms[2:]...)
}

// chVal32 returns the packed 32-bit value of Ch(e, f, g) = g + e·(f - g),
// reusing g.val to avoid an extra addition gate per bit.
func chVal32(api frontend.API, e, f word32, g packedWord32) frontend.Variable {
	var diff [32]frontend.Variable
	for i := range 32 {
		diff[i] = api.Mul(e[i], api.Sub(f[i], g.bits[i]))
	}

	return api.Add(g.val, packBits(api, diff[:]))
}

// majVal32 returns the packed 32-bit value of Maj(a, b, c) using the boolean
// identity a + b + c = (a ⊕ b ⊕ c) + 2·Maj(a, b, c), which costs 2 gates/bit
// instead of 4 and reuses a.val, b.val, c.val.
func majVal32(api frontend.API, a, b, c packedWord32) frontend.Variable {
	xorABC := xor3Word32(api, a.bits, b.bits, c.bits)

	return api.Div(api.Sub(api.Add(a.val, b.val, c.val), packBits(api, xorABC[:])), 2)
}

// reduceWord32 reduces sum (known to satisfy 0 <= sum <= nTerms*(2^32-1))
// modulo 2^32, returning both the 32 LSB-first bits and the packed 32-bit
// value without calling FromBinary on the 32 output bits.
func reduceWord32(api frontend.API, sum frontend.Variable, nTerms int) packedWord32 {
	nbBits := 32
	if nTerms > 1 {
		nbBits += bits.Len(uint(nTerms - 1))
	}
	sumBits := api.ToBinary(sum, nbBits)
	var out word32
	copy(out[:], sumBits[:32])
	val := sum
	if nbBits > 32 {
		carry := packBits(api, sumBits[32:])
		val = api.Sub(sum, api.Mul(carry, uint64(1)<<32))
	}

	return packedWord32{bits: out, val: val}
}

// sha256FieldElementsPlain computes SHA-256 over the canonical 32-byte
// big-endian encodings of inputs and reduces the 32-byte digest modulo the
// native scalar field order, using only plain PLONK gates (no api.Commit).
func sha256FieldElementsPlain(api frontend.API, inputs ...frontend.Variable) frontend.Variable {
	// Convert each input to 8 big-endian 32-bit words (each word stored LSB-first).
	msgWords := make([]packedWord32, 0, len(inputs)*8)
	fieldBits := api.Compiler().FieldBitLen()
	for _, x := range inputs {
		b := api.ToBinary(x, fieldBits) // LSB-first; enforces canonical 0 <= x < r.
		padded := make([]frontend.Variable, 256)
		copy(padded, b)
		for i := fieldBits; i < 256; i++ {
			padded[i] = 0
		}
		// Word 0 is most-significant 32 bits: padded[224..255].
		for wIdx := range 8 {
			lo := (7 - wIdx) * 32
			var w word32
			copy(w[:], padded[lo:lo+32])
			msgWords = append(msgWords, packedWord32{
				bits: w,
				val:  packBits(api, w[:]),
			})
		}
	}

	// SHA-256 padding: message length is always a multiple of 256 bits (8 words).
	// Append 0x80000000, zero words until len ≡ 14 (mod 16), then 64-bit big-endian bit length.
	bitLen := uint64(len(msgWords)) * 32
	msgWords = append(msgWords, constPackedWord32(0x80000000))
	for len(msgWords)%16 != 14 {
		msgWords = append(msgWords, constPackedWord32(0))
	}
	msgWords = append(msgWords, constPackedWord32(uint32(bitLen>>32)), constPackedWord32(uint32(bitLen))) // #nosec G115 -- deliberate 64-bit split

	return sha256CompressPlain(api, msgWords)
}

func sha256CompressPlainWords(api frontend.API, msgWords []packedWord32) [8]frontend.Variable {
	var h [8]packedWord32
	for i := range 8 {
		h[i] = constPackedWord32(sha256IV[i])
	}

	for blk := 0; blk < len(msgWords); blk += 16 {
		var w [64]packedWord32
		copy(w[:16], msgWords[blk:blk+16])
		for i := 16; i < 64; i++ {
			s0 := xor3Word32(api, rotr32(w[i-15].bits, 7), rotr32(w[i-15].bits, 18), shr32(w[i-15].bits, 3))
			s1 := xor3Word32(api, rotr32(w[i-2].bits, 17), rotr32(w[i-2].bits, 19), shr32(w[i-2].bits, 10))
			sum := api.Add(w[i-16].val, packBits(api, s0[:]), w[i-7].val, packBits(api, s1[:]))
			w[i] = reduceWord32(api, sum, 4)
		}

		a, b, c, d, e, f, g, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for i := range 64 {
			S1 := xor3Word32(api, rotr32(e.bits, 6), rotr32(e.bits, 11), rotr32(e.bits, 25))
			chVal := chVal32(api, e.bits, f.bits, g)
			temp1 := api.Add(sha256K[i], hh.val, packBits(api, S1[:]), chVal, w[i].val)
			S0 := xor3Word32(api, rotr32(a.bits, 2), rotr32(a.bits, 13), rotr32(a.bits, 22))
			majVal := majVal32(api, a, b, c)
			temp2 := api.Add(packBits(api, S0[:]), majVal)

			newE := reduceWord32(api, api.Add(d.val, temp1), 6)
			newA := reduceWord32(api, api.Add(temp1, temp2), 7)

			hh = g
			g = f
			f = e
			e = newE
			d = c
			c = b
			b = a
			a = newA
		}

		h[0] = reduceWord32(api, api.Add(h[0].val, a.val), 2)
		h[1] = reduceWord32(api, api.Add(h[1].val, b.val), 2)
		h[2] = reduceWord32(api, api.Add(h[2].val, c.val), 2)
		h[3] = reduceWord32(api, api.Add(h[3].val, d.val), 2)
		h[4] = reduceWord32(api, api.Add(h[4].val, e.val), 2)
		h[5] = reduceWord32(api, api.Add(h[5].val, f.val), 2)
		h[6] = reduceWord32(api, api.Add(h[6].val, g.val), 2)
		h[7] = reduceWord32(api, api.Add(h[7].val, hh.val), 2)
	}

	var out [8]frontend.Variable
	for i := range 8 {
		out[i] = h[i].val
	}

	return out
}

func sha256CompressPlain(api frontend.API, msgWords []packedWord32) frontend.Variable {
	words := sha256CompressPlainWords(api, msgWords)

	// Reduce 256-bit big-endian digest H[0..7] modulo the scalar field order.
	twoPow32 := new(big.Int).Lsh(big.NewInt(1), 32)
	var acc frontend.Variable = 0
	for i := range 8 {
		acc = api.Add(api.Mul(acc, twoPow32), words[i])
	}

	return acc
}
