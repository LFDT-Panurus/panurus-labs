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

func constWord32(v uint32) word32 {
	var w word32
	for i := range 32 {
		w[i] = (v >> uint(i)) & 1
	}

	return w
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

func chWord32(api frontend.API, e, f, g word32) word32 {
	var out word32
	for i := range 32 {
		out[i] = api.Select(e[i], f[i], g[i])
	}

	return out
}

func majWord32(api frontend.API, a, b, c word32) word32 {
	var out word32
	for i := range 32 {
		ab := api.Xor(a[i], b[i])
		out[i] = api.Select(ab, c[i], a[i])
	}

	return out
}

func addWords32(api frontend.API, constAdd uint32, ws ...word32) word32 {
	var sum frontend.Variable = constAdd
	nTerms := len(ws)
	if constAdd != 0 {
		nTerms++
	}
	for i := range ws {
		sum = api.Add(sum, api.FromBinary(ws[i][:]...))
	}
	nbBits := 32 + bits.Len(uint(nTerms))
	sumBits := api.ToBinary(sum, nbBits)
	var out word32
	copy(out[:], sumBits[:32])

	return out
}

// sha256FieldElementsPlain computes SHA-256 over the canonical 32-byte
// big-endian encodings of inputs and reduces the 32-byte digest modulo the
// native scalar field order, using only plain PLONK gates (no api.Commit).
func sha256FieldElementsPlain(api frontend.API, inputs ...frontend.Variable) frontend.Variable {
	// Convert each input to 8 big-endian 32-bit words (each word stored LSB-first).
	msgWords := make([]word32, 0, len(inputs)*8)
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
			msgWords = append(msgWords, w)
		}
	}

	// SHA-256 padding: message length is always a multiple of 256 bits (8 words).
	// Append 0x80000000, zero words until len ≡ 14 (mod 16), then 64-bit big-endian bit length.
	bitLen := uint64(len(msgWords)) * 32
	msgWords = append(msgWords, constWord32(0x80000000))
	for len(msgWords)%16 != 14 {
		msgWords = append(msgWords, constWord32(0))
	}
	msgWords = append(msgWords, constWord32(uint32(bitLen>>32)), constWord32(uint32(bitLen))) // #nosec G115 -- deliberate 64-bit split

	var h [8]word32
	for i := range 8 {
		h[i] = constWord32(sha256IV[i])
	}

	for blk := 0; blk < len(msgWords); blk += 16 {
		var w [64]word32
		copy(w[:16], msgWords[blk:blk+16])
		for i := 16; i < 64; i++ {
			s0 := xor3Word32(api, rotr32(w[i-15], 7), rotr32(w[i-15], 18), shr32(w[i-15], 3))
			s1 := xor3Word32(api, rotr32(w[i-2], 17), rotr32(w[i-2], 19), shr32(w[i-2], 10))
			w[i] = addWords32(api, 0, w[i-16], s0, w[i-7], s1)
		}

		a, b, c, d, e, f, g, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for i := range 64 {
			S1 := xor3Word32(api, rotr32(e, 6), rotr32(e, 11), rotr32(e, 25))
			ch := chWord32(api, e, f, g)
			temp1 := addWords32(api, sha256K[i], hh, S1, ch, w[i])
			S0 := xor3Word32(api, rotr32(a, 2), rotr32(a, 13), rotr32(a, 22))
			maj := majWord32(api, a, b, c)
			temp2 := addWords32(api, 0, S0, maj)

			hh = g
			g = f
			f = e
			e = addWords32(api, 0, d, temp1)
			d = c
			c = b
			b = a
			a = addWords32(api, 0, temp1, temp2)
		}

		h[0] = addWords32(api, 0, h[0], a)
		h[1] = addWords32(api, 0, h[1], b)
		h[2] = addWords32(api, 0, h[2], c)
		h[3] = addWords32(api, 0, h[3], d)
		h[4] = addWords32(api, 0, h[4], e)
		h[5] = addWords32(api, 0, h[5], f)
		h[6] = addWords32(api, 0, h[6], g)
		h[7] = addWords32(api, 0, h[7], hh)
	}

	// Reduce 256-bit big-endian digest H[0..7] modulo the scalar field order.
	twoPow32 := new(big.Int).Lsh(big.NewInt(1), 32)
	var acc frontend.Variable = 0
	for i := range 8 {
		acc = api.Add(api.Mul(acc, twoPow32), api.FromBinary(h[i][:]...))
	}

	return acc
}
