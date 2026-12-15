/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"github.com/consensys/gnark/frontend"
)

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRho = [25]int{
	0, 1, 62, 28, 27,
	36, 44, 6, 55, 20,
	3, 10, 43, 25, 39,
	41, 45, 15, 21, 8,
	18, 2, 61, 56, 14,
}

type lane64 [64]frontend.Variable // LSB-first bits

func rotl64(l lane64, n int) lane64 {
	if n == 0 {
		return l
	}
	var out lane64
	for i := range 64 {
		out[i] = l[(i-n+64)&63]
	}

	return out
}

func keccakF1600Plain(api frontend.API, a *[25]lane64) {
	for round := range 24 {
		// Theta
		var c [5]lane64
		for x := range 5 {
			for i := range 64 {
				v := api.Xor(a[x][i], a[x+5][i])
				v = api.Xor(v, a[x+10][i])
				v = api.Xor(v, a[x+15][i])
				c[x][i] = api.Xor(v, a[x+20][i])
			}
		}
		var d [5]lane64
		for x := range 5 {
			cPrev := c[(x+4)%5]
			cNext := rotl64(c[(x+1)%5], 1)
			for i := range 64 {
				d[x][i] = api.Xor(cPrev[i], cNext[i])
			}
		}
		for y := range 5 {
			for x := range 5 {
				idx := x + 5*y
				for i := range 64 {
					a[idx][i] = api.Xor(a[idx][i], d[x][i])
				}
			}
		}

		// Rho and Pi
		var b [25]lane64
		for y := range 5 {
			for x := range 5 {
				idx := x + 5*y
				dstX := y
				dstY := (2*x + 3*y) % 5
				b[dstX+5*dstY] = rotl64(a[idx], keccakRho[idx])
			}
		}

		// Chi
		for y := range 5 {
			for x := range 5 {
				idx := x + 5*y
				b1 := b[(x+1)%5+5*y]
				b2 := b[(x+2)%5+5*y]
				for i := range 64 {
					notB1 := api.Sub(1, b1[i])
					a[idx][i] = api.Xor(b[idx][i], api.And(notB1, b2[i]))
				}
			}
		}

		// Iota
		rc := keccakRC[round]
		for i := range 64 {
			if (rc>>uint(i))&1 == 1 {
				a[0][i] = api.Sub(1, a[0][i])
			}
		}
	}
}

// keccak256FieldElementsPlain computes SHA3-256 (domainByte=0x06) or legacy
// Keccak-256 (domainByte=0x01) over the canonical 32-byte big-endian encodings
// of inputs and reduces the 32-byte digest modulo the native scalar field
// order, using only plain PLONK gates (no api.Commit).
func keccak256FieldElementsPlain(api frontend.API, domainByte byte, inputs ...frontend.Variable) frontend.Variable {
	const rateBytes = 136 // 1088 bits = 17 lanes of 64 bits

	// Convert inputs into big-endian bytes, each byte stored as 8 LSB-first bits.
	fieldBits := api.Compiler().FieldBitLen()
	msgBytes := make([][8]frontend.Variable, 0, len(inputs)*32)
	for _, x := range inputs {
		b := api.ToBinary(x, fieldBits) // LSB-first; enforces canonical 0 <= x < r.
		padded := make([]frontend.Variable, 256)
		copy(padded, b)
		for i := fieldBits; i < 256; i++ {
			padded[i] = 0
		}
		for byteIdx := range 32 {
			lo := (31 - byteIdx) * 8
			var bb [8]frontend.Variable
			copy(bb[:], padded[lo:lo+8])
			msgBytes = append(msgBytes, bb)
		}
	}

	// Pad to a multiple of rateBytes (136 bytes).
	rem := len(msgBytes) % rateBytes
	padLen := rateBytes - rem
	padBytes := make([]byte, padLen)
	padBytes[0] = domainByte
	padBytes[padLen-1] |= 0x80
	for _, pb := range padBytes {
		var bb [8]frontend.Variable
		for i := range 8 {
			bb[i] = (pb >> uint(i)) & 1
		}
		msgBytes = append(msgBytes, bb)
	}

	// Initialize state to zero.
	var state [25]lane64
	for l := range 25 {
		for i := range 64 {
			state[l][i] = 0
		}
	}

	// Absorb blocks.
	for blk := 0; blk < len(msgBytes); blk += rateBytes {
		for lane := range rateBytes / 8 {
			for byteInLane := range 8 {
				bb := msgBytes[blk+lane*8+byteInLane]
				for bit := range 8 {
					bitPos := byteInLane*8 + bit
					if blk == 0 {
						state[lane][bitPos] = bb[bit]
					} else {
						state[lane][bitPos] = api.Xor(state[lane][bitPos], bb[bit])
					}
				}
			}
		}
		keccakF1600Plain(api, &state)
	}

	// Squeeze first 32 bytes (4 lanes, little-endian bytes per lane) and reduce
	// the 32-byte big-endian digest modulo the native scalar field order.
	var acc frontend.Variable = 0
	for lane := range 4 {
		for byteInLane := range 8 {
			lo := byteInLane * 8
			byteVal := api.FromBinary(state[lane][lo : lo+8]...)
			acc = api.Add(api.Mul(acc, 256), byteVal)
		}
	}

	return acc
}
