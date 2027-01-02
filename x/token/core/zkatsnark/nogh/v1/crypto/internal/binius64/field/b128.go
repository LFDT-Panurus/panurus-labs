// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package field implements GF(2^128) (GHASH polynomial basis X^128 + X^7 + X^2 + X + 1,
// LSB-first) and the Rijndael8b (B8) isomorphism used by Binius64+1.
package field

import (
	"encoding/binary"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// B128 represents an element of GF(2^128) with irreducible polynomial X^128 + X^7 + X^2 + X + 1.
// Bit i in [0, 63] of Lo is the coefficient of X^i; bit j in [0, 63] of Hi is the coefficient
// of X^(64+j). Wire serialization is 16 bytes little-endian (Lo then Hi).
type B128 struct {
	Lo uint64
	Hi uint64
}

var (
	// Zero is the additive identity of GF(2^128).
	Zero = B128{Lo: 0, Hi: 0}
	// One is the multiplicative identity of GF(2^128).
	One = B128{Lo: 1, Hi: 0}
	// MultiplicativeGenerator is the canonical generator matching binius_field::Ghash128b.
	MultiplicativeGenerator = B128{Lo: 0x9152df59d87a9186, Hi: 0x494ef99794d5244f}
	// TraceOneElement is 1 << 121, the lowest single-bit element of trace 1 in Ghash128b.
	TraceOneElement = B128{Lo: 0, Hi: uint64(1) << 57}
)

// b8BasisImages are the images of 1<<0 .. 1<<7 under the Rijndael8b -> Ghash128b isomorphism
// (crates/field/src/fields/ghash.rs LOOKUP_TABLE).
var b8BasisImages = [8]B128{
	{Lo: 0x0000000000000001, Hi: 0x0000000000000000}, // 1 << 0
	{Lo: 0x6b8330483c2e9849, Hi: 0x0dcb364640a222fe}, // 1 << 1
	{Lo: 0x7573da4a5f7710ed, Hi: 0x3d5bd35c94646a24}, // 1 << 2
	{Lo: 0x41a12db1f974f3ac, Hi: 0x6d58c4e181f9199f}, // 1 << 3
	{Lo: 0x5e2f716f4ede412f, Hi: 0xa72ec17764d7ced5}, // 1 << 4
	{Lo: 0x5cb10fbabcf00118, Hi: 0x4d52354a3a3d8c86}, // 1 << 5
	{Lo: 0x95ed1f57f3632d4d, Hi: 0x553e92e8bc0ae9a7}, // 1 << 6
	{Lo: 0x512625b1f09fa87e, Hi: 0x93252331bf042b11}, // 1 << 7
}

var b8ToB128Table [256]B128

func init() {
	b8ToB128Table[0] = Zero
	for bit := range 8 {
		stride := 1 << bit
		img := b8BasisImages[bit]
		for j := range stride {
			b8ToB128Table[j+stride] = b8ToB128Table[j].Add(img)
		}
	}
}

// FromB8 maps a Rijndael8b element into Ghash128b via the canonical field isomorphism.
func FromB8(v uint8) B128 {
	return b8ToB128Table[v]
}

// Basis returns the i-th standard GF(2)-basis element (X^i) for 0 <= i < 128.
func Basis(i int) B128 {
	if i < 0 || i >= 128 {
		return Zero
	}
	if i < 64 {
		return B128{Lo: uint64(1) << uint(i)}
	}

	return B128{Hi: uint64(1) << uint(i-64)}
}

// FromWords packs two 64-bit words into a B128 (w0 in Lo, w1 in Hi), matching pack_words_concrete.
func FromWords(w0, w1 uint64) B128 {
	return B128{Lo: w0, Hi: w1}
}

// IsZero reports whether a == 0.
func (a B128) IsZero() bool {
	return a.Lo == 0 && a.Hi == 0
}

// Add returns a + b in GF(2^128) (bitwise XOR).
func (a B128) Add(b B128) B128 {
	return B128{Lo: a.Lo ^ b.Lo, Hi: a.Hi ^ b.Hi}
}

// Sub returns a - b in GF(2^128) (identical to Add in characteristic 2).
func (a B128) Sub(b B128) B128 {
	return B128{Lo: a.Lo ^ b.Lo, Hi: a.Hi ^ b.Hi}
}

// Mul returns a * b in GF(2^128).
func (a B128) Mul(b B128) B128 {
	return mulB128(a, b)
}

// Square returns a^2 in GF(2^128).
func (a B128) Square() B128 {
	return squareB128(a)
}

// Inv returns a^(-1) in GF(2^128), or Zero if a == 0 (matching InvertOrZero::invert_or_zero).
// Uses the Itoh-Tsujii addition chain for 2^128 - 2 = 2 * (2^127 - 1).
func (a B128) Inv() B128 {
	if a.IsZero() {
		return Zero
	}
	// pow2Chain computes x^(2^k) via k squarings.
	sqN := func(x B128, k int) B128 {
		for range k {
			x = x.Square()
		}

		return x
	}
	// Chain: 1, 2, 3, 6, 7, 14, 28, 56, 63, 126, 127
	x1 := a
	x2 := x1.Square().Mul(x1)     // 2^2 - 1
	x3 := x2.Square().Mul(x1)     // 2^3 - 1
	x6 := sqN(x3, 3).Mul(x3)      // 2^6 - 1
	x7 := x6.Square().Mul(x1)     // 2^7 - 1
	x14 := sqN(x7, 7).Mul(x7)     // 2^14 - 1
	x28 := sqN(x14, 14).Mul(x14)  // 2^28 - 1
	x56 := sqN(x28, 28).Mul(x28)  // 2^56 - 1
	x63 := sqN(x56, 7).Mul(x7)    // 2^63 - 1
	x126 := sqN(x63, 63).Mul(x63) // 2^126 - 1
	x127 := x126.Square().Mul(x1) // 2^127 - 1

	return x127.Square() // 2^128 - 2
}

// Trace returns Tr_{GF(2^128)/GF(2)}(a) = sum_{i=0}^{127} a^(2^i) as 0 or 1.
func (a B128) Trace() uint8 {
	// In Ghash128b, only basis bits 121 and 127 have trace 1 (ghash.rs:23).
	return uint8(((a.Hi >> 57) ^ (a.Hi >> 63)) & 1)
}

// AppendBytes appends the 16-byte little-endian encoding of a to dst.
func (a B128) AppendBytes(dst []byte) []byte {
	dst = binary.LittleEndian.AppendUint64(dst, a.Lo)

	return binary.LittleEndian.AppendUint64(dst, a.Hi)
}

// PutBytes writes the 16-byte little-endian encoding of a into dst (len >= 16).
func (a B128) PutBytes(dst []byte) {
	binary.LittleEndian.PutUint64(dst[0:8], a.Lo)
	binary.LittleEndian.PutUint64(dst[8:16], a.Hi)
}

// UnmarshalBytes decodes a 16-byte little-endian B128 element.
func UnmarshalBytes(src []byte) (B128, error) {
	if len(src) < 16 {
		return Zero, errors.Errorf("binius64/field: expected 16 bytes for B128, got %d", len(src))
	}

	return B128{
		Lo: binary.LittleEndian.Uint64(src[0:8]),
		Hi: binary.LittleEndian.Uint64(src[8:16]),
	}, nil
}

// NTTButterflySlice computes u[i] ^= v[i]*twiddle; v[i] ^= u[i] for i in 0..len(u).
// Panics if len(u) != len(v).
func NTTButterflySlice(u, v []B128, twiddle B128) {
	if len(u) != len(v) {
		panic("binius64/field: NTTButterflySlice mismatched slice lengths")
	}
	if len(u) == 0 {
		return
	}
	nttButterflySlice(u, v, twiddle)
}

// NTTInvButterflySlice computes v[i] ^= u[i]; u[i] ^= v[i]*twiddle for i in 0..len(u).
// Panics if len(u) != len(v).
func NTTInvButterflySlice(u, v []B128, twiddle B128) {
	if len(u) != len(v) {
		panic("binius64/field: NTTInvButterflySlice mismatched slice lengths")
	}
	if len(u) == 0 {
		return
	}
	nttInvButterflySlice(u, v, twiddle)
}

// NTTXorSlice computes v[i] ^= u[i] for i in 0..len(u) (twiddle == 0 fast path).
// Panics if len(u) != len(v).
func NTTXorSlice(u, v []B128) {
	if len(u) != len(v) {
		panic("binius64/field: NTTXorSlice mismatched slice lengths")
	}
	if len(u) == 0 {
		return
	}
	nttXorSlice(u, v)
}

// FoldSlice computes dst[i] = lo[i] ^ r*(hi[i] ^ lo[i]) for i in 0..len(dst).
// Panics if len(dst) != len(lo) || len(dst) != len(hi).
func FoldSlice(dst, lo, hi []B128, r B128) {
	if len(dst) != len(lo) || len(dst) != len(hi) {
		panic("binius64/field: FoldSlice mismatched slice lengths")
	}
	if len(dst) == 0 {
		return
	}
	foldSlice(dst, lo, hi, r)
}

// InnerProd computes sum_i a[i] * b[i] in GF(2^128).
// Panics if len(a) != len(b).
func InnerProd(a, b []B128) B128 {
	if len(a) != len(b) {
		panic("binius64/field: InnerProd mismatched slice lengths")
	}
	if len(a) == 0 {
		return Zero
	}

	return innerProd(a, b)
}

// MulAddSliceScalar computes dst[i] ^= src[i] * c for i in 0..len(dst).
// Panics if len(dst) != len(src).
func MulAddSliceScalar(dst, src []B128, c B128) {
	if len(dst) != len(src) {
		panic("binius64/field: MulAddSliceScalar mismatched slice lengths")
	}
	if len(dst) == 0 {
		return
	}
	mulAddSliceScalar(dst, src, c)
}

// SumcheckDeg2 computes (sum fLo[i]*gLo[i], sum fHi[i]*gHi[i], sum (fHi[i]^fLo[i])*(gHi[i]^gLo[i])).
// Panics if slice lengths differ.
func SumcheckDeg2(fLo, fHi, gLo, gHi []B128) (c0, p1, c2 B128) {
	if len(fLo) != len(fHi) || len(fLo) != len(gLo) || len(fLo) != len(gHi) {
		panic("binius64/field: SumcheckDeg2 mismatched slice lengths")
	}
	if len(fLo) == 0 {
		return Zero, Zero, Zero
	}

	return sumcheckDeg2(fLo, fHi, gLo, gHi)
}

// MulAddTriple computes sum_i eq[i] * (a[i]*b[i] ^ c[i]).
// Panics if slice lengths differ.
func MulAddTriple(eq, a, b, c []B128) B128 {
	if len(eq) != len(a) || len(eq) != len(b) || len(eq) != len(c) {
		panic("binius64/field: MulAddTriple mismatched slice lengths")
	}
	if len(eq) == 0 {
		return Zero
	}

	return mulAddTriple(eq, a, b, c)
}

// EqIndStep performs one tensor expansion step: for i in 0..len(src),
// v := src[i]*r; dst[i] = v; src[i] ^= v.
// Panics if len(dst) != len(src).
func EqIndStep(dst, src []B128, r B128) {
	if len(dst) != len(src) {
		panic("binius64/field: EqIndStep mismatched slice lengths")
	}
	if len(src) == 0 {
		return
	}
	eqIndStep(dst, src, r)
}

// FRIFoldLayer folds one contiguous FRI layer: for i in 0..len(dst),
// u := src[2*i]; v := src[2*i+1] ^ u; u ^= v*tw[i]; dst[i] = u ^ (v ^ u)*r.
// Panics if len(src) != 2*len(dst) or len(tw) < len(dst).
func FRIFoldLayer(dst, src, tw []B128, r B128) {
	if len(src) != 2*len(dst) || len(tw) < len(dst) {
		panic("binius64/field: FRIFoldLayer mismatched slice lengths")
	}
	if len(dst) == 0 {
		return
	}
	friFoldLayer(dst, src, tw[:len(dst)], r)
}

// SumcheckDeg2Interleaved computes (sum g[2i]*t[2i], sum g[2i+1]*t[2i+1],
// sum (g[2i+1]^g[2i])*(t[2i+1]^t[2i])) over interleaved tables of equal even length.
func SumcheckDeg2Interleaved(g, t []B128) (c0, p1, c2 B128) {
	if len(g) != len(t) || (len(g)&1) != 0 {
		panic("binius64/field: SumcheckDeg2Interleaved mismatched or odd slice lengths")
	}
	if len(g) == 0 {
		return Zero, Zero, Zero
	}

	return sumcheckDeg2Interleaved(g, t)
}

// FoldInterleaved computes dst[i] = src[2i] ^ (src[2i+1] ^ src[2i])*r for i in 0..len(dst).
// Safe when dst aliases src[:len(dst)].
func FoldInterleaved(dst, src []B128, r B128) {
	if len(src) != 2*len(dst) {
		panic("binius64/field: FoldInterleaved mismatched slice lengths")
	}
	if len(dst) == 0 {
		return
	}
	foldInterleaved(dst, src, r)
}

// SumcheckDeg3Rerand computes one degree-3 rerand sumcheck round polynomial coefficients
// (c0, c1, c2) for p(X) = sum_i e(X)*(a(X)*b(X) - c(X)) where each linear factor is
// f(X) = fLo[i] + (fHi[i] ^ fLo[i])*X. Panics if slice lengths differ.
func SumcheckDeg3Rerand(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi []B128) (c0, c1, c2 B128) {
	n := len(eqLo)
	if len(eqHi) != n || len(aLo) != n || len(aHi) != n || len(bLo) != n || len(bHi) != n || len(cLo) != n || len(cHi) != n {
		panic("binius64/field: SumcheckDeg3Rerand mismatched slice lengths")
	}
	if n == 0 {
		return Zero, Zero, Zero
	}

	return sumcheckDeg3Rerand(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi)
}

// NTTForwardLast2 fuses the final two NeighborsLast forward NTT layers (half=2 and half=1)
// in SIMD registers when supported, returning true if handled. tw2 must have length >= len(data)/4
// and tw1 must have length >= len(data)/2 (with tw2[0] == tw1[0] == Zero).
func NTTForwardLast2(data, tw2, tw1 []B128) bool {
	return nttForwardLast2(data, tw2, tw1)
}
