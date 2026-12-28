/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package e4 implements the degree-4 extension field F_{p^4} of the Goldilocks
// prime field F_p (p = 2^64 - 2^32 + 1 = 0xffffffff00000001).
//
// Tower construction over upstream gnark-crypto goldilocks/extensions.E2:
//
//	F_{p^2} = F_p[u] / (u^2 - 7)
//	F_{p^4} = F_{p^2}[v] / (v^2 - u)  ≅  F_p[v] / (v^4 - 7)
//
// Irreducibility: p ≡ 1 (mod 4) and p ≡ 6 (mod 7), so (7/p) = (6/7) = -1 and
// (-1/p) = +1. Thus N_{F_{p^2}/F_p}(u) = -7 is a quadratic non-residue in F_p,
// guaranteeing u is a non-square in F_{p^2} and v^4 - 7 is irreducible over F_p.
//
// Field size: log2(|F_{p^4}|) = 4 * log2(2^64 - 2^32 + 1) ≈ 256.00 bits,
// exceeding BN254's 253.60-bit scalar field and clearing 128-bit round-by-round
// WHIR soundness in both UniqueDecoding and Johnson regimes.
package e4

import (
	"crypto/rand"
	"encoding/binary"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark-crypto/field/goldilocks/extensions"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Degree is the extension degree [F_{p^4} : F_p].
const Degree = 4

// Bytes is the canonical serialized byte length of an E4 element (4 * 8 = 32 bytes).
const Bytes = Degree * fr.Bytes

// ErrNonCanonical is returned by SetBytesCanonical when an input slice has the
// wrong length or contains a limb >= p.
var ErrNonCanonical = errors.New("e4: non-canonical Goldilocks E4 encoding")

// E4 represents an element B0 + B1*v of F_{p^4} = F_{p^2}[v] / (v^2 - u).
type E4 struct {
	B0, B1 extensions.E2
}

// Zero returns the additive identity of F_{p^4}.
func Zero() E4 { return E4{} }

// One returns the multiplicative identity of F_{p^4}.
func One() E4 {
	var z E4
	z.SetOne()

	return z
}

// FromBase embeds a base-field element x ∈ F_p into F_{p^4}.
func FromBase(x fr.Element) E4 {
	return E4{B0: extensions.E2{A0: x}}
}

// FromUint64 returns the F_{p^4} embedding of a uint64 value.
func FromUint64(v uint64) E4 {
	var z E4
	z.SetUint64(v)

	return z
}

// Set sets z = x and returns z.
func (z *E4) Set(x *E4) *E4 {
	z.B0 = x.B0
	z.B1 = x.B1

	return z
}

// SetZero sets z = 0 and returns z.
func (z *E4) SetZero() *E4 {
	z.B0.SetZero()
	z.B1.SetZero()

	return z
}

// SetOne sets z = 1 and returns z.
func (z *E4) SetOne() *E4 {
	z.B0.SetOne()
	z.B1.SetZero()

	return z
}

// SetBase sets z to the base-field element x and returns z.
func (z *E4) SetBase(x *fr.Element) *E4 {
	z.B0.A0 = *x
	z.B0.A1.SetZero()
	z.B1.SetZero()

	return z
}

// SetUint64 sets z to the base-field embedding of v and returns z.
func (z *E4) SetUint64(v uint64) *E4 {
	z.B0.A0.SetUint64(v)
	z.B0.A1.SetZero()
	z.B1.SetZero()

	return z
}

// IsZero reports whether z == 0.
func (z *E4) IsZero() bool {
	return z.B0.IsZero() && z.B1.IsZero()
}

// IsOne reports whether z == 1.
func (z *E4) IsOne() bool {
	return z.B0.IsOne() && z.B1.IsZero()
}

// Equal reports whether z == x.
func (z *E4) Equal(x *E4) bool {
	return z.B0.Equal(&x.B0) && z.B1.Equal(&x.B1)
}

// Add sets z = x + y and returns z.
func (z *E4) Add(x, y *E4) *E4 {
	z.B0.A0.Add(&x.B0.A0, &y.B0.A0)
	z.B0.A1.Add(&x.B0.A1, &y.B0.A1)
	z.B1.A0.Add(&x.B1.A0, &y.B1.A0)
	z.B1.A1.Add(&x.B1.A1, &y.B1.A1)

	return z
}

// AddBase sets z = x + y (with y ∈ F_p) and returns z.
func (z *E4) AddBase(x *E4, y *fr.Element) *E4 {
	z.B0.A0.Add(&x.B0.A0, y)
	z.B0.A1 = x.B0.A1
	z.B1 = x.B1

	return z
}

// Sub sets z = x - y and returns z.
func (z *E4) Sub(x, y *E4) *E4 {
	z.B0.A0.Sub(&x.B0.A0, &y.B0.A0)
	z.B0.A1.Sub(&x.B0.A1, &y.B0.A1)
	z.B1.A0.Sub(&x.B1.A0, &y.B1.A0)
	z.B1.A1.Sub(&x.B1.A1, &y.B1.A1)

	return z
}

// SubBase sets z = x - y (with y ∈ F_p) and returns z.
func (z *E4) SubBase(x *E4, y *fr.Element) *E4 {
	z.B0.A0.Sub(&x.B0.A0, y)
	z.B0.A1 = x.B0.A1
	z.B1 = x.B1

	return z
}

// Neg sets z = -x and returns z.
func (z *E4) Neg(x *E4) *E4 {
	z.B0.A0.Neg(&x.B0.A0)
	z.B0.A1.Neg(&x.B0.A1)
	z.B1.A0.Neg(&x.B1.A0)
	z.B1.A1.Neg(&x.B1.A1)

	return z
}

// Double sets z = 2*x and returns z.
func (z *E4) Double(x *E4) *E4 {
	z.B0.A0.Double(&x.B0.A0)
	z.B0.A1.Double(&x.B0.A1)
	z.B1.A0.Double(&x.B1.A0)
	z.B1.A1.Double(&x.B1.A1)

	return z
}

//lint:ignore U1000 used by e4MulGeneric in purego builds and tests
func mulBy7(x *fr.Element) fr.Element {
	var t2, t4, t8, res fr.Element
	t2.Double(x)
	t4.Double(&t2)
	t8.Double(&t4)
	res.Sub(&t8, x)

	return res
}

//lint:ignore U1000 used by e4MulGeneric in purego builds and tests
func e2MulInline(a0, a1, b0, b1 *fr.Element) (r0, r1 fr.Element) {
	var p0, p1, s0, s1, p2 fr.Element
	p0.Mul(a0, b0)
	p1.Mul(a1, b1)
	s0.Add(a0, a1)
	s1.Add(b0, b1)
	p2.Mul(&s0, &s1)
	r1.Sub(&p2, &p0)
	r1.Sub(&r1, &p1)
	t7 := mulBy7(&p1)
	r0.Add(&p0, &t7)

	return r0, r1
}

// Mul sets z = x * y in F_{p^4} = F_{p^2}[v]/(v^2 - u) using Karatsuba
// multiplication. Aliasing-safe for all pointer combinations.
func (z *E4) Mul(x, y *E4) *E4 {
	e4Mul(z, x, y)

	return z
}

//lint:ignore U1000 used in purego builds and tests
func e4MulGeneric(z, x, y *E4) {
	a0, a1 := e2MulInline(&x.B0.A0, &x.B0.A1, &y.B0.A0, &y.B0.A1)
	b0, b1 := e2MulInline(&x.B1.A0, &x.B1.A1, &y.B1.A0, &y.B1.A1)
	var sx0, sx1, sy0, sy1 fr.Element
	sx0.Add(&x.B0.A0, &x.B1.A0)
	sx1.Add(&x.B0.A1, &x.B1.A1)
	sy0.Add(&y.B0.A0, &y.B1.A0)
	sy1.Add(&y.B0.A1, &y.B1.A1)
	c0, c1 := e2MulInline(&sx0, &sx1, &sy0, &sy1)
	c0.Sub(&c0, &a0)
	c0.Sub(&c0, &b0)
	c1.Sub(&c1, &a1)
	c1.Sub(&c1, &b1)
	// u * (b0 + b1*u) = 7*b1 + b0*u
	ub0 := mulBy7(&b1)
	z.B0.A0.Add(&a0, &ub0)
	z.B0.A1.Add(&a1, &b0)
	z.B1.A0 = c0
	z.B1.A1 = c1
}

// MulByBase sets z = x * y (with y ∈ F_p) and returns z.
func (z *E4) MulByBase(x *E4, y *fr.Element) *E4 {
	e4MulByBase(z, x, y)

	return z
}

//lint:ignore U1000 used in purego builds and tests
func e4MulByBaseGeneric(z, x *E4, y *fr.Element) {
	yv := *y
	z.B0.A0.Mul(&x.B0.A0, &yv)
	z.B0.A1.Mul(&x.B0.A1, &yv)
	z.B1.A0.Mul(&x.B1.A0, &yv)
	z.B1.A1.Mul(&x.B1.A1, &yv)
}

// Square sets z = x^2 in F_{p^4} using 2 E2 multiplications. Aliasing-safe.
func (z *E4) Square(x *E4) *E4 {
	var c0, c2, ab, uB1, uAB extensions.E2
	c0.Add(&x.B0, &x.B1)
	uB1.MulByQuadraticNonResidue(&x.B1)
	c2.Add(&x.B0, &uB1)
	ab.Mul(&x.B0, &x.B1)
	uAB.MulByQuadraticNonResidue(&ab)
	z.B0.Mul(&c0, &c2)
	z.B0.Sub(&z.B0, &ab)
	z.B0.Sub(&z.B0, &uAB)
	z.B1.Double(&ab)

	return z
}

// Inverse sets z = x^{-1} in F_{p^4} (or 0 if x == 0, matching gnark-crypto).
// Aliasing-safe.
func (z *E4) Inverse(x *E4) *E4 {
	var t0, t1, ut1, norm, normInv extensions.E2
	t0.Square(&x.B0)
	t1.Square(&x.B1)
	ut1.MulByQuadraticNonResidue(&t1)
	norm.Sub(&t0, &ut1)
	if norm.IsZero() {
		return z.SetZero()
	}
	normInv.Inverse(&norm)
	var b0, b1 extensions.E2
	b0.Mul(&x.B0, &normInv)
	b1.Mul(&x.B1, &normInv)
	b1.Neg(&b1)
	z.B0 = b0
	z.B1 = b1

	return z
}

// Div sets z = x / y = x * y^{-1} and returns z. Aliasing-safe.
func (z *E4) Div(x, y *E4) *E4 {
	var inv E4
	inv.Inverse(y)

	return z.Mul(x, &inv)
}

// BatchInvert returns a slice containing the inverses of a (with 0 -> 0) using
// Montgomery's trick (1 inversion + 3(n-1) multiplications).
func BatchInvert(a []E4) []E4 {
	res := make([]E4, len(a))
	BatchInvertInto(res, a)

	return res
}

// BatchInvertInto writes the inverses of a into dst (len(dst) >= len(a)),
// mapping 0 -> 0. dst and a may alias identically.
func BatchInvertInto(dst, a []E4) {
	n := len(a)
	if n == 0 {
		return
	}
	// Collect non-zero indices and prefix products.
	zeroes := make([]bool, n)
	acc := One()
	prefix := make([]E4, n)
	for i := range n {
		if a[i].IsZero() {
			zeroes[i] = true
			prefix[i] = acc

			continue
		}
		prefix[i] = acc
		acc.Mul(&acc, &a[i])
	}
	var invAcc E4
	invAcc.Inverse(&acc)
	for i := n - 1; i >= 0; i-- {
		if zeroes[i] {
			dst[i].SetZero()

			continue
		}
		orig := a[i]
		dst[i].Mul(&prefix[i], &invAcc)
		invAcc.Mul(&invAcc, &orig)
	}
}

// Coords returns the 4 base-field coordinates [B0.A0, B0.A1, B1.A0, B1.A1].
func (z *E4) Coords() [Degree]fr.Element {
	return [Degree]fr.Element{z.B0.A0, z.B0.A1, z.B1.A0, z.B1.A1}
}

// SetCoords sets z from the 4 base-field coordinates [B0.A0, B0.A1, B1.A0, B1.A1].
func (z *E4) SetCoords(c [Degree]fr.Element) *E4 {
	z.B0.A0 = c[0]
	z.B0.A1 = c[1]
	z.B1.A0 = c[2]
	z.B1.A1 = c[3]

	return z
}

// Bytes encodes z as 32 canonical big-endian bytes (4 * 8-byte Goldilocks limbs).
func (z *E4) Bytes() [Bytes]byte {
	var out [Bytes]byte
	b0 := z.B0.A0.Bytes()
	b1 := z.B0.A1.Bytes()
	b2 := z.B1.A0.Bytes()
	b3 := z.B1.A1.Bytes()
	copy(out[0:8], b0[:])
	copy(out[8:16], b1[:])
	copy(out[16:24], b2[:])
	copy(out[24:32], b3[:])

	return out
}

// SetBytesCanonical decodes 32 big-endian bytes into z, rejecting any slice
// whose length is not 32 or where any 8-byte limb is >= p (0xffffffff00000001).
func (z *E4) SetBytesCanonical(b []byte) error {
	if len(b) != Bytes {
		return errors.Wrapf(ErrNonCanonical, "got %d bytes, want %d", len(b), Bytes)
	}
	var c [Degree]fr.Element
	for i := range Degree {
		if err := c[i].SetBytesCanonical(b[i*fr.Bytes : (i+1)*fr.Bytes]); err != nil {
			return errors.Wrapf(ErrNonCanonical, "limb %d: %v", i, err)
		}
	}
	z.SetCoords(c)

	return nil
}

// SetRandom samples a cryptographically uniform element of F_{p^4} from
// crypto/rand via rejection sampling (zero modular bias).
func (z *E4) SetRandom() (*E4, error) {
	var c [Degree]fr.Element
	for i := range Degree {
		v, err := randomBase()
		if err != nil {
			return nil, err
		}
		c[i] = v
	}
	z.SetCoords(c)

	return z, nil
}

const goldilocksModulus uint64 = 0xffffffff00000001

func randomBase() (fr.Element, error) {
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return fr.Element{}, errors.Wrap(err, "e4: crypto/rand failed")
		}
		u := binary.BigEndian.Uint64(buf[:])
		if u < goldilocksModulus {
			var e fr.Element
			e.SetUint64(u)

			return e, nil
		}
	}
}
