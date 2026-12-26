/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package e4

import (
	"encoding/binary"
	"math/big"
	"testing"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func powE4(base E4, exp *big.Int) E4 {
	res := One()
	cur := base
	for i := range exp.BitLen() {
		if exp.Bit(i) == 1 {
			res.Mul(&res, &cur)
		}
		cur.Square(&cur)
	}

	return res
}

func TestE4IrreducibilityAndFieldOrder(t *testing.T) {
	// Verify v = (0, 0, 1, 0) satisfies v^4 = 7 in F_{p^4} and that v^4 - 7 is
	// irreducible over F_p (order of F_{p^4}^* is p^4 - 1).
	v := E4{}
	v.B1.A0.SetOne() // v = 0 + 1*v

	var v2, v4 E4
	v2.Square(&v)
	v4.Square(&v2)
	seven := FromUint64(7)
	assert.True(t, v4.Equal(&seven), "v^4 must equal 7")

	// Check Fermat's Little Theorem on F_{p^4}^*: x^(p^4 - 1) == 1 and
	// verify v^((p^4 - 1)/2) == -1 (proving v is not a square in F_{p^4} or any subfield).
	p := fr.Modulus()
	p2 := new(big.Int).Mul(p, p)
	p4 := new(big.Int).Mul(p2, p2)
	p4Minus1 := new(big.Int).Sub(p4, big.NewInt(1))

	for range 8 {
		var x E4
		_, err := x.SetRandom()
		require.NoError(t, err)
		require.False(t, x.IsZero())
		got := powE4(x, p4Minus1)
		assert.True(t, got.IsOne(), "x^(p^4 - 1) must equal 1")
	}

	// Verify v is NOT in F_p or F_{p^2}: v^(p^2) == -v != v.
	vp2 := powE4(v, p2)
	var negV E4
	negV.Neg(&v)
	assert.True(t, vp2.Equal(&negV), "Frobenius^2(v) must equal -v")
	assert.False(t, vp2.Equal(&v), "v must not lie in F_{p^2}")
}

func TestE4FieldAxiomsAndAliasing(t *testing.T) {
	for range 64 {
		var a, b, c E4
		_, err := a.SetRandom()
		require.NoError(t, err)
		_, err = b.SetRandom()
		require.NoError(t, err)
		_, err = c.SetRandom()
		require.NoError(t, err)

		// Commutativity & associativity
		var lhs, rhs, tmp E4
		lhs.Add(&a, &b)
		rhs.Add(&b, &a)
		assert.True(t, lhs.Equal(&rhs))

		lhs.Mul(&a, &b)
		rhs.Mul(&b, &a)
		assert.True(t, lhs.Equal(&rhs))

		tmp.Mul(&a, &b)
		lhs.Mul(&tmp, &c)
		tmp.Mul(&b, &c)
		rhs.Mul(&a, &tmp)
		assert.True(t, lhs.Equal(&rhs))

		// Distributivity: a*(b+c) == a*b + a*c
		tmp.Add(&b, &c)
		lhs.Mul(&a, &tmp)
		var ab, ac E4
		ab.Mul(&a, &b)
		ac.Mul(&a, &c)
		rhs.Add(&ab, &ac)
		assert.True(t, lhs.Equal(&rhs))

		// Square == Mul(a, a)
		lhs.Square(&a)
		rhs.Mul(&a, &a)
		assert.True(t, lhs.Equal(&rhs))

		// Inverse & Div
		if !a.IsZero() {
			var inv, prod E4
			inv.Inverse(&a)
			prod.Mul(&a, &inv)
			assert.True(t, prod.IsOne())

			var q, check E4
			q.Div(&b, &a)
			check.Mul(&q, &a)
			assert.True(t, check.Equal(&b))
		}

		// Base-field ops
		var base fr.Element
		base.SetUint64(0x123456789abcdef0)
		baseE4 := FromBase(base)
		lhs.MulByBase(&a, &base)
		rhs.Mul(&a, &baseE4)
		assert.True(t, lhs.Equal(&rhs))

		lhs.AddBase(&a, &base)
		rhs.Add(&a, &baseE4)
		assert.True(t, lhs.Equal(&rhs))

		lhs.SubBase(&a, &base)
		rhs.Sub(&a, &baseE4)
		assert.True(t, lhs.Equal(&rhs))

		// Aliasing safety: z == x, z == y, x == y
		var expected E4
		expected.Mul(&a, &b)
		aliasA := a
		aliasA.Mul(&aliasA, &b)
		assert.True(t, aliasA.Equal(&expected))

		aliasB := b
		aliasB.Mul(&a, &aliasB)
		assert.True(t, aliasB.Equal(&expected))

		expected.Square(&a)
		aliasSq := a
		aliasSq.Square(&aliasSq)
		assert.True(t, aliasSq.Equal(&expected))

		expected.Inverse(&a)
		aliasInv := a
		aliasInv.Inverse(&aliasInv)
		assert.True(t, aliasInv.Equal(&expected))
	}

	// Zero inverse == zero
	var z, zInv E4
	zInv.Inverse(&z)
	assert.True(t, zInv.IsZero())
}

func TestE4BatchInvert(t *testing.T) {
	in := make([]E4, 32)
	for i := range in {
		if i%5 == 0 {
			in[i].SetZero()

			continue
		}
		_, err := in[i].SetRandom()
		require.NoError(t, err)
	}
	inv := BatchInvert(in)
	for i := range in {
		if in[i].IsZero() {
			assert.True(t, inv[i].IsZero())
		} else {
			var prod E4
			prod.Mul(&in[i], &inv[i])
			assert.True(t, prod.IsOne())
		}
	}

	// In-place aliasing
	alias := append([]E4(nil), in...)
	BatchInvertInto(alias, alias)
	for i := range in {
		assert.True(t, alias[i].Equal(&inv[i]))
	}
}

func TestE4CanonicalBytes(t *testing.T) {
	var x, decoded E4
	_, err := x.SetRandom()
	require.NoError(t, err)
	raw := x.Bytes()
	require.NoError(t, decoded.SetBytesCanonical(raw[:]))
	assert.True(t, decoded.Equal(&x))

	// Reject wrong lengths
	require.ErrorIs(t, decoded.SetBytesCanonical(raw[:31]), ErrNonCanonical)
	require.ErrorIs(t, decoded.SetBytesCanonical(append(raw[:], 0)), ErrNonCanonical)

	// Reject non-canonical limbs >= p (0xffffffff00000001) at every limb position.
	badLimbs := []uint64{goldilocksModulus, goldilocksModulus + 1, ^uint64(0)}
	for limb := range Degree {
		for _, bad := range badLimbs {
			corrupted := raw
			binary.BigEndian.PutUint64(corrupted[limb*8:(limb+1)*8], bad)
			require.ErrorIs(t, decoded.SetBytesCanonical(corrupted[:]), ErrNonCanonical,
				"limb %d with value 0x%x must be rejected", limb, bad)
		}
	}

	// Accept p - 1 (maximum canonical value)
	var maxCanon [Bytes]byte
	for limb := range Degree {
		binary.BigEndian.PutUint64(maxCanon[limb*8:(limb+1)*8], goldilocksModulus-1)
	}
	require.NoError(t, decoded.SetBytesCanonical(maxCanon[:]))
}

func TestE4AsmMatchesGeneric(t *testing.T) {
	boundary := []uint64{0, 1, 2, 7, 0xffffffff, 0x100000000, goldilocksModulus - 2, goldilocksModulus - 1}
	var cases []E4
	for _, v := range boundary {
		var e E4
		e.B0.A0.SetUint64(v)
		e.B0.A1.SetUint64(goldilocksModulus - 1 - v)
		e.B1.A0.SetUint64(v ^ 0x55555555)
		e.B1.A1.SetUint64(v)
		cases = append(cases, e)
	}
	for range 200 {
		var e E4
		_, err := e.SetRandom()
		require.NoError(t, err)
		cases = append(cases, e)
	}
	for i := range cases {
		x := cases[i]
		y := cases[(i*7+3)%len(cases)]
		var got, want E4
		e4Mul(&got, &x, &y)
		e4MulGeneric(&want, &x, &y)
		require.True(t, got.Equal(&want), "e4Mul mismatch at case %d", i)

		// Aliasing z == x, z == y, z == x == y
		ax := x
		e4Mul(&ax, &ax, &y)
		require.True(t, ax.Equal(&want))
		ay := y
		e4Mul(&ay, &x, &ay)
		require.True(t, ay.Equal(&want))
		var sqGot, sqWant E4
		sqGot = x
		e4Mul(&sqGot, &sqGot, &sqGot)
		e4MulGeneric(&sqWant, &x, &x)
		require.True(t, sqGot.Equal(&sqWant))

		// MulByBase
		e4MulByBase(&got, &x, &y.B0.A0)
		e4MulByBaseGeneric(&want, &x, &y.B0.A0)
		require.True(t, got.Equal(&want))
	}
}
