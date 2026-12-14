/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package frvec

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/stretchr/testify/require"
)

func randElems(t *testing.T, n int) []fr.Element {
	t.Helper()
	out := make([]fr.Element, n)
	for i := range out {
		_, err := out[i].SetRandom()
		require.NoError(t, err)
	}

	return out
}

func TestFold(t *testing.T) {
	for _, n := range []int{0, 2, 4, 16, 128, 1024} {
		orig := randElems(t, n)
		r := randElems(t, 1)[0]

		want := polynomial.MultiLin(append([]fr.Element(nil), orig...))
		if n > 0 {
			want.Fold(r)
		}

		got := Fold(polynomial.MultiLin(append([]fr.Element(nil), orig...)), r)
		require.Equal(t, want, got, "n=%d", n)
	}
}

func TestBoundaryValuesAndFoldRange(t *testing.T) {
	var zero, one, qMinusOne fr.Element
	one.SetOne()
	qMinusOne.Sub(&zero, &one)

	// Exercise carry propagation and REDUCE_Q boundaries (0, 1, q-1).
	vals := []fr.Element{zero, one, qMinusOne, qMinusOne, one, zero, qMinusOne, qMinusOne}
	hi := []fr.Element{qMinusOne, qMinusOne, zero, qMinusOne, qMinusOne, one, one, zero}

	// FoldRange with boundary values and n=0, n=1, n=len(vals).
	for _, n := range []int{0, 1, len(vals)} {
		for _, r := range []fr.Element{zero, one, qMinusOne} {
			got := append([]fr.Element(nil), vals[:n]...)
			want := append([]fr.Element(nil), vals[:n]...)
			for i := range n {
				var diff fr.Element
				diff.Sub(&hi[i], &want[i]).Mul(&diff, &r)
				want[i].Add(&want[i], &diff)
			}
			FoldRange(got, hi[:n], r)
			require.Equal(t, want, got, "FoldRange n=%d", n)
		}
	}

	// Eq with m=0 leaves eq[0] intact.
	eq0 := []fr.Element{qMinusOne}
	Eq(eq0, nil)
	require.Equal(t, qMinusOne, eq0[0])

	// InnerProd with boundary values and n=0, n=1.
	require.Equal(t, zero, InnerProd(nil, nil))
	var want1 fr.Element
	want1.Mul(&qMinusOne, &qMinusOne)
	require.Equal(t, want1, InnerProd([]fr.Element{qMinusOne}, []fr.Element{qMinusOne}))

	// ProductEvalRange0 with start > 0 and non-zero initial local accumulator.
	const half = 4
	localWant := []fr.Element{one, qMinusOne, one}
	localGot := append([]fr.Element(nil), localWant...)
	var f2, w2, p fr.Element
	for b := 1; b < half; b++ {
		bh := b + half
		p.Mul(&vals[b], &hi[b])
		localWant[0].Add(&localWant[0], &p)
		p.Mul(&vals[bh], &hi[bh])
		localWant[1].Add(&localWant[1], &p)
		f2.Double(&vals[bh]).Sub(&f2, &vals[b])
		w2.Double(&hi[bh]).Sub(&w2, &hi[b])
		p.Mul(&f2, &w2)
		localWant[2].Add(&localWant[2], &p)
	}
	ProductEvalRange0(vals, hi, 1, half, half, localGot)
	require.Equal(t, localWant, localGot)
}

func TestEqAndAddEqLastLevel(t *testing.T) {
	for _, m := range []int{1, 2, 4, 8, 10} {
		n := 1 << m
		pt := randElems(t, m)
		coef := randElems(t, 1)[0]

		want := make(polynomial.MultiLin, n)
		want[0] = coef
		want.Eq(pt)

		got := make([]fr.Element, n)
		got[0] = coef
		Eq(got, pt)
		require.Equal(t, []fr.Element(want), got, "Eq m=%d", m)

		// AddEqLastLevel
		dstWant := randElems(t, n)
		dstGot := append([]fr.Element(nil), dstWant...)
		for i := range n {
			dstWant[i].Add(&dstWant[i], &want[i])
		}
		sub := make([]fr.Element, n/2)
		sub[0] = coef
		if m > 1 {
			Eq(sub, pt[:m-1])
		}
		AddEqLastLevel(dstGot, sub, &pt[m-1])
		require.Equal(t, dstWant, dstGot, "AddEqLastLevel m=%d", m)
	}
}

func TestProductEvalRange0(t *testing.T) {
	const half = 137
	f := randElems(t, 2*half)
	w := randElems(t, 2*half)

	want := make([]fr.Element, 3)
	var f2, w2, p fr.Element
	for b := range half {
		bh := b + half
		p.Mul(&f[b], &w[b])
		want[0].Add(&want[0], &p)
		p.Mul(&f[bh], &w[bh])
		want[1].Add(&want[1], &p)
		f2.Double(&f[bh]).Sub(&f2, &f[b])
		w2.Double(&w[bh]).Sub(&w2, &w[b])
		p.Mul(&f2, &w2)
		want[2].Add(&want[2], &p)
	}

	got := make([]fr.Element, 3)
	ProductEvalRange0(f, w, 0, half, half, got)
	require.Equal(t, want, got)
}

func TestLayerGruenEval(t *testing.T) {
	const half = 129
	l1 := randElems(t, 2*half)
	r1 := randElems(t, 2*half)
	l2 := randElems(t, 2*half)
	r2 := randElems(t, 2*half)
	eq := randElems(t, half)

	var want1, wantInf, dL1, dR1, dL2, dR2, a, c fr.Element
	for b := range half {
		bh := b + half
		a.Mul(&l1[bh], &r1[bh])
		c.Mul(&l2[bh], &r2[bh])
		a.Add(&a, &c).Mul(&a, &eq[b])
		want1.Add(&want1, &a)

		dL1.Sub(&l1[bh], &l1[b])
		dR1.Sub(&r1[bh], &r1[b])
		dL2.Sub(&l2[bh], &l2[b])
		dR2.Sub(&r2[bh], &r2[b])
		a.Mul(&dL1, &dR1)
		c.Mul(&dL2, &dR2)
		a.Add(&a, &c).Mul(&a, &eq[b])
		wantInf.Add(&wantInf, &a)
	}

	got1, gotInf := LayerGruenEval(l1, r1, l2, r2, eq, half)
	require.Equal(t, want1, got1)
	require.Equal(t, wantInf, gotInf)
}

func TestNewKernels(t *testing.T) {
	const n = 131
	a := randElems(t, n)
	b := randElems(t, n)
	s := randElems(t, 1)[0]

	// InnerProd
	var wantIP, tmp fr.Element
	for i := range n {
		tmp.Mul(&a[i], &b[i])
		wantIP.Add(&wantIP, &tmp)
	}
	require.Equal(t, wantIP, InnerProd(a, b))

	// InnerProdStrided4 & AddScaledStrided4
	tab := randElems(t, 4*n)
	for col := range 4 {
		var wantS fr.Element
		for i := range n {
			tmp.Mul(&tab[4*i+col], &b[i])
			wantS.Add(&wantS, &tmp)
		}
		require.Equal(t, wantS, InnerProdStrided4(tab, b, col), "col=%d", col)

		wantW := append([]fr.Element(nil), tab...)
		for i := range n {
			tmp.Mul(&b[i], &s)
			wantW[4*i+col].Add(&wantW[4*i+col], &tmp)
		}
		gotW := append([]fr.Element(nil), tab...)
		AddScaledStrided4(gotW, b, &s, col)
		require.Equal(t, wantW, gotW, "AddScaledStrided4 col=%d", col)
	}

	// MulPairs
	src := randElems(t, 2*n)
	wantPairs := make([]fr.Element, n)
	for i := range n {
		wantPairs[i].Mul(&src[2*i], &src[2*i+1])
	}
	gotPairs := make([]fr.Element, n)
	MulPairs(gotPairs, src)
	require.Equal(t, wantPairs, gotPairs)

	// MulByConst
	wantMC := append([]fr.Element(nil), a...)
	for i := range n {
		wantMC[i].Mul(&wantMC[i], &s)
	}
	gotMC := append([]fr.Element(nil), a...)
	MulByConst(gotMC, &s)
	require.Equal(t, wantMC, gotMC)

	// HalvesScaled
	wantL := make([]fr.Element, n)
	wantR := make([]fr.Element, n)
	for i := range n {
		wantL[i].Mul(&src[2*i], &s)
		wantR[i] = src[2*i+1]
	}
	gotL := make([]fr.Element, n)
	gotR := make([]fr.Element, n)
	HalvesScaled(gotL, gotR, src, &s)
	require.Equal(t, wantL, gotL)
	require.Equal(t, wantR, gotR)
}
