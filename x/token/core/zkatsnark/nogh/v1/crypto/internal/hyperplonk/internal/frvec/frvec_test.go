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

		// Also test FoldPublic with sparse / equal-half inputs.
		if n >= 4 {
			mid := n / 2
			orig[0].SetZero()
			orig[mid].SetZero()
			orig[1] = orig[mid+1]
		}
		wantPub := polynomial.MultiLin(append([]fr.Element(nil), orig...))
		if n > 0 {
			wantPub.Fold(r)
		}
		gotPub := FoldPublic(polynomial.MultiLin(append([]fr.Element(nil), orig...)), r)
		require.Equal(t, wantPub, gotPub, "FoldPublic n=%d", n)
	}
}

func TestLayerGruenEval12Range(t *testing.T) {
	for _, half := range []int{1, 7, 8, 9, 15, 16, 63, 64, 65, 130} {
		tL1 := randElems(t, 2*half)
		tR1 := randElems(t, 2*half)
		tL2 := randElems(t, 2*half)
		tR2 := randElems(t, 2*half)
		eq := randElems(t, half)

		// Boundary values on first elements (0, 1, q-1) to stress carry/reduce.
		var zero, one, qMinusOne fr.Element
		one.SetOne()
		qMinusOne.Sub(&zero, &one)
		tL1[0], tL1[half] = qMinusOne, qMinusOne
		tR1[0], tR1[half] = one, qMinusOne
		tL2[0], tL2[half] = zero, qMinusOne
		tR2[0], tR2[half] = qMinusOne, zero

		w1, w2 := layerGruenEval12RangeGeneric(tL1, tR1, tL2, tR2, eq, 0, half, half)
		g1, g2 := LayerGruenEval12Range(tL1, tR1, tL2, tR2, eq, 0, half, half)
		require.Equal(t, w1, g1, "sum1 half=%d", half)
		require.Equal(t, w2, g2, "sum2 half=%d", half)

		if half > 3 {
			w1, w2 = layerGruenEval12RangeGeneric(tL1, tR1, tL2, tR2, eq, 2, half-1, half)
			g1, g2 = LayerGruenEval12Range(tL1, tR1, tL2, tR2, eq, 2, half-1, half)
			require.Equal(t, w1, g1, "subrange sum1 half=%d", half)
			require.Equal(t, w2, g2, "subrange sum2 half=%d", half)
		}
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

func evalLogUpPolyDirect(pL, pR, qL, qR, eq []fr.Element, lambda fr.Element, half int, x fr.Element) fr.Element {
	var one, oneMinusX fr.Element
	one.SetOne()
	oneMinusX.Sub(&one, &x)

	var acc fr.Element
	for b := range half {
		bh := b + half
		var vpL, vpR, vqL, vqR, tmp fr.Element
		vpL.Mul(&oneMinusX, &pL[b])
		tmp.Mul(&x, &pL[bh])
		vpL.Add(&vpL, &tmp)

		vpR.Mul(&oneMinusX, &pR[b])
		tmp.Mul(&x, &pR[bh])
		vpR.Add(&vpR, &tmp)

		vqL.Mul(&oneMinusX, &qL[b])
		tmp.Mul(&x, &qL[bh])
		vqL.Add(&vqL, &tmp)

		vqR.Mul(&oneMinusX, &qR[b])
		tmp.Mul(&x, &qR[bh])
		vqR.Add(&vqR, &tmp)

		// g(X) = pL(X)*qR(X) + pR(X)*qL(X) + lambda*qL(X)*qR(X)
		var g, t1, t2 fr.Element
		g.Mul(&vpL, &vqR)
		t1.Mul(&vpR, &vqL)
		t2.Mul(&vqL, &vqR).Mul(&t2, &lambda)
		g.Add(&g, &t1).Add(&g, &t2).Mul(&g, &eq[b])
		acc.Add(&acc, &g)
	}

	return acc
}

func TestLogUpLayerGruenEvalRange(t *testing.T) {
	const half = 133
	pL := randElems(t, 2*half)
	pR := randElems(t, 2*half)
	qL := randElems(t, 2*half)
	qR := randElems(t, 2*half)
	eq := randElems(t, half)
	lambda := randElems(t, 1)[0]

	sum1, sumInf := LogUpLayerGruenEval(pL, pR, qL, qR, eq, lambda, half)
	sum0, sum1W0, sumInfW0 := LogUpLayerGruenEvalWithSum0(pL, pR, qL, qR, eq, lambda, half)
	require.Equal(t, sum1, sum1W0)
	require.Equal(t, sumInf, sumInfW0)

	// Verify reconstructed degree-2 polynomial h(X) = h0 + (h1 - h0 - hInf)*X + hInf*X^2
	// against direct polynomial evaluation at X = 0, 1, 2, 3.
	var c1 fr.Element
	c1.Sub(&sum1, &sum0).Sub(&c1, &sumInf)
	for xInt := range 4 {
		var x, got fr.Element
		x.SetUint64(uint64(xInt))
		got.Mul(&sumInf, &x).Add(&got, &c1).Mul(&got, &x).Add(&got, &sum0)
		want := evalLogUpPolyDirect(pL, pR, qL, qR, eq, lambda, half, x)
		require.Equal(t, want, got, "X=%d", xInt)
	}

	// Verify range splitting matches full-range results.
	cuts := []int{0, 1, 19, 64, 128, half}
	var split0, split1, splitInf, split1Only, splitInfOnly fr.Element
	for i := range len(cuts) - 1 {
		l1, lInf := LogUpLayerGruenEvalRange(pL, pR, qL, qR, eq, lambda, cuts[i], cuts[i+1], half)
		split1Only.Add(&split1Only, &l1)
		splitInfOnly.Add(&splitInfOnly, &lInf)

		w0, w1, wInf := LogUpLayerGruenEvalWithSum0Range(pL, pR, qL, qR, eq, lambda, cuts[i], cuts[i+1], half)
		split0.Add(&split0, &w0)
		split1.Add(&split1, &w1)
		splitInf.Add(&splitInf, &wInf)
	}
	require.Equal(t, sum1, split1Only)
	require.Equal(t, sumInf, splitInfOnly)
	require.Equal(t, sum0, split0)
	require.Equal(t, sum1, split1)
	require.Equal(t, sumInf, splitInf)

	// Verify empty range and boundary values (0, 1, q-1).
	var zero, one, qMinusOne fr.Element
	one.SetOne()
	qMinusOne.Sub(&zero, &one)

	e1, eInf := LogUpLayerGruenEvalRange(pL, pR, qL, qR, eq, lambda, 5, 5, half)
	require.Equal(t, zero, e1)
	require.Equal(t, zero, eInf)
	e0, e1, eInf := LogUpLayerGruenEvalWithSum0Range(pL, pR, qL, qR, eq, lambda, 5, 5, half)
	require.Equal(t, zero, e0)
	require.Equal(t, zero, e1)
	require.Equal(t, zero, eInf)

	bHalf := 4
	bpL := []fr.Element{zero, one, qMinusOne, one, qMinusOne, zero, one, qMinusOne}
	bpR := []fr.Element{qMinusOne, zero, one, qMinusOne, one, qMinusOne, zero, one}
	bqL := []fr.Element{one, qMinusOne, zero, qMinusOne, zero, one, qMinusOne, one}
	bqR := []fr.Element{qMinusOne, one, qMinusOne, zero, one, qMinusOne, one, zero}
	beq := []fr.Element{qMinusOne, one, zero, qMinusOne}
	for _, lam := range []fr.Element{zero, one, qMinusOne} {
		b0, b1, bInf := LogUpLayerGruenEvalWithSum0(bpL, bpR, bqL, bqR, beq, lam, bHalf)
		b1Only, bInfOnly := LogUpLayerGruenEval(bpL, bpR, bqL, bqR, beq, lam, bHalf)
		require.Equal(t, b1, b1Only)
		require.Equal(t, bInf, bInfOnly)
		var bc1 fr.Element
		bc1.Sub(&b1, &b0).Sub(&bc1, &bInf)
		for xInt := range 4 {
			var x, got fr.Element
			x.SetUint64(uint64(xInt))
			got.Mul(&bInf, &x).Add(&got, &bc1).Mul(&got, &x).Add(&got, &b0)
			want := evalLogUpPolyDirect(bpL, bpR, bqL, bqR, beq, lam, bHalf, x)
			require.Equal(t, want, got, "boundary X=%d", xInt)
		}
	}
}

func gateGruenEvalRef(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, start, end, half int) (sum1, sum2, sumInf fr.Element) {
	var dQL, dQR, dQM, dQO, dQCPi, dA, dB, dC fr.Element
	var vQL2, vQR2, vQM2, vQO2, vQCPi2, vA2, vB2, vC2 fr.Element
	var res, tmp fr.Element
	for b := start; b < end; b++ {
		bh := b + half
		eq := &eqRem[b]

		res.Mul(&tQM[bh], &tB[bh]).Add(&res, &tQL[bh]).Mul(&res, &tA[bh])
		tmp.Mul(&tQR[bh], &tB[bh])
		res.Add(&res, &tmp)
		tmp.Mul(&tQO[bh], &tC[bh])
		res.Add(&res, &tmp).Add(&res, &tQCPi[bh]).Mul(&res, eq)
		sum1.Add(&sum1, &res)

		dQL.Sub(&tQL[bh], &tQL[b])
		dQR.Sub(&tQR[bh], &tQR[b])
		dQM.Sub(&tQM[bh], &tQM[b])
		dQO.Sub(&tQO[bh], &tQO[b])
		dQCPi.Sub(&tQCPi[bh], &tQCPi[b])
		dA.Sub(&tA[bh], &tA[b])
		dB.Sub(&tB[bh], &tB[b])
		dC.Sub(&tC[bh], &tC[b])

		vQL2.Add(&tQL[bh], &dQL)
		vQR2.Add(&tQR[bh], &dQR)
		vQM2.Add(&tQM[bh], &dQM)
		vQO2.Add(&tQO[bh], &dQO)
		vQCPi2.Add(&tQCPi[bh], &dQCPi)
		vA2.Add(&tA[bh], &dA)
		vB2.Add(&tB[bh], &dB)
		vC2.Add(&tC[bh], &dC)
		res.Mul(&vQM2, &vB2).Add(&res, &vQL2).Mul(&res, &vA2)
		tmp.Mul(&vQR2, &vB2)
		res.Add(&res, &tmp)
		tmp.Mul(&vQO2, &vC2)
		res.Add(&res, &tmp).Add(&res, &vQCPi2).Mul(&res, eq)
		sum2.Add(&sum2, &res)

		res.Mul(&dQM, &dA).Mul(&res, &dB).Mul(&res, eq)
		sumInf.Add(&sumInf, &res)
	}

	return sum1, sum2, sumInf
}

func TestGateGruenEvalRange(t *testing.T) {
	const half = 137
	tQL := randElems(t, 2*half)
	tQR := randElems(t, 2*half)
	tQM := randElems(t, 2*half)
	tQO := randElems(t, 2*half)
	tQCPi := randElems(t, 2*half)
	tA := randElems(t, 2*half)
	tB := randElems(t, 2*half)
	tC := randElems(t, 2*half)
	eq := randElems(t, half)

	got1, got2, gotInf := GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eq, 0, half, half)
	want1, want2, wantInf := gateGruenEvalRef(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eq, 0, half, half)
	require.Equal(t, want1, got1)
	require.Equal(t, want2, got2)
	require.Equal(t, wantInf, gotInf)

	// Sub-ranges
	cuts := []int{0, 1, 17, 64, 129, half}
	var s1, s2, sInf fr.Element
	for i := range len(cuts) - 1 {
		l1, l2, lInf := GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eq, cuts[i], cuts[i+1], half)
		s1.Add(&s1, &l1)
		s2.Add(&s2, &l2)
		sInf.Add(&sInf, &lInf)
	}
	require.Equal(t, want1, s1)
	require.Equal(t, want2, s2)
	require.Equal(t, wantInf, sInf)

	// Empty range and extreme boundary values (0, 1, q-1)
	var zero, one, qMinusOne fr.Element
	one.SetOne()
	qMinusOne.Sub(&zero, &one)
	e1, e2, eInf := GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eq, 7, 7, half)
	require.Equal(t, zero, e1)
	require.Equal(t, zero, e2)
	require.Equal(t, zero, eInf)

	bHalf := 4
	mk := func(vals ...fr.Element) []fr.Element { return vals }
	bQL := mk(qMinusOne, zero, one, qMinusOne, qMinusOne, qMinusOne, zero, one)
	bQR := mk(zero, qMinusOne, qMinusOne, one, qMinusOne, one, qMinusOne, zero)
	bQM := mk(qMinusOne, qMinusOne, zero, one, qMinusOne, zero, qMinusOne, qMinusOne)
	bQO := mk(one, zero, qMinusOne, qMinusOne, zero, qMinusOne, one, qMinusOne)
	bQCPi := mk(qMinusOne, one, zero, qMinusOne, qMinusOne, qMinusOne, one, zero)
	bA := mk(zero, qMinusOne, one, qMinusOne, qMinusOne, qMinusOne, qMinusOne, one)
	bB := mk(qMinusOne, zero, qMinusOne, one, qMinusOne, one, qMinusOne, qMinusOne)
	bC := mk(one, qMinusOne, zero, qMinusOne, qMinusOne, zero, qMinusOne, qMinusOne)
	bEq := mk(qMinusOne, qMinusOne, one, zero)
	bg1, bg2, bgInf := GateGruenEvalRange(bQL, bQR, bQM, bQO, bQCPi, bA, bB, bC, bEq, 0, bHalf, bHalf)
	bw1, bw2, bwInf := gateGruenEvalRef(bQL, bQR, bQM, bQO, bQCPi, bA, bB, bC, bEq, 0, bHalf, bHalf)
	require.Equal(t, bw1, bg1)
	require.Equal(t, bw2, bg2)
	require.Equal(t, bwInf, bgInf)
}

func TestUnreduced576BitCarryStress(t *testing.T) {
	// Use maximum raw Montgomery values (all limbs near q-1) with n=3000 so the
	// 512-bit sum overflows into the 9th limb (acc8 > 0) across all three
	// 576-bit unreduced kernels: InnerProd, InnerProdStrided4, ProductEvalRange0.
	maxElem := fr.Element{
		0x43e1f593f0000000,
		0x2833e84879b97091,
		0xb85045b68181585d,
		0x30644e72e131a029,
	}
	const n = 3000
	a := make([]fr.Element, n)
	b := make([]fr.Element, n)
	for i := range n {
		a[i] = maxElem
		b[i] = maxElem
	}
	var wantIP, prod fr.Element
	prod.Mul(&maxElem, &maxElem)
	for range n {
		wantIP.Add(&wantIP, &prod)
	}
	require.Equal(t, wantIP, InnerProd(a, b))

	tStrided := make([]fr.Element, 4*n)
	for col := range 4 {
		for i := range n {
			tStrided[4*i+col] = maxElem
		}
		require.Equal(t, wantIP, InnerProdStrided4(tStrided, b, col))
	}

	// ProductEvalRange0 with fLo=0, fHi=maxElem, wLo=0, wHi=maxElem so 2*fHi-fLo+q
	// is near 3q and product is near 9q^2 (maximizing acc8).
	f := make([]fr.Element, 2*n)
	w := make([]fr.Element, 2*n)
	for i := range n {
		f[n+i] = maxElem
		w[n+i] = maxElem
	}
	var got [3]fr.Element
	ProductEvalRange0(f, w, 0, n, n, got[:])
	var want2, twoMax fr.Element
	twoMax.Double(&maxElem)
	prod.Mul(&twoMax, &twoMax)
	for range n {
		want2.Add(&want2, &prod)
	}
	require.True(t, got[0].IsZero())
	require.Equal(t, wantIP, got[1])
	require.Equal(t, want2, got[2])
}

func TestEqLevelSplit(t *testing.T) {
	var maxElem fr.Element
	maxElem.SetOne()
	maxElem.Neg(&maxElem)
	for _, m := range []int{0, 1, 2, 7, 16, 65} {
		prev := randElems(t, m)
		if m >= 3 {
			prev[0].SetZero()
			prev[1].SetOne()
			prev[2] = maxElem
		}
		pt := randElems(t, 1)[0]
		got := make([]fr.Element, 2*m)
		EqLevelSplit(got, prev, &pt)
		for x := range m {
			var wantHi, wantLo fr.Element
			wantHi.Mul(&prev[x], &pt)
			wantLo.Sub(&prev[x], &wantHi)
			require.Equal(t, wantLo, got[x], "m=%d lo[%d]", m, x)
			require.Equal(t, wantHi, got[x+m], "m=%d hi[%d]", m, x)
		}
	}
}

func TestWiringLeaves(t *testing.T) {
	for _, n := range []int{0, 1, 5, 32, 129} {
		w := randElems(t, n)
		sigma := randElems(t, n)
		beta := randElems(t, 1)[0]
		gamma := randElems(t, 1)[0]
		var startID fr.Element
		startID.SetUint64(42)

		num := make([]fr.Element, n)
		den := make([]fr.Element, n)
		WiringLeaves(num, den, w, sigma, &beta, &gamma, &startID)

		var bw, id, one, wantNum, wantDen fr.Element
		one.SetOne()
		id = startID
		for i := range n {
			bw.Mul(&beta, &w[i]).Add(&bw, &gamma)
			wantNum.Add(&bw, &id)
			wantDen.Add(&bw, &sigma[i])
			require.Equal(t, wantNum, num[i], "n=%d num[%d]", n, i)
			require.Equal(t, wantDen, den[i], "n=%d den[%d]", n, i)
			id.Add(&id, &one)
		}
	}
}

func TestLogUpCombineLayer(t *testing.T) {
	var maxElem fr.Element
	maxElem.SetOne()
	maxElem.Neg(&maxElem)
	for _, n := range []int{0, 1, 4, 33} {
		nextP := randElems(t, 2*n)
		nextQ := randElems(t, 2*n)
		if n >= 2 {
			nextP[0], nextP[1], nextQ[0], nextQ[1] = maxElem, maxElem, maxElem, maxElem
			nextP[2].SetZero()
			nextQ[2].SetZero()
		}
		curP := make([]fr.Element, n)
		curQ := make([]fr.Element, n)
		LogUpCombineLayer(curP, curQ, nextP, nextQ)
		for x := range n {
			var a, b, wantP, wantQ fr.Element
			a.Mul(&nextP[2*x], &nextQ[2*x+1])
			b.Mul(&nextP[2*x+1], &nextQ[2*x])
			wantP.Add(&a, &b)
			wantQ.Mul(&nextQ[2*x], &nextQ[2*x+1])
			require.Equal(t, wantP, curP[x], "n=%d curP[%d]", n, x)
			require.Equal(t, wantQ, curQ[x], "n=%d curQ[%d]", n, x)
		}
	}
}

func TestLogUpBuildLeaves(t *testing.T) {
	var maxElem fr.Element
	maxElem.SetOne()
	maxElem.Neg(&maxElem)
	for _, n := range []int{0, 1, 7, 64} {
		id := randElems(t, n)
		col1 := randElems(t, n)
		col2 := randElems(t, n)
		if n >= 2 {
			id[0], col1[0], col2[0] = maxElem, maxElem, maxElem
			id[1].SetZero()
			col1[1].SetZero()
			col2[1].SetZero()
		}
		beta := randElems(t, 1)[0]
		gamma := randElems(t, 1)[0]
		dstQ := make([]fr.Element, n)
		LogUpBuildLeaves(dstQ, id, col1, col2, &beta, &gamma)
		for i := range n {
			var want fr.Element
			want.Mul(&beta, &col2[i]).Add(&want, &col1[i]).Mul(&want, &beta).Add(&want, &id[i]).Add(&want, &gamma)
			require.Equal(t, want, dstQ[i], "n=%d dstQ[%d]", n, i)
		}
	}
}

func TestAllKernelsMatchGeneric(t *testing.T) {
	const n = 37
	const half = 19

	// FoldRange / FoldPublicRange
	lo := randElems(t, n)
	hi := randElems(t, n)
	hi[0] = lo[0]
	r := randElems(t, 1)[0]
	gotLo := append([]fr.Element(nil), lo...)
	wantLo := append([]fr.Element(nil), lo...)
	FoldRange(gotLo, hi, r)
	foldRangeGeneric(wantLo, hi, r)
	require.Equal(t, wantLo, gotLo)

	gotPub := append([]fr.Element(nil), lo...)
	wantPub := append([]fr.Element(nil), lo...)
	FoldPublicRange(gotPub, hi, r)
	foldPublicRangeGeneric(wantPub, hi, r)
	require.Equal(t, wantPub, gotPub)

	// Eq / AddEqLastLevel / EqLevelSplit
	pt := randElems(t, 5)
	gotEq := make([]fr.Element, 1<<len(pt))
	wantEq := make([]fr.Element, 1<<len(pt))
	gotEq[0], wantEq[0] = r, r
	Eq(gotEq, pt)
	eqGeneric(wantEq, pt)
	require.Equal(t, wantEq, gotEq)

	sub := randElems(t, n)
	dstBase := randElems(t, 2*n)
	gotDst := append([]fr.Element(nil), dstBase...)
	wantDst := append([]fr.Element(nil), dstBase...)
	AddEqLastLevel(gotDst, sub, &r)
	addEqLastLevelGeneric(wantDst, sub, &r)
	require.Equal(t, wantDst, gotDst)

	gotSplit := make([]fr.Element, 2*n)
	wantSplit := make([]fr.Element, 2*n)
	EqLevelSplit(gotSplit, sub, &r)
	eqLevelSplitGeneric(wantSplit, sub, &r)
	require.Equal(t, wantSplit, gotSplit)

	// ProductEvalRange0
	f := randElems(t, 2*half)
	w := randElems(t, 2*half)
	gotProd := make([]fr.Element, 3)
	wantProd := make([]fr.Element, 3)
	ProductEvalRange0(f, w, 0, half, half, gotProd)
	productEvalRange0Generic(f, w, 0, half, half, wantProd)
	require.Equal(t, wantProd, gotProd)

	// ProductEval12
	g12_1, g12_2 := ProductEval12(f[:half], f[half:], w[:half], w[half:])
	w12_1, w12_2 := productEval12Generic(f[:half], f[half:], w[:half], w[half:])
	require.Equal(t, w12_1, g12_1)
	require.Equal(t, w12_2, g12_2)

	// LayerGruenEvalRange / LogUpLayerGruenEvalRange / GateGruenEvalRange
	l1 := randElems(t, 2*half)
	r1 := randElems(t, 2*half)
	l2 := randElems(t, 2*half)
	r2 := randElems(t, 2*half)
	eqRem := randElems(t, half)
	g1, gInf := LayerGruenEvalRange(l1, r1, l2, r2, eqRem, 0, half, half)
	w1, wInf := layerGruenEvalRangeGeneric(l1, r1, l2, r2, eqRem, 0, half, half)
	require.Equal(t, w1, g1)
	require.Equal(t, wInf, gInf)

	lg1, lgInf := LogUpLayerGruenEvalRange(l1, r1, l2, r2, eqRem, r, 0, half, half)
	lw1, lwInf := logUpLayerGruenEvalRangeGeneric(l1, r1, l2, r2, eqRem, r, 0, half, half)
	require.Equal(t, lw1, lg1)
	require.Equal(t, lwInf, lgInf)

	tQ := randElems(t, 2*half)
	gg1, gg2, ggInf := GateGruenEvalRange(l1, r1, l2, r2, tQ, f, w, l1, eqRem, 0, half, half)
	gw1, gw2, gwInf := gateGruenEvalRangeGeneric(l1, r1, l2, r2, tQ, f, w, l1, eqRem, 0, half, half)
	require.Equal(t, gw1, gg1)
	require.Equal(t, gw2, gg2)
	require.Equal(t, gwInf, ggInf)

	// InnerProd / InnerProdStrided4 / InnerProd4Cols / AddScaledStrided4
	require.Equal(t, innerProdGeneric(lo, hi), InnerProd(lo, hi))
	tab := randElems(t, 4*n)
	require.Equal(t, innerProdStrided4Generic(tab, lo, 2), InnerProdStrided4(tab, lo, 2))
	got4 := InnerProd4Cols(tab, lo)
	for col := range 4 {
		require.Equal(t, innerProdStrided4Generic(tab, lo, col), got4[col], "InnerProd4Cols col=%d", col)
	}
	for mask := range uint8(16) {
		gotM := InnerProdMaskedCols(tab, lo, mask)
		for col := range 4 {
			var want fr.Element
			if mask&(1<<col) != 0 {
				want = innerProdStrided4Generic(tab, lo, col)
			}
			require.Equal(t, want, gotM[col], "InnerProdMaskedCols mask=0x%x col=%d", mask, col)
		}
	}
	// EqLevelSplitRange
	gotEqLo, gotEqHi := make([]fr.Element, n), make([]fr.Element, n)
	wantEqSplit := make([]fr.Element, 2*n)
	EqLevelSplitRange(gotEqLo, gotEqHi, lo, &r)
	eqLevelSplitGeneric(wantEqSplit, lo, &r)
	require.Equal(t, wantEqSplit[:n], gotEqLo)
	require.Equal(t, wantEqSplit[n:], gotEqHi)
	gotTab := append([]fr.Element(nil), tab...)
	wantTab := append([]fr.Element(nil), tab...)
	AddScaledStrided4(gotTab, lo, &r, 1)
	addScaledStrided4Generic(wantTab, lo, &r, 1)
	require.Equal(t, wantTab, gotTab)

	// MulPairs / MulByConst / HalvesScaled
	src2 := randElems(t, 2*n)
	gotPairs := make([]fr.Element, n)
	wantPairs := make([]fr.Element, n)
	MulPairs(gotPairs, src2)
	mulPairsGeneric(wantPairs, src2)
	require.Equal(t, wantPairs, gotPairs)

	gotMC := append([]fr.Element(nil), lo...)
	wantMC := append([]fr.Element(nil), lo...)
	MulByConst(gotMC, &r)
	mulByConstGeneric(wantMC, &r)
	require.Equal(t, wantMC, gotMC)

	gotHL, gotHR := make([]fr.Element, n), make([]fr.Element, n)
	wantHL, wantHR := make([]fr.Element, n), make([]fr.Element, n)
	HalvesScaled(gotHL, gotHR, src2, &r)
	halvesScaledGeneric(wantHL, wantHR, src2, &r)
	require.Equal(t, wantHL, gotHL)
	require.Equal(t, wantHR, gotHR)

	// WiringLeaves / LogUpCombineLayer / LogUpBuildLeaves
	beta := randElems(t, 1)[0]
	gamma := randElems(t, 1)[0]
	gotNum, gotDen := make([]fr.Element, n), make([]fr.Element, n)
	wantNum, wantDen := make([]fr.Element, n), make([]fr.Element, n)
	WiringLeaves(gotNum, gotDen, lo, hi, &beta, &gamma, &r)
	wiringLeavesGeneric(wantNum, wantDen, lo, hi, &beta, &gamma, &r)
	require.Equal(t, wantNum, gotNum)
	require.Equal(t, wantDen, gotDen)

	nextQ := randElems(t, 2*n)
	gotCP, gotCQ := make([]fr.Element, n), make([]fr.Element, n)
	wantCP, wantCQ := make([]fr.Element, n), make([]fr.Element, n)
	LogUpCombineLayer(gotCP, gotCQ, src2, nextQ)
	logUpCombineLayerGeneric(wantCP, wantCQ, src2, nextQ)
	require.Equal(t, wantCP, gotCP)
	require.Equal(t, wantCQ, gotCQ)

	col2 := randElems(t, n)
	gotBL := make([]fr.Element, n)
	wantBL := make([]fr.Element, n)
	LogUpBuildLeaves(gotBL, lo, hi, col2, &beta, &gamma)
	logUpBuildLeavesGeneric(wantBL, lo, hi, col2, &beta, &gamma)
	require.Equal(t, wantBL, gotBL)
}

func TestProductEval12AndFoldLengths(t *testing.T) {
	var zero, one, qMinusOne fr.Element
	one.SetOne()
	qMinusOne.Sub(&zero, &one)

	for _, n := range []int{0, 1, 2, 3, 7, 16, 1025} {
		fLo := randElems(t, n)
		fHi := randElems(t, n)
		wLo := randElems(t, n)
		wHi := randElems(t, n)
		if n >= 3 {
			fLo[0], fHi[0], wLo[0], wHi[0] = zero, qMinusOne, zero, qMinusOne
			fLo[1], fHi[1], wLo[1], wHi[1] = qMinusOne, zero, qMinusOne, zero
			fLo[2], fHi[2], wLo[2], wHi[2] = one, qMinusOne, qMinusOne, one
		}

		got1, got2 := ProductEval12(fLo, fHi, wLo, wHi)
		want1, want2 := productEval12Generic(fLo, fHi, wLo, wHi)
		require.Equal(t, want1, got1, "ProductEval12 s1 n=%d", n)
		require.Equal(t, want2, got2, "ProductEval12 s2 n=%d", n)

		r := randElems(t, 1)[0]
		gotLo := append([]fr.Element(nil), fLo...)
		wantLo := append([]fr.Element(nil), fLo...)
		FoldRange(gotLo, fHi, r)
		foldRangeGeneric(wantLo, fHi, r)
		require.Equal(t, wantLo, gotLo, "FoldRange n=%d", n)
	}

	// 576-bit carry stress for ProductEval12 (both s1 and s2 overflow 512 bits into acc8).
	const stressN = 3000
	fLo := make([]fr.Element, stressN)
	fHi := make([]fr.Element, stressN)
	wLo := make([]fr.Element, stressN)
	wHi := make([]fr.Element, stressN)
	for i := range stressN {
		fHi[i] = qMinusOne
		wHi[i] = qMinusOne
	}
	got1, got2 := ProductEval12(fLo, fHi, wLo, wHi)
	want1, want2 := productEval12Generic(fLo, fHi, wLo, wHi)
	require.Equal(t, want1, got1)
	require.Equal(t, want2, got2)
}

func BenchmarkFoldRange(b *testing.B) {
	const n = 1 << 16
	lo := make([]fr.Element, n)
	hi := make([]fr.Element, n)
	for i := range n {
		lo[i].SetUint64(uint64(i + 1))
		hi[i].SetUint64(uint64(i + 1000))
	}
	var r fr.Element
	r.SetUint64(0x123456789abcdef)
	b.ResetTimer()
	for range b.N {
		FoldRange(lo, hi, r)
	}
}

func TestInnerProdEq52(t *testing.T) {
	var qMinusOne fr.Element
	qMinusOne.SetOne().Neg(&qMinusOne)
	for _, n := range []int{0, 1, 7, 8, 9, 16, 19, 128, 256, 517} {
		a := make([]fr.Element, n)
		eq := make([]fr.Element, n)
		tab := make([]fr.Element, 4*n)
		for i := range n {
			switch i % 5 {
			case 0:
				a[i].SetZero()
				eq[i] = qMinusOne
			case 1:
				a[i] = qMinusOne
				eq[i] = qMinusOne
			default:
				_, err := a[i].SetRandom()
				require.NoError(t, err)
				_, err = eq[i].SetRandom()
				require.NoError(t, err)
			}
			for c := range 4 {
				_, err := tab[4*i+c].SetRandom()
				require.NoError(t, err)
			}
		}
		eq52 := make([]uint64, 5*(n&^7))
		ToSOA52(eq52, eq)
		require.Equal(t, innerProdGeneric(a, eq), InnerProdEq52(a, eq52, eq), "InnerProdEq52 n=%d", n)
		for c := range 4 {
			require.Equal(t, innerProdStrided4Generic(tab, eq, c), InnerProdStrided4Eq52(tab, eq52, eq, c), "InnerProdStrided4Eq52 n=%d col=%d", n, c)
		}
	}
}

func TestDeinterleaveAddScaledAndGruenMultiTile(t *testing.T) {
	var zero, one, qMinusOne fr.Element
	one.SetOne()
	qMinusOne.Sub(&zero, &one)

	// Exercise tile boundaries (1, 7, 8, 9, 15, 16, 24, 63, 64, 65, 137) for
	// Deinterleave, AddScaled, EqLevelSplitRange, LayerGruenEval, GateGruenEval.
	for _, n := range []int{1, 4, 7, 8, 9, 15, 16, 24, 63, 64, 65, 137} {
		// Deinterleave
		v := randElems(t, 2*n)
		gotL, gotR := make([]fr.Element, n), make([]fr.Element, n)
		wantL, wantR := make([]fr.Element, n), make([]fr.Element, n)
		Deinterleave(gotL, gotR, v)
		deinterleaveGeneric(wantL, wantR, v)
		require.Equal(t, wantL, gotL, "Deinterleave L n=%d", n)
		require.Equal(t, wantR, gotR, "Deinterleave R n=%d", n)

		// AddScaled (with boundary values)
		dst := randElems(t, n)
		src := randElems(t, n)
		dst[0], src[0] = qMinusOne, qMinusOne
		for _, scale := range []fr.Element{zero, one, qMinusOne, randElems(t, 1)[0]} {
			got := append([]fr.Element(nil), dst...)
			want := append([]fr.Element(nil), dst...)
			AddScaled(got, src, &scale)
			addScaledGeneric(want, src, &scale)
			require.Equal(t, want, got, "AddScaled n=%d", n)
		}

		// EqLevelSplitRange (exercises 2-way 16-elem loop + 8-elem tail + scalar tail)
		prev := randElems(t, n)
		prev[0] = qMinusOne
		pt := randElems(t, 1)[0]
		gotLo, gotHi := make([]fr.Element, n), make([]fr.Element, n)
		EqLevelSplitRange(gotLo, gotHi, prev, &pt)
		wantSplit := make([]fr.Element, 2*n)
		eqLevelSplitGeneric(wantSplit, prev, &pt)
		require.Equal(t, wantSplit[:n], gotLo, "EqLevelSplitRange lo n=%d", n)
		require.Equal(t, wantSplit[n:], gotHi, "EqLevelSplitRange hi n=%d", n)

		// LayerGruenEval (multi-tile deferred schoolbook)
		l1, r1, l2, r2 := randElems(t, 2*n), randElems(t, 2*n), randElems(t, 2*n), randElems(t, 2*n)
		eq := randElems(t, n)
		l1[0], l1[n], r1[0], r1[n], eq[0] = qMinusOne, zero, qMinusOne, qMinusOne, qMinusOne
		g1, gInf := LayerGruenEval(l1, r1, l2, r2, eq, n)
		w1, wInf := layerGruenEvalRangeGeneric(l1, r1, l2, r2, eq, 0, n, n)
		require.Equal(t, w1, g1, "LayerGruenEval sum1 n=%d", n)
		require.Equal(t, wInf, gInf, "LayerGruenEval sumInf n=%d", n)

		// GateGruenEval (multi-tile deferred schoolbook + 2-way interleaved CIOS)
		ql, qr, qm, qo, qcpi := randElems(t, 2*n), randElems(t, 2*n), randElems(t, 2*n), randElems(t, 2*n), randElems(t, 2*n)
		a, b, c := randElems(t, 2*n), randElems(t, 2*n), randElems(t, 2*n)
		ql[0], qm[n], a[n], b[0], c[n] = qMinusOne, qMinusOne, qMinusOne, qMinusOne, zero
		gg1, gg2, ggInf := GateGruenEvalRange(ql, qr, qm, qo, qcpi, a, b, c, eq, 0, n, n)
		wg1, wg2, wgInf := gateGruenEvalRangeGeneric(ql, qr, qm, qo, qcpi, a, b, c, eq, 0, n, n)
		require.Equal(t, wg1, gg1, "GateGruenEval sum1 n=%d", n)
		require.Equal(t, wg2, gg2, "GateGruenEval sum2 n=%d", n)
		require.Equal(t, wgInf, ggInf, "GateGruenEval sumInf n=%d", n)
	}
}

func BenchmarkInnerProdMaskedCols(b *testing.B) {
	const n = 1024
	tab := make([]fr.Element, 4*n)
	eq := make([]fr.Element, n)
	for i := range n {
		eq[i].SetUint64(uint64(i + 7))
		for c := range 4 {
			tab[4*i+c].SetUint64(uint64(4*i + c + 1))
		}
	}
	for _, tc := range []struct {
		name string
		mask uint8
	}{
		{"mask0x3_2cols", 0x3},
		{"mask0x7_3cols", 0x7},
		{"mask0xF_4cols", 0xF},
	} {
		b.Run(tc.name+"/Masked", func(b *testing.B) {
			var sink [4]fr.Element
			for range b.N {
				sink = InnerProdMaskedCols(tab, eq, tc.mask)
			}
			_ = sink
		})
		b.Run(tc.name+"/Strided4Loop", func(b *testing.B) {
			var sink [4]fr.Element
			for range b.N {
				for c := range 4 {
					if tc.mask&(1<<c) != 0 {
						sink[c] = InnerProdStrided4(tab, eq, c)
					}
				}
			}
			_ = sink
		})
	}
}
