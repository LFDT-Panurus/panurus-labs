//go:build !arm64 || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package frvec provides accelerated bn254/fr vector kernels for HyperPlonk.
package frvec

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
)

// Fold fixes the first variable of t to r in place, returning the folded slice
// of half length.
func Fold(t polynomial.MultiLin, r fr.Element) polynomial.MultiLin {
	t.Fold(r)

	return t
}

// FoldRange computes lo[i] = lo[i] + r*(hi[i] - lo[i]) for 0 <= i < len(lo).
func FoldRange(lo, hi []fr.Element, r fr.Element) {
	var x fr.Element
	for i := range lo {
		x.Sub(&hi[i], &lo[i])
		x.Mul(&x, &r)
		lo[i].Add(&lo[i], &x)
	}
}

// Eq expands eq[0] into the full table b -> eq[0] * eq(pt, b).
func Eq(eq []fr.Element, pt []fr.Element) {
	ml := polynomial.MultiLin(eq)
	ml.Eq(pt)
}

// AddEqLastLevel fuses the final level of Eq directly into dst.
func AddEqLastLevel(dst, sub []fr.Element, last *fr.Element) {
	var tmp, diff fr.Element
	for i := range sub {
		tmp.Mul(&sub[i], last)
		diff.Sub(&sub[i], &tmp)
		dst[2*i].Add(&dst[2*i], &diff)
		dst[2*i+1].Add(&dst[2*i+1], &tmp)
	}
}

// ProductEvalRange0 accumulates s(0), s(1), s(2) for the degree-2 product gate
// f(b)*w(b) over b in [start, end) into local[0..2].
func ProductEvalRange0(f, w []fr.Element, start, end, half int, local []fr.Element) {
	var f2, w2, p fr.Element
	for b := start; b < end; b++ {
		bh := b + half
		p.Mul(&f[b], &w[b])
		local[0].Add(&local[0], &p)
		p.Mul(&f[bh], &w[bh])
		local[1].Add(&local[1], &p)
		f2.Double(&f[bh]).Sub(&f2, &f[b])
		w2.Double(&w[bh]).Sub(&w2, &w[b])
		p.Mul(&f2, &w2)
		local[2].Add(&local[2], &p)
	}
}

// LayerGruenEval computes sum1 and sumInf for the grandprod layer Gruen
// sumcheck inner loop over b in [0, half).
func LayerGruenEval(tL1, tR1, tL2, tR2, eqRem []fr.Element, half int) (sum1, sumInf fr.Element) {
	var dL1, dR1, dL2, dR2, a, c fr.Element
	for b := range half {
		bh := b + half
		eq := &eqRem[b]

		a.Mul(&tL1[bh], &tR1[bh])
		c.Mul(&tL2[bh], &tR2[bh])
		a.Add(&a, &c).Mul(&a, eq)
		sum1.Add(&sum1, &a)

		dL1.Sub(&tL1[bh], &tL1[b])
		dR1.Sub(&tR1[bh], &tR1[b])
		dL2.Sub(&tL2[bh], &tL2[b])
		dR2.Sub(&tR2[bh], &tR2[b])
		a.Mul(&dL1, &dR1)
		c.Mul(&dL2, &dR2)
		a.Add(&a, &c).Mul(&a, eq)
		sumInf.Add(&sumInf, &a)
	}

	return sum1, sumInf
}

// InnerProd returns Σ_i a[i] * b[i] mod q.
func InnerProd(a, b []fr.Element) fr.Element {
	var acc, t fr.Element
	for i := range a {
		t.Mul(&a[i], &b[i])
		acc.Add(&acc, &t)
	}

	return acc
}

// InnerProdStrided4 returns Σ_i t[4*i+col] * eq[i] mod q.
func InnerProdStrided4(t, eq []fr.Element, col int) fr.Element {
	var acc, x fr.Element
	for i := range eq {
		x.Mul(&t[4*i+col], &eq[i])
		acc.Add(&acc, &x)
	}

	return acc
}

// AddScaledStrided4 computes w[4*i+col] += (*scalar) * eq[i] for 0 <= i < len(eq).
func AddScaledStrided4(w, eq []fr.Element, scalar *fr.Element, col int) {
	var x fr.Element
	for i := range eq {
		x.Mul(&eq[i], scalar)
		w[4*i+col].Add(&w[4*i+col], &x)
	}
}

// MulPairs computes dst[i] = src[2*i] * src[2*i+1] for 0 <= i < len(dst).
func MulPairs(dst, src []fr.Element) {
	for i := range dst {
		dst[i].Mul(&src[2*i], &src[2*i+1])
	}
}

// MulByConst computes a[i] *= (*c) mod q in place.
func MulByConst(a []fr.Element, c *fr.Element) {
	for i := range a {
		a[i].Mul(&a[i], c)
	}
}

// HalvesScaled splits v into l[i] = v[2*i] * (*scale) and r[i] = v[2*i+1].
func HalvesScaled(l, r, v []fr.Element, scale *fr.Element) {
	for i := range l {
		l[i].Mul(&v[2*i], scale)
		r[i] = v[2*i+1]
	}
}
