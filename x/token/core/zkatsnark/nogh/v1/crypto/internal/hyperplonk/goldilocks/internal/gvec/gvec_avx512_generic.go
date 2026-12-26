//go:build !amd64 || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gvec

import (
	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

func addScaledBaseRange(dst []e4.E4, src []fr.Element, scale e4.E4) {
	var prod e4.E4
	for i := range src {
		prod.MulByBase(&scale, &src[i])
		dst[i].Add(&dst[i], &prod)
	}
}

func innerProdBaseExtRange(a []fr.Element, b []e4.E4) e4.E4 {
	var acc, prod e4.E4
	for i := range a {
		prod.MulByBase(&b[i], &a[i])
		acc.Add(&acc, &prod)
	}

	return acc
}

func foldBaseRange(dst []e4.E4, src []fr.Element, r e4.E4) {
	half := len(src) / 2
	var diff fr.Element
	var prod e4.E4
	for i := range half {
		lo := src[2*i]
		diff.Sub(&src[2*i+1], &lo)
		prod.MulByBase(&r, &diff)
		dst[i].AddBase(&prod, &lo)
	}
}

func foldE4Range(dst, src []e4.E4, r e4.E4) {
	half := len(src) / 2
	var diff, prod e4.E4
	for i := range half {
		lo := src[2*i]
		hi := src[2*i+1]
		diff.Sub(&hi, &lo)
		prod.Mul(&r, &diff)
		dst[i].Add(&lo, &prod)
	}
}

func addScaledE4Range(dst, src []e4.E4, c e4.E4) {
	var prod e4.E4
	for i := range src {
		prod.Mul(&src[i], &c)
		dst[i].Add(&dst[i], &prod)
	}
}

func innerProdE4Range(a, b []e4.E4) e4.E4 {
	var acc, prod e4.E4
	for i := range a {
		prod.Mul(&a[i], &b[i])
		acc.Add(&acc, &prod)
	}

	return acc
}

func productEval12Range(f, w []e4.E4) (s1, s2 e4.E4) {
	half := len(f) / 2
	var f2, w2, p1, p2 e4.E4
	for i := range half {
		f0, f1 := f[2*i], f[2*i+1]
		w0, w1 := w[2*i], w[2*i+1]
		p1.Mul(&f1, &w1)
		s1.Add(&s1, &p1)

		f2.Double(&f1)
		f2.Sub(&f2, &f0)
		w2.Double(&w1)
		w2.Sub(&w2, &w0)
		p2.Mul(&f2, &w2)
		s2.Add(&s2, &p2)
	}

	return s1, s2
}

func layerGruenEvalRange(l1, r1, l2, r2, eq []e4.E4, lambda e4.E4) (t1, t2 e4.E4) {
	var p1, p2, q1, q2, l1e, r1e, l2e, r2e, term e4.E4
	for j := range eq {
		ej := eq[j]
		a0, a1 := l1[2*j], l1[2*j+1]
		b0, b1 := r1[2*j], r1[2*j+1]
		c0, c1 := l2[2*j], l2[2*j+1]
		d0, d1 := r2[2*j], r2[2*j+1]

		p1.Mul(&a1, &b1)
		q1.Mul(&c1, &d1)
		q1.Mul(&q1, &lambda)
		p1.Add(&p1, &q1)
		term.Mul(&p1, &ej)
		t1.Add(&t1, &term)

		l1e.Double(&a1)
		l1e.Sub(&l1e, &a0)
		r1e.Double(&b1)
		r1e.Sub(&r1e, &b0)
		l2e.Double(&c1)
		l2e.Sub(&l2e, &c0)
		r2e.Double(&d1)
		r2e.Sub(&r2e, &d0)

		p2.Mul(&l1e, &r1e)
		q2.Mul(&l2e, &r2e)
		q2.Mul(&q2, &lambda)
		p2.Add(&p2, &q2)
		term.Mul(&p2, &ej)
		t2.Add(&t2, &term)
	}

	return t1, t2
}
