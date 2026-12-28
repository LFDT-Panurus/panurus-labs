//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gvec

import (
	"unsafe"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"golang.org/x/sys/cpu"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

var hasAVX512F = cpu.X86.HasAVX512F && cpu.X86.HasAVX512VL && cpu.X86.HasAVX512BW

//go:noescape
func addScaledBaseAVX512Asm(dst, src, scale *uint64, count int)

//go:noescape
func innerProdBaseExtAVX512Asm(a, b, out *uint64, count int)

//go:noescape
func foldBaseAVX512Asm(dst, src, r *uint64, count int)

//go:noescape
func foldE4AVX512Asm(dst, src, r *uint64, count int)

//go:noescape
func addScaledE4AVX512Asm(dst, src, scale *uint64, count int)

//go:noescape
func innerProdE4AVX512Asm(a, b, out *uint64, count int)

func foldE4Range(dst, src []e4.E4, r e4.E4) {
	half := len(src) / 2
	i := 0
	if hasAVX512F && half >= 8 {
		n8 := half &^ 7
		foldE4AVX512Asm(
			(*uint64)(unsafe.Pointer(&dst[0])),
			(*uint64)(unsafe.Pointer(&src[0])),
			(*uint64)(unsafe.Pointer(&r)),
			n8,
		)
		i = n8
	}
	var diff, prod e4.E4
	for ; i < half; i++ {
		lo := src[2*i]
		hi := src[2*i+1]
		diff.Sub(&hi, &lo)
		prod.Mul(&r, &diff)
		dst[i].Add(&lo, &prod)
	}
}

func addScaledE4Range(dst, src []e4.E4, c e4.E4) {
	n := len(src)
	i := 0
	if hasAVX512F && n >= 8 {
		n8 := n &^ 7
		addScaledE4AVX512Asm(
			(*uint64)(unsafe.Pointer(&dst[0])),
			(*uint64)(unsafe.Pointer(&src[0])),
			(*uint64)(unsafe.Pointer(&c)),
			n8,
		)
		i = n8
	}
	var prod e4.E4
	for ; i < n; i++ {
		prod.Mul(&src[i], &c)
		dst[i].Add(&dst[i], &prod)
	}
}

func innerProdE4Range(a, b []e4.E4) e4.E4 {
	n := len(a)
	var acc e4.E4
	i := 0
	if hasAVX512F && n >= 8 {
		n8 := n &^ 7
		innerProdE4AVX512Asm(
			(*uint64)(unsafe.Pointer(&a[0])),
			(*uint64)(unsafe.Pointer(&b[0])),
			(*uint64)(unsafe.Pointer(&acc)),
			n8,
		)
		i = n8
	}
	var prod e4.E4
	for ; i < n; i++ {
		prod.Mul(&a[i], &b[i])
		acc.Add(&acc, &prod)
	}

	return acc
}

func addScaledBaseRange(dst []e4.E4, src []fr.Element, scale e4.E4) {
	n := len(src)
	i := 0
	if hasAVX512F && n >= 2 {
		n2 := n &^ 1
		addScaledBaseAVX512Asm(
			(*uint64)(unsafe.Pointer(&dst[0])),
			(*uint64)(unsafe.Pointer(&src[0])),
			(*uint64)(unsafe.Pointer(&scale)),
			n2,
		)
		i = n2
	}
	var prod e4.E4
	for ; i < n; i++ {
		prod.MulByBase(&scale, &src[i])
		dst[i].Add(&dst[i], &prod)
	}
}

func innerProdBaseExtRange(a []fr.Element, b []e4.E4) e4.E4 {
	n := len(a)
	var acc e4.E4
	i := 0
	if hasAVX512F && n >= 2 {
		n2 := n &^ 1
		innerProdBaseExtAVX512Asm(
			(*uint64)(unsafe.Pointer(&a[0])),
			(*uint64)(unsafe.Pointer(&b[0])),
			(*uint64)(unsafe.Pointer(&acc)),
			n2,
		)
		i = n2
	}
	var prod e4.E4
	for ; i < n; i++ {
		prod.MulByBase(&b[i], &a[i])
		acc.Add(&acc, &prod)
	}

	return acc
}

func foldBaseRange(dst []e4.E4, src []fr.Element, r e4.E4) {
	half := len(src) / 2
	i := 0
	if hasAVX512F && half >= 2 {
		n2 := half &^ 1
		foldBaseAVX512Asm(
			(*uint64)(unsafe.Pointer(&dst[0])),
			(*uint64)(unsafe.Pointer(&src[0])),
			(*uint64)(unsafe.Pointer(&r)),
			n2,
		)
		i = n2
	}
	var diff fr.Element
	var prod e4.E4
	for ; i < half; i++ {
		lo := src[2*i]
		diff.Sub(&src[2*i+1], &lo)
		prod.MulByBase(&r, &diff)
		dst[i].AddBase(&prod, &lo)
	}
}

//go:noescape
func productEval12AVX512Asm(f, w, outS1, outS2 *uint64, count int)

//go:noescape
func layerGruenEvalAVX512Asm(l1, r1, l2, r2, eq, lam, outT1, outT2 *uint64, count int)

func productEval12Range(f, w []e4.E4) (s1, s2 e4.E4) {
	half := len(f) / 2
	i := 0
	if hasAVX512F && half >= 8 {
		n8 := half &^ 7
		productEval12AVX512Asm(
			(*uint64)(unsafe.Pointer(&f[0])),
			(*uint64)(unsafe.Pointer(&w[0])),
			(*uint64)(unsafe.Pointer(&s1)),
			(*uint64)(unsafe.Pointer(&s2)),
			n8,
		)
		i = n8
	}
	var f2, w2, p1, p2 e4.E4
	for ; i < half; i++ {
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
	n := len(eq)
	j := 0
	if hasAVX512F && n >= 8 {
		n8 := n &^ 7
		layerGruenEvalAVX512Asm(
			(*uint64)(unsafe.Pointer(&l1[0])),
			(*uint64)(unsafe.Pointer(&r1[0])),
			(*uint64)(unsafe.Pointer(&l2[0])),
			(*uint64)(unsafe.Pointer(&r2[0])),
			(*uint64)(unsafe.Pointer(&eq[0])),
			(*uint64)(unsafe.Pointer(&lambda)),
			(*uint64)(unsafe.Pointer(&t1)),
			(*uint64)(unsafe.Pointer(&t2)),
			n8,
		)
		j = n8
	}
	var p1, p2, q1, q2, l1e, r1e, l2e, r2e, term e4.E4
	for ; j < n; j++ {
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
