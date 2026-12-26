/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package gvec provides vector arithmetic kernels over the Goldilocks base
// field F_p (p = 2^64 - 2^32 + 1) and its degree-4 extension F_{p^4} (e4.E4)
// for Small-Field HyperPlonk + WHIR.
package gvec

import (
	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

const parThreshold = 4096

// Clear zeroes a base-field slice (used for secret witness wiping).
func Clear(s []fr.Element) {
	clear(s)
}

// ClearE4 zeroes an extension-field slice (used for secret mask/sumcheck wiping).
func ClearE4(s []e4.E4) {
	clear(s)
}

// FromBase embeds src ∈ F_p^n into dst ∈ F_{p^4}^n.
func FromBase(dst []e4.E4, src []fr.Element) {
	n := len(src)
	if n >= parThreshold && par.Workers() > 1 {
		par.Range(n, 512, func(start, end int) {
			for i := start; i < end; i++ {
				dst[i].SetBase(&src[i])
			}
		})

		return
	}
	for i := range src {
		dst[i].SetBase(&src[i])
	}
}

// Fold computes dst[i] = src[2i] + r * (src[2i+1] - src[2i]) for i in [0, n/2).
// dst may alias src[:n/2].
func Fold(dst, src []e4.E4, r e4.E4) {
	half := len(src) / 2
	if half == 0 {
		return
	}
	if half >= parThreshold && par.Workers() > 1 {
		if &dst[0] != &src[0] {
			par.Range(half, 512, func(start, end int) {
				var diff, prod e4.E4
				for i := start; i < end; i++ {
					lo := src[2*i]
					hi := src[2*i+1]
					diff.Sub(&hi, &lo)
					prod.Mul(&r, &diff)
					dst[i].Add(&lo, &prod)
				}
			})

			return
		}
		tmp := make([]e4.E4, half)
		par.Range(half, 512, func(start, end int) {
			var diff, prod e4.E4
			for i := start; i < end; i++ {
				lo := src[2*i]
				hi := src[2*i+1]
				diff.Sub(&hi, &lo)
				prod.Mul(&r, &diff)
				tmp[i].Add(&lo, &prod)
			}
		})
		copy(dst[:half], tmp)
		clear(tmp)

		return
	}
	var diff, prod e4.E4
	for i := range half {
		lo := src[2*i]
		hi := src[2*i+1]
		diff.Sub(&hi, &lo)
		prod.Mul(&r, &diff)
		dst[i].Add(&lo, &prod)
	}
}

// FoldBase folds a base-field table src ∈ F_p^n into dst ∈ F_{p^4}^{n/2}:
// dst[i] = src[2i] + r * (src[2i+1] - src[2i]).
// Avoids materializing an intermediate F_{p^4} copy of Round-0 base-field tables.
func FoldBase(dst []e4.E4, src []fr.Element, r e4.E4) {
	half := len(src) / 2
	if half >= parThreshold && par.Workers() > 1 {
		par.Range(half, 512, func(start, end int) {
			var diff fr.Element
			var prod e4.E4
			for i := start; i < end; i++ {
				lo := src[2*i]
				diff.Sub(&src[2*i+1], &lo)
				prod.MulByBase(&r, &diff)
				dst[i].AddBase(&prod, &lo)
			}
		})

		return
	}
	var diff fr.Element
	var prod e4.E4
	for i := range half {
		lo := src[2*i]
		diff.Sub(&src[2*i+1], &lo)
		prod.MulByBase(&r, &diff)
		dst[i].AddBase(&prod, &lo)
	}
}

func parChunks(n, minChunk int) int {
	w := par.Workers()
	if w <= 1 || n < minChunk*2 {
		return 1
	}

	return min(n/minChunk, w)
}

// InnerProd returns Σ_i a[i] * b[i] over F_{p^4}.
func InnerProd(a, b []e4.E4) e4.E4 {
	n := len(a)
	if chunks := parChunks(n, 1024); chunks > 1 {
		partials := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			var local, prod e4.E4
			for c := cStart; c < cEnd; c++ {
				start := c * n / chunks
				end := (c + 1) * n / chunks
				local = e4.E4{}
				for i := start; i < end; i++ {
					prod.Mul(&a[i], &b[i])
					local.Add(&local, &prod)
				}
				partials[c] = local
			}
		})
		var acc e4.E4
		for i := range partials {
			acc.Add(&acc, &partials[i])
		}

		return acc
	}
	var acc, prod e4.E4
	for i := range a {
		prod.Mul(&a[i], &b[i])
		acc.Add(&acc, &prod)
	}

	return acc
}

// InnerProdBaseExt returns Σ_i a[i] * b[i] for base-field a ∈ F_p^n and
// extension-field b ∈ F_{p^4}^n.
func InnerProdBaseExt(a []fr.Element, b []e4.E4) e4.E4 {
	n := len(a)
	if chunks := parChunks(n, 1024); chunks > 1 {
		partials := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			var local, prod e4.E4
			for c := cStart; c < cEnd; c++ {
				start := c * n / chunks
				end := (c + 1) * n / chunks
				local = e4.E4{}
				for i := start; i < end; i++ {
					prod.MulByBase(&b[i], &a[i])
					local.Add(&local, &prod)
				}
				partials[c] = local
			}
		})
		var acc e4.E4
		for i := range partials {
			acc.Add(&acc, &partials[i])
		}

		return acc
	}
	var acc, prod e4.E4
	for i := range a {
		prod.MulByBase(&b[i], &a[i])
		acc.Add(&acc, &prod)
	}

	return acc
}

// InnerProdStrided4BaseExt returns Σ_i a[4*i + col] * b[i] for column-last
// rotated base-field table a ∈ F_p^{4n} and b ∈ F_{p^4}^n.
func InnerProdStrided4BaseExt(a []fr.Element, b []e4.E4, col int) e4.E4 {
	n := len(b)
	if chunks := parChunks(n, 1024); chunks > 1 {
		partials := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			var local, prod e4.E4
			for c := cStart; c < cEnd; c++ {
				start := c * n / chunks
				end := (c + 1) * n / chunks
				local = e4.E4{}
				for i := start; i < end; i++ {
					prod.MulByBase(&b[i], &a[4*i+col])
					local.Add(&local, &prod)
				}
				partials[c] = local
			}
		})
		var acc e4.E4
		for i := range partials {
			acc.Add(&acc, &partials[i])
		}

		return acc
	}
	var acc, prod e4.E4
	for i := range b {
		prod.MulByBase(&b[i], &a[4*i+col])
		acc.Add(&acc, &prod)
	}

	return acc
}

// Eq writes the multilinear equality table eq(point, ·) of length 2^len(point)
// into dst using LSB-first variable order (point[0] is bit 0, matching Fold
// and smooth Reed-Solomon encoding u(z) = f̂(z, z^2, ..., z^{2^{m-1}})).
func Eq(dst []e4.E4, point []e4.E4) {
	dst[0].SetOne()
	size := 1
	one := e4.One()
	for _, r := range point {
		var oneMinusR e4.E4
		oneMinusR.Sub(&one, &r)
		if size >= parThreshold && par.Workers() > 1 {
			curSize := size
			rVal := r
			omr := oneMinusR
			par.Range(curSize, 512, func(start, end int) {
				var hi, lo e4.E4
				for i := start; i < end; i++ {
					v := dst[i]
					hi.Mul(&v, &rVal)
					lo.Mul(&v, &omr)
					dst[i] = lo
					dst[i+curSize] = hi
				}
			})
		} else {
			var hi, lo e4.E4
			for i := range size {
				v := dst[i]
				hi.Mul(&v, &r)
				lo.Mul(&v, &oneMinusR)
				dst[i] = lo
				dst[i+size] = hi
			}
		}
		size <<= 1
	}
}

// AddScaled computes dst[i] += c * src[i] over F_{p^4}.
func AddScaled(dst, src []e4.E4, c e4.E4) {
	n := len(src)
	if n >= parThreshold && par.Workers() > 1 {
		par.Range(n, 512, func(start, end int) {
			var prod e4.E4
			for i := start; i < end; i++ {
				prod.Mul(&src[i], &c)
				dst[i].Add(&dst[i], &prod)
			}
		})

		return
	}
	var prod e4.E4
	for i := range src {
		prod.Mul(&src[i], &c)
		dst[i].Add(&dst[i], &prod)
	}
}

// AddScaledBase computes dst[i] += c * src[i] for base-field src ∈ F_p^n.
func AddScaledBase(dst []e4.E4, src []fr.Element, c e4.E4) {
	n := len(src)
	if n >= parThreshold && par.Workers() > 1 {
		par.Range(n, 512, func(start, end int) {
			var prod e4.E4
			for i := start; i < end; i++ {
				prod.MulByBase(&c, &src[i])
				dst[i].Add(&dst[i], &prod)
			}
		})

		return
	}
	var prod e4.E4
	for i := range src {
		prod.MulByBase(&c, &src[i])
		dst[i].Add(&dst[i], &prod)
	}
}

// AddScaledStrided4 computes dst[4*i + col] += c * eq[i] over F_{p^4}.
func AddScaledStrided4(dst, eq []e4.E4, c e4.E4, col int) {
	n := len(eq)
	if n >= parThreshold && par.Workers() > 1 {
		par.Range(n, 512, func(start, end int) {
			var prod e4.E4
			for i := start; i < end; i++ {
				prod.Mul(&eq[i], &c)
				dst[4*i+col].Add(&dst[4*i+col], &prod)
			}
		})

		return
	}
	var prod e4.E4
	for i := range eq {
		prod.Mul(&eq[i], &c)
		dst[4*i+col].Add(&dst[4*i+col], &prod)
	}
}

// ProductEval12 computes the WHIR sumcheck evaluations s(1) and s(2) for
// Σ_i f(X, i) * w(X, i), allowing s(0) = claim - s(1) without a third pass:
//
//	s1 = Σ_i f[2i+1] * w[2i+1]
//	s2 = Σ_i (2*f[2i+1] - f[2i]) * (2*w[2i+1] - w[2i])
func ProductEval12(f, w []e4.E4) (s1, s2 e4.E4) {
	half := len(f) / 2
	if chunks := parChunks(half, 1024); chunks > 1 {
		p1s := make([]e4.E4, chunks)
		p2s := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			var f2, w2, p1, p2, l1, l2 e4.E4
			for c := cStart; c < cEnd; c++ {
				start := c * half / chunks
				end := (c + 1) * half / chunks
				l1, l2 = e4.E4{}, e4.E4{}
				for i := start; i < end; i++ {
					f0, f1 := f[2*i], f[2*i+1]
					w0, w1 := w[2*i], w[2*i+1]
					p1.Mul(&f1, &w1)
					l1.Add(&l1, &p1)

					f2.Double(&f1)
					f2.Sub(&f2, &f0)
					w2.Double(&w1)
					w2.Sub(&w2, &w0)
					p2.Mul(&f2, &w2)
					l2.Add(&l2, &p2)
				}
				p1s[c], p2s[c] = l1, l2
			}
		})
		for i := range chunks {
			s1.Add(&s1, &p1s[i])
			s2.Add(&s2, &p2s[i])
		}

		return s1, s2
	}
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

// LayerGruenEval computes the degree-2 Gruen sumcheck evaluations (t1, t2) for
// Σ_j eq[j] * (L(X, j) * R(X, j) + λ * L2(X, j) * R2(X, j)) where each slice
// has length 2*len(eq).
func LayerGruenEval(l1, r1, l2, r2, eq []e4.E4, lambda e4.E4) (t1, t2 e4.E4) {
	n := len(eq)
	evalRange := func(start, end int) (lt1, lt2 e4.E4) {
		var p1, p2, q1, q2, l1e, r1e, l2e, r2e, term e4.E4
		for j := start; j < end; j++ {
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
			lt1.Add(&lt1, &term)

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
			lt2.Add(&lt2, &term)
		}

		return lt1, lt2
	}
	if chunks := parChunks(n, 512); chunks > 1 {
		p1s := make([]e4.E4, chunks)
		p2s := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			for c := cStart; c < cEnd; c++ {
				p1s[c], p2s[c] = evalRange(c*n/chunks, (c+1)*n/chunks)
			}
		})
		for i := range chunks {
			t1.Add(&t1, &p1s[i])
			t2.Add(&t2, &p2s[i])
		}

		return t1, t2
	}

	return evalRange(0, n)
}

// LogUpLayerGruenEval computes the degree-2 Gruen sumcheck evaluations (t1, t2)
// for a binary LogUp fraction-addition GKR layer:
//
//	F(X, j) = (pL(X,j)*qR(X,j) + pR(X,j)*qL(X,j)) + lambda * qL(X,j)*qR(X,j)
//
// weighted by eq[j], where each slice has length 2*len(eq).
func LogUpLayerGruenEval(pL, qL, pR, qR, eq []e4.E4, lambda e4.E4) (t1, t2 e4.E4) {
	n := len(eq)
	evalRange := func(start, end int) (lt1, lt2 e4.E4) {
		var num, den, tA, tB, term e4.E4
		var pLe, qLe, pRe, qRe e4.E4
		for j := start; j < end; j++ {
			ej := eq[j]
			j0, j1 := 2*j, 2*j+1

			// X = 1
			tA.Mul(&pL[j1], &qR[j1])
			tB.Mul(&pR[j1], &qL[j1])
			num.Add(&tA, &tB)
			den.Mul(&qL[j1], &qR[j1])
			den.Mul(&den, &lambda)
			num.Add(&num, &den)
			term.Mul(&num, &ej)
			lt1.Add(&lt1, &term)

			// X = 2: linear extrapolation 2*x1 - x0
			pLe.Double(&pL[j1])
			pLe.Sub(&pLe, &pL[j0])
			qLe.Double(&qL[j1])
			qLe.Sub(&qLe, &qL[j0])
			pRe.Double(&pR[j1])
			pRe.Sub(&pRe, &pR[j0])
			qRe.Double(&qR[j1])
			qRe.Sub(&qRe, &qR[j0])

			tA.Mul(&pLe, &qRe)
			tB.Mul(&pRe, &qLe)
			num.Add(&tA, &tB)
			den.Mul(&qLe, &qRe)
			den.Mul(&den, &lambda)
			num.Add(&num, &den)
			term.Mul(&num, &ej)
			lt2.Add(&lt2, &term)
		}

		return lt1, lt2
	}
	if chunks := parChunks(n, 512); chunks > 1 {
		p1s := make([]e4.E4, chunks)
		p2s := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			for c := cStart; c < cEnd; c++ {
				p1s[c], p2s[c] = evalRange(c*n/chunks, (c+1)*n/chunks)
			}
		})
		for i := range chunks {
			t1.Add(&t1, &p1s[i])
			t2.Add(&t2, &p2s[i])
		}

		return t1, t2
	}

	return evalRange(0, n)
}

// GateGruenEval computes the degree-3 Gruen sumcheck evaluations (t1, t2, t3)
// for the standard PLONKish gate polynomial:
//
//	G(X, j) = qL*a + qR*b + qM*a*b + qO*c + qC
//
// weighted by eq[j], where each table has length 2*len(eq).
func GateGruenEval(qL, qR, qM, qO, qC, a, b, c, eq []e4.E4) (t1, t2, t3 e4.E4) {
	evalAt := func(x0, x1 e4.E4, k int) e4.E4 {
		var diff, res e4.E4
		diff.Sub(&x1, &x0)
		switch k {
		case 1:
			return x1
		case 2:
			res.Add(&x1, &diff)

			return res
		default:
			res.Double(&diff)
			res.Add(&res, &x1)

			return res
		}
	}
	gateVal := func(ql, qr, qm, qo, qc, av, bv, cv e4.E4) e4.E4 {
		var res, tmp e4.E4
		res.Mul(&ql, &av)
		tmp.Mul(&qr, &bv)
		res.Add(&res, &tmp)
		tmp.Mul(&qm, &av)
		tmp.Mul(&tmp, &bv)
		res.Add(&res, &tmp)
		tmp.Mul(&qo, &cv)
		res.Add(&res, &tmp)
		res.Add(&res, &qc)

		return res
	}
	n := len(eq)
	evalRange := func(start, end int) (lt1, lt2, lt3 e4.E4) {
		var g, term e4.E4
		for j := start; j < end; j++ {
			ej := eq[j]
			j0, j1 := 2*j, 2*j+1

			g = gateVal(qL[j1], qR[j1], qM[j1], qO[j1], qC[j1], a[j1], b[j1], c[j1])
			term.Mul(&g, &ej)
			lt1.Add(&lt1, &term)

			g = gateVal(
				evalAt(qL[j0], qL[j1], 2), evalAt(qR[j0], qR[j1], 2),
				evalAt(qM[j0], qM[j1], 2), evalAt(qO[j0], qO[j1], 2),
				evalAt(qC[j0], qC[j1], 2), evalAt(a[j0], a[j1], 2),
				evalAt(b[j0], b[j1], 2), evalAt(c[j0], c[j1], 2),
			)
			term.Mul(&g, &ej)
			lt2.Add(&lt2, &term)

			g = gateVal(
				evalAt(qL[j0], qL[j1], 3), evalAt(qR[j0], qR[j1], 3),
				evalAt(qM[j0], qM[j1], 3), evalAt(qO[j0], qO[j1], 3),
				evalAt(qC[j0], qC[j1], 3), evalAt(a[j0], a[j1], 3),
				evalAt(b[j0], b[j1], 3), evalAt(c[j0], c[j1], 3),
			)
			term.Mul(&g, &ej)
			lt3.Add(&lt3, &term)
		}

		return lt1, lt2, lt3
	}
	if chunks := parChunks(n, 512); chunks > 1 {
		p1s := make([]e4.E4, chunks)
		p2s := make([]e4.E4, chunks)
		p3s := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			for idx := cStart; idx < cEnd; idx++ {
				p1s[idx], p2s[idx], p3s[idx] = evalRange(idx*n/chunks, (idx+1)*n/chunks)
			}
		})
		for i := range chunks {
			t1.Add(&t1, &p1s[i])
			t2.Add(&t2, &p2s[i])
			t3.Add(&t3, &p3s[i])
		}

		return t1, t2, t3
	}

	return evalRange(0, n)
}

// WiringLeaves computes the grand-product wiring leaves for base-field wire
// table w and permutation table sigma:
//
//	num[i] = gamma + id[i] + beta * w[i]
//	den[i] = gamma + sigma[i] + beta * w[i]
//
// where id[i] = uint64(offset + i).
func WiringLeaves(num, den []e4.E4, w, sigma []fr.Element, offset int, beta, gamma e4.E4) {
	n := len(w)
	if n >= parThreshold && par.Workers() > 1 {
		par.Range(n, 512, func(start, end int) {
			var bw, base e4.E4
			var idElem fr.Element
			for i := start; i < end; i++ {
				bw.MulByBase(&beta, &w[i])
				base.Add(&gamma, &bw)
				idElem.SetUint64(uint64(offset + i)) //nolint:gosec // offset + i >= 0
				num[i].AddBase(&base, &idElem)
				den[i].AddBase(&base, &sigma[i])
			}
		})

		return
	}
	var bw, base e4.E4
	var idElem fr.Element
	for i := range w {
		bw.MulByBase(&beta, &w[i])
		base.Add(&gamma, &bw)
		idElem.SetUint64(uint64(offset + i)) //nolint:gosec // offset + i >= 0
		num[i].AddBase(&base, &idElem)
		den[i].AddBase(&base, &sigma[i])
	}
}
