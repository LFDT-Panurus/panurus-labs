/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package gvec provides vector arithmetic kernels over the Goldilocks base
// field F_p (p = 2^64 - 2^32 + 1) and its degree-4 extension F_{p^4} (e4.E4)
// for Small-Field HyperPlonk + WHIR.
package gvec

import (
	"math/bits"
	"runtime"
	"sync"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

type foldTmpBucket struct {
	mu    sync.Mutex
	items [][]e4.E4
}

var foldTmpPools [25]foldTmpBucket

func getFoldTmp(n int) ([]e4.E4, int) {
	if n > 0 && n&(n-1) == 0 {
		lg := bits.TrailingZeros(uint(n))
		if lg >= 10 && lg < len(foldTmpPools) {
			b := &foldTmpPools[lg]
			b.mu.Lock()
			if k := len(b.items); k > 0 {
				s := b.items[k-1]
				b.items[k-1] = nil
				b.items = b.items[:k-1]
				b.mu.Unlock()

				return s, lg
			}
			b.mu.Unlock()

			return make([]e4.E4, n), lg
		}
	}

	return make([]e4.E4, n), -1
}

func putFoldTmp(s []e4.E4, lg int) {
	clear(s)
	if lg >= 10 && lg < len(foldTmpPools) {
		limit := max(8, 2*runtime.GOMAXPROCS(0))
		b := &foldTmpPools[lg]
		b.mu.Lock()
		if len(b.items) < limit {
			b.items = append(b.items, s)
		}
		b.mu.Unlock()
	}
}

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
				foldE4Range(dst[start:end], src[2*start:2*end], r)
			})

			return
		}
		tmp, lg := getFoldTmp(half)
		par.Range(half, 512, func(start, end int) {
			foldE4Range(tmp[start:end], src[2*start:2*end], r)
		})
		copy(dst[:half], tmp)
		putFoldTmp(tmp, lg)

		return
	}
	foldE4Range(dst[:half], src[:2*half], r)
}

// FoldBase folds a base-field table src ∈ F_p^n into dst ∈ F_{p^4}^{n/2}:
// dst[i] = src[2i] + r * (src[2i+1] - src[2i]).
// Avoids materializing an intermediate F_{p^4} copy of Round-0 base-field tables.
func FoldBase(dst []e4.E4, src []fr.Element, r e4.E4) {
	half := len(src) / 2
	if half >= parThreshold && par.Workers() > 1 {
		par.Range(half, 512, func(start, end int) {
			foldBaseRange(dst[start:end], src[2*start:2*end], r)
		})

		return
	}
	foldBaseRange(dst[:half], src[:2*half], r)
}

func parChunks(n, minChunk int) int {
	w := par.Workers()
	if w <= 1 || n < minChunk*2 {
		return 1
	}

	return min(n/minChunk, w)
}

// InnerProdSerial returns Σ_i a[i] * b[i] without spawning parallel tasks.
func InnerProdSerial(a, b []e4.E4) e4.E4 {
	return innerProdE4Range(a, b)
}

// InnerProd returns Σ_i a[i] * b[i] over F_{p^4}.
func InnerProd(a, b []e4.E4) e4.E4 {
	n := len(a)
	if chunks := parChunks(n, 1024); chunks > 1 {
		partials := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			for c := cStart; c < cEnd; c++ {
				start := c * n / chunks
				end := (c + 1) * n / chunks
				partials[c] = innerProdE4Range(a[start:end], b[start:end])
			}
		})
		var acc e4.E4
		for i := range partials {
			acc.Add(&acc, &partials[i])
		}

		return acc
	}

	return innerProdE4Range(a, b)
}

// InnerProdBaseExtSerial returns Σ_i a[i] * b[i] without spawning parallel tasks
// (intended for inner loops already inside par.Range).
func InnerProdBaseExtSerial(a []fr.Element, b []e4.E4) e4.E4 {
	return innerProdBaseExtRange(a, b)
}

// InnerProdBaseExt returns Σ_i a[i] * b[i] for base-field a ∈ F_p^n and
// extension-field b ∈ F_{p^4}^n.
func InnerProdBaseExt(a []fr.Element, b []e4.E4) e4.E4 {
	n := len(a)
	if chunks := parChunks(n, 1024); chunks > 1 {
		partials := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			for c := cStart; c < cEnd; c++ {
				start := c * n / chunks
				end := (c + 1) * n / chunks
				partials[c] = innerProdBaseExtRange(a[start:end], b[start:end])
			}
		})
		var acc e4.E4
		for i := range partials {
			acc.Add(&acc, &partials[i])
		}

		return acc
	}

	return innerProdBaseExtRange(a, b)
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

// AddScaledSerial computes dst[i] += c * src[i] without spawning parallel tasks.
func AddScaledSerial(dst, src []e4.E4, c e4.E4) {
	addScaledE4Range(dst, src, c)
}

// AddScaled computes dst[i] += c * src[i] over F_{p^4}.
func AddScaled(dst, src []e4.E4, c e4.E4) {
	n := len(src)
	if n >= parThreshold && par.Workers() > 1 {
		par.Range(n, 512, func(start, end int) {
			addScaledE4Range(dst[start:end], src[start:end], c)
		})

		return
	}
	addScaledE4Range(dst, src, c)
}

// AddScaledBaseSerial computes dst[i] += c * src[i] without spawning parallel
// tasks (intended for inner loops already inside par.Range).
func AddScaledBaseSerial(dst []e4.E4, src []fr.Element, c e4.E4) {
	addScaledBaseRange(dst, src, c)
}

// AddScaledBase computes dst[i] += c * src[i] for base-field src ∈ F_p^n.
func AddScaledBase(dst []e4.E4, src []fr.Element, c e4.E4) {
	n := len(src)
	if n >= parThreshold && par.Workers() > 1 {
		par.Range(n, 512, func(start, end int) {
			addScaledBaseRange(dst[start:end], src[start:end], c)
		})

		return
	}
	addScaledBaseRange(dst, src, c)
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
			for c := cStart; c < cEnd; c++ {
				start := c * half / chunks
				end := (c + 1) * half / chunks
				p1s[c], p2s[c] = productEval12Range(f[2*start:2*end], w[2*start:2*end])
			}
		})
		for i := range chunks {
			s1.Add(&s1, &p1s[i])
			s2.Add(&s2, &p2s[i])
		}

		return s1, s2
	}

	return productEval12Range(f[:2*half], w[:2*half])
}

// LayerGruenEval computes the degree-2 Gruen sumcheck evaluations (t1, t2) for
// Σ_j eq[j] * (L(X, j) * R(X, j) + λ * L2(X, j) * R2(X, j)) where each slice
// has length 2*len(eq).
func LayerGruenEval(l1, r1, l2, r2, eq []e4.E4, lambda e4.E4) (t1, t2 e4.E4) {
	n := len(eq)
	if chunks := parChunks(n, 512); chunks > 1 {
		p1s := make([]e4.E4, chunks)
		p2s := make([]e4.E4, chunks)
		par.Range(chunks, 1, func(cStart, cEnd int) {
			for c := cStart; c < cEnd; c++ {
				s := c * n / chunks
				e := (c + 1) * n / chunks
				p1s[c], p2s[c] = layerGruenEvalRange(l1[2*s:2*e], r1[2*s:2*e], l2[2*s:2*e], r2[2*s:2*e], eq[s:e], lambda)
			}
		})
		for i := range chunks {
			t1.Add(&t1, &p1s[i])
			t2.Add(&t2, &p2s[i])
		}

		return t1, t2
	}

	return layerGruenEvalRange(l1, r1, l2, r2, eq, lambda)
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

			// X = 1: (pL + lam*qL)*qR + pR*qL
			tA.Mul(&qL[j1], &lambda)
			tA.Add(&tA, &pL[j1])
			num.Mul(&tA, &qR[j1])
			tB.Mul(&pR[j1], &qL[j1])
			num.Add(&num, &tB)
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

			tA.Mul(&qLe, &lambda)
			tA.Add(&tA, &pLe)
			num.Mul(&tA, &qRe)
			tB.Mul(&pRe, &qLe)
			num.Add(&num, &tB)
			term.Mul(&num, &ej)
			lt2.Add(&lt2, &term)
			_ = den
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

// GateGruenEvalBase computes Round-0 degree-3 Gruen sumcheck evaluations
// (t1, t2, t3) directly on base-field selector and wire tables (qC already
// patched with -public), avoiding 8 E4 table materializations and using
// base-field arithmetic + MulByBase (~12× fewer base muls than E4 Round 0).
func GateGruenEvalBase(qL, qR, qM, qO, qC, a, b, c []fr.Element, eq []e4.E4) (t1, t2, t3 e4.E4) {
	gateBase := func(ql, qr, qm, qo, qc, av, bv, cv fr.Element) fr.Element {
		var res, tmp fr.Element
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
		var term e4.E4
		var dQL, dQR, dQM, dQO, dQC, dA, dB, dC fr.Element
		var ql2, qr2, qm2, qo2, qc2, a2, b2, c2 fr.Element
		var ql3, qr3, qm3, qo3, qc3, a3, b3, c3 fr.Element
		for j := start; j < end; j++ {
			ej := eq[j]
			j0, j1 := 2*j, 2*j+1

			g1 := gateBase(qL[j1], qR[j1], qM[j1], qO[j1], qC[j1], a[j1], b[j1], c[j1])
			if !g1.IsZero() {
				term.MulByBase(&ej, &g1)
				lt1.Add(&lt1, &term)
			}

			dQL.Sub(&qL[j1], &qL[j0])
			dQR.Sub(&qR[j1], &qR[j0])
			dQM.Sub(&qM[j1], &qM[j0])
			dQO.Sub(&qO[j1], &qO[j0])
			dQC.Sub(&qC[j1], &qC[j0])
			dA.Sub(&a[j1], &a[j0])
			dB.Sub(&b[j1], &b[j0])
			dC.Sub(&c[j1], &c[j0])

			ql2.Add(&qL[j1], &dQL)
			qr2.Add(&qR[j1], &dQR)
			qm2.Add(&qM[j1], &dQM)
			qo2.Add(&qO[j1], &dQO)
			qc2.Add(&qC[j1], &dQC)
			a2.Add(&a[j1], &dA)
			b2.Add(&b[j1], &dB)
			c2.Add(&c[j1], &dC)
			g2 := gateBase(ql2, qr2, qm2, qo2, qc2, a2, b2, c2)
			if !g2.IsZero() {
				term.MulByBase(&ej, &g2)
				lt2.Add(&lt2, &term)
			}

			ql3.Add(&ql2, &dQL)
			qr3.Add(&qr2, &dQR)
			qm3.Add(&qm2, &dQM)
			qo3.Add(&qo2, &dQO)
			qc3.Add(&qc2, &dQC)
			a3.Add(&a2, &dA)
			b3.Add(&b2, &dB)
			c3.Add(&c2, &dC)
			g3 := gateBase(ql3, qr3, qm3, qo3, qc3, a3, b3, c3)
			if !g3.IsZero() {
				term.MulByBase(&ej, &g3)
				lt3.Add(&lt3, &term)
			}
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

// GateGruenEval computes the degree-3 Gruen sumcheck evaluations (t1, t2, t3)
// for the standard PLONKish gate polynomial:
//
//	G(X, j) = qL*a + qR*b + qM*a*b + qO*c + qC
//
// weighted by eq[j], where each table has length 2*len(eq).
func GateGruenEval(qL, qR, qM, qO, qC, a, b, c, eq []e4.E4) (t1, t2, t3 e4.E4) {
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
		var dQL, dQR, dQM, dQO, dQC, dA, dB, dC e4.E4
		var ql2, qr2, qm2, qo2, qc2, a2, b2, c2 e4.E4
		var ql3, qr3, qm3, qo3, qc3, a3, b3, c3 e4.E4
		for j := start; j < end; j++ {
			ej := eq[j]
			j0, j1 := 2*j, 2*j+1

			g = gateVal(qL[j1], qR[j1], qM[j1], qO[j1], qC[j1], a[j1], b[j1], c[j1])
			term.Mul(&g, &ej)
			lt1.Add(&lt1, &term)

			dQL.Sub(&qL[j1], &qL[j0])
			dQR.Sub(&qR[j1], &qR[j0])
			dQM.Sub(&qM[j1], &qM[j0])
			dQO.Sub(&qO[j1], &qO[j0])
			dQC.Sub(&qC[j1], &qC[j0])
			dA.Sub(&a[j1], &a[j0])
			dB.Sub(&b[j1], &b[j0])
			dC.Sub(&c[j1], &c[j0])

			ql2.Add(&qL[j1], &dQL)
			qr2.Add(&qR[j1], &dQR)
			qm2.Add(&qM[j1], &dQM)
			qo2.Add(&qO[j1], &dQO)
			qc2.Add(&qC[j1], &dQC)
			a2.Add(&a[j1], &dA)
			b2.Add(&b[j1], &dB)
			c2.Add(&c[j1], &dC)
			g = gateVal(ql2, qr2, qm2, qo2, qc2, a2, b2, c2)
			term.Mul(&g, &ej)
			lt2.Add(&lt2, &term)

			ql3.Add(&ql2, &dQL)
			qr3.Add(&qr2, &dQR)
			qm3.Add(&qm2, &dQM)
			qo3.Add(&qo2, &dQO)
			qc3.Add(&qc2, &dQC)
			a3.Add(&a2, &dA)
			b3.Add(&b2, &dB)
			c3.Add(&c2, &dC)
			g = gateVal(ql3, qr3, qm3, qo3, qc3, a3, b3, c3)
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

// FoldFlipBase folds the bit-0-flipped base-field table src_flip (where
// src_flip[2i] = src[2i+1] and src_flip[2i+1] = src[2i]) into dst ∈ F_{p^4}^{n/2}:
// dst[i] = src[2i+1] + r * (src[2i] - src[2i+1]).
func FoldFlipBase(dst []e4.E4, src []fr.Element, r e4.E4) {
	half := len(src) / 2
	if half >= parThreshold && par.Workers() > 1 {
		par.Range(half, 512, func(start, end int) {
			var diff fr.Element
			var prod e4.E4
			for i := start; i < end; i++ {
				lo := src[2*i+1]
				diff.Sub(&src[2*i], &lo)
				prod.MulByBase(&r, &diff)
				dst[i].AddBase(&prod, &lo)
			}
		})

		return
	}
	var diff fr.Element
	var prod e4.E4
	for i := range half {
		lo := src[2*i+1]
		diff.Sub(&src[2*i], &lo)
		prod.MulByBase(&r, &diff)
		dst[i].AddBase(&prod, &lo)
	}
}

// GateGruenEvalPairedBase computes Round-0 degree-3 Gruen sumcheck evaluations
// (t1, t2, t3) for the M2+M3 PairedGate polynomial directly on base-field tables:
//
//	G(x) = qL*a + qR*b + qM*a*b + qO*c + qC + qLA*a_flip + qRB*b_flip + qOC*c_flip + qD*d
//
// where a_flip[2j]=a[2j+1], a_flip[2j+1]=a[2j] (and similarly for b, c).
func GateGruenEvalPairedBase(
	qL, qR, qM, qO, qC, qLA, qRB, qOC, qD, a, b, c, d []fr.Element,
	eq []e4.E4,
) (t1, t2, t3 e4.E4) {
	gateBase := func(ql, qr, qm, qo, qc, qla, qrb, qoc, qd, av, bv, cv, dv, af, bf, cf fr.Element) fr.Element {
		var res, tmp fr.Element
		res.Mul(&ql, &av)
		tmp.Mul(&qr, &bv)
		res.Add(&res, &tmp)
		tmp.Mul(&qm, &av)
		tmp.Mul(&tmp, &bv)
		res.Add(&res, &tmp)
		tmp.Mul(&qo, &cv)
		res.Add(&res, &tmp)
		res.Add(&res, &qc)
		tmp.Mul(&qla, &af)
		res.Add(&res, &tmp)
		tmp.Mul(&qrb, &bf)
		res.Add(&res, &tmp)
		tmp.Mul(&qoc, &cf)
		res.Add(&res, &tmp)
		tmp.Mul(&qd, &dv)
		res.Add(&res, &tmp)

		return res
	}
	n := len(eq)
	evalRange := func(start, end int) (lt1, lt2, lt3 e4.E4) {
		var term e4.E4
		var dQL, dQR, dQM, dQO, dQC, dQLA, dQRB, dQOC, dQD fr.Element
		var dA, dB, dC, dD, dAF, dBF, dCF fr.Element
		var ql2, qr2, qm2, qo2, qc2, qla2, qrb2, qoc2, qd2 fr.Element
		var a2, b2, c2, d2, af2, bf2, cf2 fr.Element
		var ql3, qr3, qm3, qo3, qc3, qla3, qrb3, qoc3, qd3 fr.Element
		var a3, b3, c3, d3, af3, bf3, cf3 fr.Element
		for j := start; j < end; j++ {
			ej := eq[j]
			j0, j1 := 2*j, 2*j+1

			// At X=1: aF[j1] = a[j0], bF[j1] = b[j0], cF[j1] = c[j0].
			g1 := gateBase(
				qL[j1], qR[j1], qM[j1], qO[j1], qC[j1],
				qLA[j1], qRB[j1], qOC[j1], qD[j1],
				a[j1], b[j1], c[j1], d[j1], a[j0], b[j0], c[j0],
			)
			if !g1.IsZero() {
				term.MulByBase(&ej, &g1)
				lt1.Add(&lt1, &term)
			}

			dQL.Sub(&qL[j1], &qL[j0])
			dQR.Sub(&qR[j1], &qR[j0])
			dQM.Sub(&qM[j1], &qM[j0])
			dQO.Sub(&qO[j1], &qO[j0])
			dQC.Sub(&qC[j1], &qC[j0])
			dQLA.Sub(&qLA[j1], &qLA[j0])
			dQRB.Sub(&qRB[j1], &qRB[j0])
			dQOC.Sub(&qOC[j1], &qOC[j0])
			dQD.Sub(&qD[j1], &qD[j0])
			dA.Sub(&a[j1], &a[j0])
			dB.Sub(&b[j1], &b[j0])
			dC.Sub(&c[j1], &c[j0])
			dD.Sub(&d[j1], &d[j0])
			dAF.Neg(&dA)
			dBF.Neg(&dB)
			dCF.Neg(&dC)

			ql2.Add(&qL[j1], &dQL)
			qr2.Add(&qR[j1], &dQR)
			qm2.Add(&qM[j1], &dQM)
			qo2.Add(&qO[j1], &dQO)
			qc2.Add(&qC[j1], &dQC)
			qla2.Add(&qLA[j1], &dQLA)
			qrb2.Add(&qRB[j1], &dQRB)
			qoc2.Add(&qOC[j1], &dQOC)
			qd2.Add(&qD[j1], &dQD)
			a2.Add(&a[j1], &dA)
			b2.Add(&b[j1], &dB)
			c2.Add(&c[j1], &dC)
			d2.Add(&d[j1], &dD)
			af2.Add(&a[j0], &dAF)
			bf2.Add(&b[j0], &dBF)
			cf2.Add(&c[j0], &dCF)
			g2 := gateBase(ql2, qr2, qm2, qo2, qc2, qla2, qrb2, qoc2, qd2, a2, b2, c2, d2, af2, bf2, cf2)
			if !g2.IsZero() {
				term.MulByBase(&ej, &g2)
				lt2.Add(&lt2, &term)
			}

			ql3.Add(&ql2, &dQL)
			qr3.Add(&qr2, &dQR)
			qm3.Add(&qm2, &dQM)
			qo3.Add(&qo2, &dQO)
			qc3.Add(&qc2, &dQC)
			qla3.Add(&qla2, &dQLA)
			qrb3.Add(&qrb2, &dQRB)
			qoc3.Add(&qoc2, &dQOC)
			qd3.Add(&qd2, &dQD)
			a3.Add(&a2, &dA)
			b3.Add(&b2, &dB)
			c3.Add(&c2, &dC)
			d3.Add(&d2, &dD)
			af3.Add(&af2, &dAF)
			bf3.Add(&bf2, &dBF)
			cf3.Add(&cf2, &dCF)
			g3 := gateBase(ql3, qr3, qm3, qo3, qc3, qla3, qrb3, qoc3, qd3, a3, b3, c3, d3, af3, bf3, cf3)
			if !g3.IsZero() {
				term.MulByBase(&ej, &g3)
				lt3.Add(&lt3, &term)
			}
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

// GateGruenEvalPaired computes degree-3 Gruen sumcheck evaluations (t1, t2, t3)
// for the M2+M3 PairedGate polynomial on folded E4 tables.
func GateGruenEvalPaired(
	qL, qR, qM, qO, qC, qLA, qRB, qOC, qD, a, b, c, d, aF, bF, cF, eq []e4.E4,
) (t1, t2, t3 e4.E4) {
	gateVal := func(ql, qr, qm, qo, qc, qla, qrb, qoc, qd, av, bv, cv, dv, af, bf, cf e4.E4) e4.E4 {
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
		tmp.Mul(&qla, &af)
		res.Add(&res, &tmp)
		tmp.Mul(&qrb, &bf)
		res.Add(&res, &tmp)
		tmp.Mul(&qoc, &cf)
		res.Add(&res, &tmp)
		tmp.Mul(&qd, &dv)
		res.Add(&res, &tmp)

		return res
	}
	n := len(eq)
	evalRange := func(start, end int) (lt1, lt2, lt3 e4.E4) {
		var g, term e4.E4
		var dQL, dQR, dQM, dQO, dQC, dQLA, dQRB, dQOC, dQD e4.E4
		var dA, dB, dC, dD, dAF, dBF, dCF e4.E4
		var ql2, qr2, qm2, qo2, qc2, qla2, qrb2, qoc2, qd2 e4.E4
		var a2, b2, c2, d2, af2, bf2, cf2 e4.E4
		var ql3, qr3, qm3, qo3, qc3, qla3, qrb3, qoc3, qd3 e4.E4
		var a3, b3, c3, d3, af3, bf3, cf3 e4.E4
		for j := start; j < end; j++ {
			ej := eq[j]
			j0, j1 := 2*j, 2*j+1

			g = gateVal(
				qL[j1], qR[j1], qM[j1], qO[j1], qC[j1],
				qLA[j1], qRB[j1], qOC[j1], qD[j1],
				a[j1], b[j1], c[j1], d[j1], aF[j1], bF[j1], cF[j1],
			)
			term.Mul(&g, &ej)
			lt1.Add(&lt1, &term)

			dQL.Sub(&qL[j1], &qL[j0])
			dQR.Sub(&qR[j1], &qR[j0])
			dQM.Sub(&qM[j1], &qM[j0])
			dQO.Sub(&qO[j1], &qO[j0])
			dQC.Sub(&qC[j1], &qC[j0])
			dQLA.Sub(&qLA[j1], &qLA[j0])
			dQRB.Sub(&qRB[j1], &qRB[j0])
			dQOC.Sub(&qOC[j1], &qOC[j0])
			dQD.Sub(&qD[j1], &qD[j0])
			dA.Sub(&a[j1], &a[j0])
			dB.Sub(&b[j1], &b[j0])
			dC.Sub(&c[j1], &c[j0])
			dD.Sub(&d[j1], &d[j0])
			dAF.Sub(&aF[j1], &aF[j0])
			dBF.Sub(&bF[j1], &bF[j0])
			dCF.Sub(&cF[j1], &cF[j0])

			ql2.Add(&qL[j1], &dQL)
			qr2.Add(&qR[j1], &dQR)
			qm2.Add(&qM[j1], &dQM)
			qo2.Add(&qO[j1], &dQO)
			qc2.Add(&qC[j1], &dQC)
			qla2.Add(&qLA[j1], &dQLA)
			qrb2.Add(&qRB[j1], &dQRB)
			qoc2.Add(&qOC[j1], &dQOC)
			qd2.Add(&qD[j1], &dQD)
			a2.Add(&a[j1], &dA)
			b2.Add(&b[j1], &dB)
			c2.Add(&c[j1], &dC)
			d2.Add(&d[j1], &dD)
			af2.Add(&aF[j1], &dAF)
			bf2.Add(&bF[j1], &dBF)
			cf2.Add(&cF[j1], &dCF)
			g = gateVal(ql2, qr2, qm2, qo2, qc2, qla2, qrb2, qoc2, qd2, a2, b2, c2, d2, af2, bf2, cf2)
			term.Mul(&g, &ej)
			lt2.Add(&lt2, &term)

			ql3.Add(&ql2, &dQL)
			qr3.Add(&qr2, &dQR)
			qm3.Add(&qm2, &dQM)
			qo3.Add(&qo2, &dQO)
			qc3.Add(&qc2, &dQC)
			qla3.Add(&qla2, &dQLA)
			qrb3.Add(&qrb2, &dQRB)
			qoc3.Add(&qoc2, &dQOC)
			qd3.Add(&qd2, &dQD)
			a3.Add(&a2, &dA)
			b3.Add(&b2, &dB)
			c3.Add(&c2, &dC)
			d3.Add(&d2, &dD)
			af3.Add(&af2, &dAF)
			bf3.Add(&bf2, &dBF)
			cf3.Add(&cf2, &dCF)
			g = gateVal(ql3, qr3, qm3, qo3, qc3, qla3, qrb3, qoc3, qd3, a3, b3, c3, d3, af3, bf3, cf3)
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
