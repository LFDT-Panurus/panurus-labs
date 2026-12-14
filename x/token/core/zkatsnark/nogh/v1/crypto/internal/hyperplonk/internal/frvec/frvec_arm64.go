//go:build arm64 && !purego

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

// BN254 scalar field modulus q, referenced by frvec_arm64.s.
//
//nolint:unused // referenced from frvec_arm64.s
//lint:ignore U1000 referenced from frvec_arm64.s
var frModulus = fr.Element{
	0x43e1f593f0000001,
	0x2833e84879b97091,
	0xb85045b68181585d,
	0x30644e72e131a029,
}

//go:noescape
func foldAsm(lo, hi, r *fr.Element, n int)

//go:noescape
func eqLevelAsm(eq, pt *fr.Element, prevLen int)

//go:noescape
func addEqLastLevelAsm(dst, sub, last *fr.Element, half int)

//go:noescape
func productEvalRange0Asm(fLo, fHi, wLo, wHi *fr.Element, n int, out *fr.Element)

//go:noescape
func layerGruenEvalAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)

//go:noescape
func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)

//go:noescape
func innerProdStrided4Asm(t, eq *fr.Element, n int, out *fr.Element)

//go:noescape
func addScaledStrided4Asm(w, eq, scalar *fr.Element, n int)

//go:noescape
func mulPairsAsm(dst, src *fr.Element, n int)

//go:noescape
func mulByConstAsm(a, c *fr.Element, n int)

//go:noescape
func halvesScaledAsm(l, r, v, scale *fr.Element, n int)

// Fold fixes the first variable of t to r in place, returning the folded slice
// of half length.
func Fold(t polynomial.MultiLin, r fr.Element) polynomial.MultiLin {
	mid := len(t) / 2
	if mid > 0 {
		foldAsm(&t[0], &t[mid], &r, mid)
	}

	return t[:mid]
}

// FoldRange computes lo[i] = lo[i] + r*(hi[i] - lo[i]) for 0 <= i < len(lo).
func FoldRange(lo, hi []fr.Element, r fr.Element) {
	if len(lo) > 0 {
		_ = hi[len(lo)-1]
		foldAsm(&lo[0], &hi[0], &r, len(lo))
	}
}

// Eq expands eq[0] (initially holding the scalar coefficient) into the full
// table b -> eq[0] * eq(pt, b) of length 1<<len(pt).
func Eq(eq []fr.Element, pt []fr.Element) {
	if len(pt) == 0 {
		return
	}
	if len(pt) >= 63 {
		panic("frvec: Eq point length overflow")
	}
	_ = eq[(1<<len(pt))-1]
	prevLen := 1
	for i := range pt {
		eqLevelAsm(&eq[0], &pt[i], prevLen)
		prevLen <<= 1
	}
}

// AddEqLastLevel fuses the final level of Eq directly into dst:
//
//	t = sub[i] * (*last)
//	dst[2*i]   += sub[i] - t
//	dst[2*i+1] += t
func AddEqLastLevel(dst, sub []fr.Element, last *fr.Element) {
	if len(sub) > 0 {
		_ = dst[2*len(sub)-1]
		addEqLastLevelAsm(&dst[0], &sub[0], last, len(sub))
	}
}

// ProductEvalRange0 accumulates s(0), s(1), s(2) for the degree-2 product gate
// f(b)*w(b) over b in [start, end) into local[0..2].
func ProductEvalRange0(f, w []fr.Element, start, end, half int, local []fr.Element) {
	n := end - start
	if n > 0 {
		if start < 0 || half < 0 {
			panic("frvec: negative index in ProductEvalRange0")
		}
		_ = f[end-1+half]
		_ = w[end-1+half]
		_ = local[2]
		productEvalRange0Asm(&f[start], &f[start+half], &w[start], &w[start+half], n, &local[0])
	}
}

// LayerGruenEval computes sum1 and sumInf for the grandprod layer Gruen
// sumcheck inner loop over b in [0, half).
func LayerGruenEval(tL1, tR1, tL2, tR2, eqRem []fr.Element, half int) (sum1, sumInf fr.Element) {
	if half > 0 {
		_ = tL1[2*half-1]
		_ = tR1[2*half-1]
		_ = tL2[2*half-1]
		_ = tR2[2*half-1]
		_ = eqRem[half-1]
		layerGruenEvalAsm(
			&tL1[0], &tL1[half],
			&tR1[0], &tR1[half],
			&tL2[0], &tL2[half],
			&tR2[0], &tR2[half],
			&eqRem[0], half, &sum1, &sumInf,
		)
	}

	return sum1, sumInf
}

// InnerProd returns Σ_i a[i] * b[i] mod q.
func InnerProd(a, b []fr.Element) fr.Element {
	var out fr.Element
	if len(a) > 0 {
		_ = b[len(a)-1]
		innerProdAsm(&a[0], &b[0], len(a), &out)
	}

	return out
}

// InnerProdStrided4 returns Σ_i t[4*i+col] * eq[i] mod q.
func InnerProdStrided4(t, eq []fr.Element, col int) fr.Element {
	var out fr.Element
	if len(eq) > 0 {
		_ = t[4*(len(eq)-1)+col]
		innerProdStrided4Asm(&t[col], &eq[0], len(eq), &out)
	}

	return out
}

// AddScaledStrided4 computes w[4*i+col] += (*scalar) * eq[i] for 0 <= i < len(eq).
func AddScaledStrided4(w, eq []fr.Element, scalar *fr.Element, col int) {
	if len(eq) > 0 {
		_ = w[4*(len(eq)-1)+col]
		addScaledStrided4Asm(&w[col], &eq[0], scalar, len(eq))
	}
}

// MulPairs computes dst[i] = src[2*i] * src[2*i+1] for 0 <= i < len(dst).
func MulPairs(dst, src []fr.Element) {
	if len(dst) > 0 {
		_ = src[2*len(dst)-1]
		mulPairsAsm(&dst[0], &src[0], len(dst))
	}
}

// MulByConst computes a[i] *= (*c) mod q in place.
func MulByConst(a []fr.Element, c *fr.Element) {
	if len(a) > 0 {
		mulByConstAsm(&a[0], c, len(a))
	}
}

// HalvesScaled splits v into l[i] = v[2*i] * (*scale) and r[i] = v[2*i+1].
func HalvesScaled(l, r, v []fr.Element, scale *fr.Element) {
	if len(l) > 0 {
		_ = r[len(l)-1]
		_ = v[2*len(l)-1]
		halvesScaledAsm(&l[0], &r[0], &v[0], scale, len(l))
	}
}
