/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/transcript"
)

func unmaskAt(masked e4.E4, padIdx int) Affine {
	var negOne e4.E4
	negOne.SetOne()
	negOne.Neg(&negOne)

	return Affine{C: masked, Terms: []AffineTerm{{Idx: padIdx, Coef: negOne}}}
}

// evalGruenDeg2Affine advances a Gruen-factored degree-2 sumcheck claim:
//
//	s(X) = eq(tau, X) * t(X)  where deg(t) <= 2, s(0) + s(1) == claim,
//	t(1) = a1, t(2) = a2.
//
// From (1 - tau)*t(0) + tau*t(1) = claim => t(0) = (claim - tau*a1) / (1 - tau).
// Returns the unscaled Gruen next claim t(alpha) via degree-2 Lagrange
// interpolation of (t(0), a1, a2) at X = alpha.
func evalGruenDeg2Affine(claim, a1, a2 Affine, tau, alpha e4.E4) Affine {
	one := e4.One()
	var oneMinusTau, invOneMinusTau e4.E4
	oneMinusTau.Sub(&one, &tau)
	invOneMinusTau.Inverse(&oneMinusTau)

	t0 := claim.sub(a1.scale(tau)).scale(invOneMinusTau)

	// Lagrange weights on {0, 1, 2} at X = alpha:
	two := e4.FromUint64(2)
	inv2 := fr.NewElement(2)
	inv2.Inverse(&inv2)
	var am1, am2, l0, l1, l2 e4.E4
	am1.Sub(&alpha, &one)
	am2.Sub(&alpha, &two)

	l0.Mul(&am1, &am2)
	l0.MulByBase(&l0, &inv2)

	l1.Mul(&alpha, &am2)
	l1.Neg(&l1)

	l2.Mul(&alpha, &am1)
	l2.MulByBase(&l2, &inv2)

	return t0.scale(l0).add(a1.scale(l1)).add(a2.scale(l2))
}

// evalGruenDeg3Affine advances a Gruen-factored degree-3 sumcheck claim:
//
//	s(X) = eq(tau, X) * t(X), deg(t) <= 3, t(1) = a1, t(2) = a2, t(3) = a3.
func evalGruenDeg3Affine(claim, a1, a2, a3 Affine, tau, alpha e4.E4) Affine {
	one := e4.One()
	var oneMinusTau, invOneMinusTau e4.E4
	oneMinusTau.Sub(&one, &tau)
	invOneMinusTau.Inverse(&oneMinusTau)

	t0 := claim.sub(a1.scale(tau)).scale(invOneMinusTau)

	// Lagrange weights on {0, 1, 2, 3} at X = alpha:
	two := e4.FromUint64(2)
	three := e4.FromUint64(3)
	inv2 := fr.NewElement(2)
	inv2.Inverse(&inv2)
	inv6 := fr.NewElement(6)
	inv6.Inverse(&inv6)

	var am1, am2, am3, l0, l1, l2, l3 e4.E4
	am1.Sub(&alpha, &one)
	am2.Sub(&alpha, &two)
	am3.Sub(&alpha, &three)

	// l0 = (a-1)(a-2)(a-3) / (-6)
	l0.Mul(&am1, &am2)
	l0.Mul(&l0, &am3)
	l0.MulByBase(&l0, &inv6)
	l0.Neg(&l0)

	// l1 = a(a-2)(a-3) / 2
	l1.Mul(&alpha, &am2)
	l1.Mul(&l1, &am3)
	l1.MulByBase(&l1, &inv2)

	// l2 = a(a-1)(a-3) / (-2)
	l2.Mul(&alpha, &am1)
	l2.Mul(&l2, &am3)
	l2.MulByBase(&l2, &inv2)
	l2.Neg(&l2)

	// l3 = a(a-1)(a-2) / 6
	l3.Mul(&alpha, &am1)
	l3.Mul(&l3, &am2)
	l3.MulByBase(&l3, &inv6)

	return t0.scale(l0).add(a1.scale(l1)).add(a2.scale(l2)).add(a3.scale(l3))
}

func evalPublicInput(public []fr.Element, r []e4.E4) e4.E4 {
	if len(public) == 0 {
		return e4.Zero()
	}
	one := e4.One()
	var acc, term e4.E4
	for i := range public {
		// eq(r, i) in LSB-first order: bit j of i corresponds to r[j].
		w := one
		var f e4.E4
		for j := range r {
			if (i>>uint(j))&1 == 1 {
				f = r[j]
			} else {
				f.Sub(&one, &r[j])
			}
			w.Mul(&w, &f)
		}
		term.MulByBase(&w, &public[i])
		acc.Add(&acc, &term)
	}

	return acc
}

func evalGatePoint(qL, qR, qM, qO, qC, a, b, c e4.E4) e4.E4 {
	var res, tmp e4.E4
	res.Mul(&qL, &a)
	tmp.Mul(&qR, &b)
	res.Add(&res, &tmp)
	tmp.Mul(&qM, &a)
	tmp.Mul(&tmp, &b)
	res.Add(&res, &tmp)
	tmp.Mul(&qO, &c)
	res.Add(&res, &tmp)
	res.Add(&res, &qC)

	return res
}

// evalIdentity returns the multilinear extension of id(b) = Σ_j 2^j * b_j at pt (LSB-first).
func evalIdentity(pt []e4.E4) e4.E4 {
	var res, term e4.E4
	pow2 := fr.One()
	for i := range pt {
		term.MulByBase(&pt[i], &pow2)
		res.Add(&res, &term)
		pow2.Double(&pow2)
	}

	return res
}

// appendColBits converts a row point r (len mu) + column col ∈ {0..3} into a
// column-last point [col_bit0, col_bit1, r[0], ..., r[mu-1]] (LSB-first, where
// pos = 4*row + col has col in bits 0..1 and row in bits 2..mu+1).
func appendColBits(r []e4.E4, col int) []e4.E4 {
	out := make([]e4.E4, len(r)+2)
	if col&1 != 0 {
		out[0].SetOne()
	}
	if (col>>1)&1 != 0 {
		out[1].SetOne()
	}
	copy(out[2:], r)

	return out
}

// colMajorToColLast rotates a column-major point [rowBits(0..mu-1), colBits(mu..mu+1)]
// into column-last order [colBits(0..1), rowBits(2..mu+1)].
func colMajorToColLast(pt []e4.E4, mu int) []e4.E4 {
	out := make([]e4.E4, mu+2)
	out[0] = pt[mu]
	out[1] = pt[mu+1]
	copy(out[2:], pt[:mu])

	return out
}

func drawEvalPoint(tr *transcript.Transcript, domainSize int) e4.E4 {
	for {
		z := tr.Challenge("cbip/z")
		inDomain := false
		for i := range domainSize {
			ii := e4.FromUint64(uint64(i))
			if z.Equal(&ii) {
				inDomain = true

				break
			}
		}
		if !inDomain {
			return z
		}
	}
}

// interpolateDomain interpolates vals[0..n-1] at X = 0..n-1 into monomial
// coefficients of degree <= n-1 using Lagrange interpolation (n <= ~50).
func interpolateDomain(vals []e4.E4) []e4.E4 {
	n := len(vals)
	out := make([]e4.E4, n)
	// Build Z(X) = Π_{j=0}^{n-1} (X - j)
	zPoly := []e4.E4{e4.One()}
	for j := range n {
		negJ := e4.FromUint64(uint64(j))
		negJ.Neg(&negJ)
		zPoly = polyMulLinear(zPoly, negJ)
	}
	for i := range n {
		if vals[i].IsZero() {
			continue
		}
		// denom = Π_{j != i} (i - j)
		denom := e4.One()
		ii := e4.FromUint64(uint64(i))
		var d e4.E4
		for j := range n {
			if i == j {
				continue
			}
			jj := e4.FromUint64(uint64(j))
			d.Sub(&ii, &jj)
			denom.Mul(&denom, &d)
		}
		var scale e4.E4
		scale.Div(&vals[i], &denom)
		// Divide Z(X) by (X - i) via synthetic division.
		basis := polyDivLinear(zPoly, ii)
		var term e4.E4
		for k := range n {
			term.Mul(&basis[k], &scale)
			out[k].Add(&out[k], &term)
		}
	}

	return out
}

func polyMulLinear(p []e4.E4, c e4.E4) []e4.E4 {
	// Multiply p(X) by (X + c).
	out := make([]e4.E4, len(p)+1)
	var term e4.E4
	for i := range p {
		out[i+1].Add(&out[i+1], &p[i])
		term.Mul(&p[i], &c)
		out[i].Add(&out[i], &term)
	}

	return out
}

func polyDivLinear(p []e4.E4, r e4.E4) []e4.E4 {
	// Exact synthetic division of p(X) by (X - r).
	n := len(p) - 1
	q := make([]e4.E4, n)
	rem := p[n]
	q[n-1] = rem
	var prod e4.E4
	for i := n - 2; i >= 0; i-- {
		prod.Mul(&rem, &r)
		rem.Add(&p[i+1], &prod)
		q[i] = rem
	}

	return q
}

func polyMul(a, b []e4.E4) []e4.E4 {
	out := make([]e4.E4, len(a)+len(b)-1)
	var prod e4.E4
	for i := range a {
		for j := range b {
			prod.Mul(&a[i], &b[j])
			out[i+j].Add(&out[i+j], &prod)
		}
	}

	return out
}

func polyDivByVanishing(p []e4.E4, m int) []e4.E4 {
	cur := append([]e4.E4(nil), p...)
	for i := range m {
		cur = polyDivLinear(cur, e4.FromUint64(uint64(i)))
	}

	return cur
}

func evalPoly(p []e4.E4, z e4.E4) e4.E4 {
	res := e4.Zero()
	for i := len(p) - 1; i >= 0; i-- {
		res.Mul(&res, &z)
		res.Add(&res, &p[i])
	}

	return res
}

func lagrangeWeights(z e4.E4, n int) []e4.E4 {
	// w[i] = Π_{j != i} (z - j) / (i - j)
	//      = (Π_j (z - j)) / ((z - i) * (-1)^{n-1-i} * i! * (n-1-i)!)
	// Computed in O(n) with base-field factorials and a single e4.BatchInvert.
	zz := e4.One()
	diffs := make([]e4.E4, n)
	for i := range n {
		ii := fr.NewElement(uint64(i))
		diffs[i].SubBase(&z, &ii)
		zz.Mul(&zz, &diffs[i])
	}
	fact := make([]fr.Element, n)
	fact[0].SetOne()
	for i := 1; i < n; i++ {
		f := fr.NewElement(uint64(i))
		fact[i].Mul(&fact[i-1], &f)
	}
	denoms := make([]e4.E4, n)
	var bDen fr.Element
	for i := range n {
		bDen.Mul(&fact[i], &fact[n-1-i])
		if (n-1-i)&1 == 1 {
			bDen.Neg(&bDen)
		}
		denoms[i].MulByBase(&diffs[i], &bDen)
	}
	invDenoms := e4.BatchInvert(denoms)
	out := make([]e4.E4, n)
	for i := range n {
		out[i].Mul(&zz, &invDenoms[i])
	}

	return out
}
