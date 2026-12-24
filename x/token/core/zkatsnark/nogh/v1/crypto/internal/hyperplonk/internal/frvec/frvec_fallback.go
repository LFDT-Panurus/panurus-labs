/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package frvec

//lint:file-ignore U1000 pure-Go reference kernels used on non-arm64, purego builds, and differential tests

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
)

// Pure-Go reference implementations shared by generic builds, amd64 fallback
// (for CPUs without ADX/BMI2 or kernels not yet ported to amd64 asm), and
// differential tests.

func foldRangeGeneric(lo, hi []fr.Element, r fr.Element) {
	var x fr.Element
	for i := range lo {
		x.Sub(&hi[i], &lo[i])
		x.Mul(&x, &r)
		lo[i].Add(&lo[i], &x)
	}
}

func foldPublicRangeGeneric(lo, hi []fr.Element, r fr.Element) {
	var x fr.Element
	for i := range lo {
		if hi[i] == lo[i] {
			continue
		}
		x.Sub(&hi[i], &lo[i])
		x.Mul(&x, &r)
		lo[i].Add(&lo[i], &x)
	}
}

func eqGeneric(eq []fr.Element, pt []fr.Element) {
	ml := polynomial.MultiLin(eq)
	ml.Eq(pt)
}

func addEqLastLevelGeneric(dst, sub []fr.Element, last *fr.Element) {
	var tmp, diff fr.Element
	for i := range sub {
		tmp.Mul(&sub[i], last)
		diff.Sub(&sub[i], &tmp)
		dst[2*i].Add(&dst[2*i], &diff)
		dst[2*i+1].Add(&dst[2*i+1], &tmp)
	}
}

func productEvalRange0Generic(f, w []fr.Element, start, end, half int, local []fr.Element) {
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

func productEval12Generic(fLo, fHi, wLo, wHi []fr.Element) (s1, s2 fr.Element) {
	var f2, w2, p fr.Element
	for i := range fLo {
		p.Mul(&fHi[i], &wHi[i])
		s1.Add(&s1, &p)
		f2.Double(&fHi[i]).Sub(&f2, &fLo[i])
		w2.Double(&wHi[i]).Sub(&w2, &wLo[i])
		p.Mul(&f2, &w2)
		s2.Add(&s2, &p)
	}

	return s1, s2
}

func layerGruenEvalRangeGeneric(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	var dL1, dR1, dL2, dR2, a, c fr.Element
	for b := start; b < end; b++ {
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

func layerGruenEval12RangeGeneric(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sum2 fr.Element) {
	var l12, r12, l22, r22, a, c fr.Element
	for b := start; b < end; b++ {
		bh := b + half
		eq := &eqRem[b]

		a.Mul(&tL1[bh], &tR1[bh])
		c.Mul(&tL2[bh], &tR2[bh])
		a.Add(&a, &c).Mul(&a, eq)
		sum1.Add(&sum1, &a)

		l12.Double(&tL1[bh]).Sub(&l12, &tL1[b])
		r12.Double(&tR1[bh]).Sub(&r12, &tR1[b])
		l22.Double(&tL2[bh]).Sub(&l22, &tL2[b])
		r22.Double(&tR2[bh]).Sub(&r22, &tR2[b])
		a.Mul(&l12, &r12)
		c.Mul(&l22, &r22)
		a.Add(&a, &c).Mul(&a, eq)
		sum2.Add(&sum2, &a)
	}

	return sum1, sum2
}

func logUpLayerGruenEvalRangeGeneric(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	var dpL, dpR, dqL, dqR, t1, t2 fr.Element
	for b := start; b < end; b++ {
		bh := b + half
		eq := &eqRem[b]

		// X = 1: (pL[bh] + lambda*qL[bh])*qR[bh] + pR[bh]*qL[bh]
		t1.Mul(&lambda, &qL[bh]).Add(&t1, &pL[bh]).Mul(&t1, &qR[bh])
		t2.Mul(&pR[bh], &qL[bh])
		t1.Add(&t1, &t2).Mul(&t1, eq)
		sum1.Add(&sum1, &t1)

		// X = ∞: (dpL + lambda*dqL)*dqR + dpR*dqL
		dpL.Sub(&pL[bh], &pL[b])
		dpR.Sub(&pR[bh], &pR[b])
		dqL.Sub(&qL[bh], &qL[b])
		dqR.Sub(&qR[bh], &qR[b])
		t1.Mul(&lambda, &dqL).Add(&t1, &dpL).Mul(&t1, &dqR)
		t2.Mul(&dpR, &dqL)
		t1.Add(&t1, &t2).Mul(&t1, eq)
		sumInf.Add(&sumInf, &t1)
	}

	return sum1, sumInf
}

func gateGruenEvalRangeGeneric(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, start, end, half int) (sum1, sum2, sumInf fr.Element) {
	var dQL, dQR, dQM, dQO, dQCPi, dA, dB, dC fr.Element
	var vQL2, vQR2, vQM2, vQO2, vQCPi2, vA2, vB2, vC2 fr.Element
	var res, tmp fr.Element
	for b := start; b < end; b++ {
		bh := b + half
		eq := &eqRem[b]

		// X = 1
		res.Mul(&tQM[bh], &tB[bh]).Add(&res, &tQL[bh]).Mul(&res, &tA[bh])
		tmp.Mul(&tQR[bh], &tB[bh])
		res.Add(&res, &tmp)
		tmp.Mul(&tQO[bh], &tC[bh])
		res.Add(&res, &tmp).Add(&res, &tQCPi[bh]).Mul(&res, eq)
		sum1.Add(&sum1, &res)

		// diffs
		dQL.Sub(&tQL[bh], &tQL[b])
		dQR.Sub(&tQR[bh], &tQR[b])
		dQM.Sub(&tQM[bh], &tQM[b])
		dQO.Sub(&tQO[bh], &tQO[b])
		dQCPi.Sub(&tQCPi[bh], &tQCPi[b])
		dA.Sub(&tA[bh], &tA[b])
		dB.Sub(&tB[bh], &tB[b])
		dC.Sub(&tC[bh], &tC[b])

		// X = 2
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

		// X = ∞ (leading X³ coeff is solely dQM * dA * dB)
		res.Mul(&dQM, &dA).Mul(&res, &dB).Mul(&res, eq)
		sumInf.Add(&sumInf, &res)
	}

	return sum1, sum2, sumInf
}

func innerProdGeneric(a, b []fr.Element) fr.Element {
	var acc, t fr.Element
	for i := range a {
		t.Mul(&a[i], &b[i])
		acc.Add(&acc, &t)
	}

	return acc
}

func innerProdStrided4Generic(t, eq []fr.Element, col int) fr.Element {
	var acc, x fr.Element
	for i := range eq {
		x.Mul(&t[4*i+col], &eq[i])
		acc.Add(&acc, &x)
	}

	return acc
}

func addScaledStrided4Generic(w, eq []fr.Element, scalar *fr.Element, col int) {
	var x fr.Element
	for i := range eq {
		x.Mul(&eq[i], scalar)
		w[4*i+col].Add(&w[4*i+col], &x)
	}
}

func mulPairsGeneric(dst, src []fr.Element) {
	for i := range dst {
		dst[i].Mul(&src[2*i], &src[2*i+1])
	}
}

func mulByConstGeneric(a []fr.Element, c *fr.Element) {
	for i := range a {
		a[i].Mul(&a[i], c)
	}
}

func halvesScaledGeneric(l, r, v []fr.Element, scale *fr.Element) {
	for i := range l {
		l[i].Mul(&v[2*i], scale)
		r[i] = v[2*i+1]
	}
}

func deinterleaveGeneric(l, r, v []fr.Element) {
	for i := range l {
		l[i], r[i] = v[2*i], v[2*i+1]
	}
}

func addScaledGeneric(dst, src []fr.Element, scale *fr.Element) {
	var t fr.Element
	for i := range dst {
		t.Mul(&src[i], scale)
		dst[i].Add(&dst[i], &t)
	}
}

func eqLevelSplitGeneric(dst, prev []fr.Element, pt *fr.Element) {
	m := len(prev)
	var t fr.Element
	for x := range m {
		t.Mul(&prev[x], pt)
		dst[x].Sub(&prev[x], &t)
		dst[x+m] = t
	}
}

func wiringLeavesGeneric(num, den, w, sigma []fr.Element, beta, gamma, startID *fr.Element) {
	var bw, one fr.Element
	one.SetOne()
	id := *startID
	for i := range num {
		bw.Mul(beta, &w[i]).Add(&bw, gamma)
		num[i].Add(&bw, &id)
		den[i].Add(&bw, &sigma[i])
		id.Add(&id, &one)
	}
}

func logUpCombineLayerGeneric(curP, curQ, nextP, nextQ []fr.Element) {
	var a, b fr.Element
	for x := range curP {
		pL, pR := &nextP[2*x], &nextP[2*x+1]
		qL, qR := &nextQ[2*x], &nextQ[2*x+1]
		a.Mul(pL, qR)
		b.Mul(pR, qL)
		curP[x].Add(&a, &b)
		curQ[x].Mul(qL, qR)
	}
}

func logUpBuildLeavesGeneric(dstQ, id, col1, col2 []fr.Element, beta, gamma *fr.Element) {
	var tmp fr.Element
	for i := range dstQ {
		tmp.Mul(beta, &col2[i]).Add(&tmp, &col1[i]).Mul(&tmp, beta).Add(&tmp, &id[i]).Add(&tmp, gamma)
		dstQ[i] = tmp
	}
}
