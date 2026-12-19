/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package frvec

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

// LogUpLayerGruenEval computes sum1 and sumInf for the LogUp-GKR layer Gruen
// sumcheck inner loop over b in [0, half).
//
// For each row b with bh = b + half, it evaluates the inner degree-2 polynomial
//
//	g(X) = pL(X)*qR(X) + pR(X)*qL(X) + lambda*qL(X)*qR(X)
//
// at X = 1 and X = ∞ (leading X² coefficient), weighted by eqRem[b].
func LogUpLayerGruenEval(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, half int) (sum1, sumInf fr.Element) {
	return LogUpLayerGruenEvalRange(pL, pR, qL, qR, eqRem, lambda, 0, half, half)
}

// LogUpLayerGruenEvalWithSum0 computes sum0, sum1, and sumInf for the LogUp-GKR
// layer Gruen sumcheck inner loop over b in [0, half). This handles the
// degenerate 1 - z_j = 0 edge case where h(0) cannot be recovered from
// (claim - z_j*h(1)) / (1 - z_j).
func LogUpLayerGruenEvalWithSum0(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, half int) (sum0, sum1, sumInf fr.Element) {
	return LogUpLayerGruenEvalWithSum0Range(pL, pR, qL, qR, eqRem, lambda, 0, half, half)
}

// LogUpLayerGruenEvalWithSum0Range computes sum0, sum1, and sumInf for the
// LogUp-GKR layer Gruen sumcheck inner loop over b in [start, end) with stride
// half.
func LogUpLayerGruenEvalWithSum0Range(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, start, end, half int) (sum0, sum1, sumInf fr.Element) {
	if start >= end {
		return sum0, sum1, sumInf
	}
	if start < 0 || half < 0 {
		panic("frvec: negative index in LogUpLayerGruenEvalWithSum0Range")
	}
	_ = pL[end-1+half]
	_ = pR[end-1+half]
	_ = qL[end-1+half]
	_ = qR[end-1+half]
	_ = eqRem[end-1]

	var dpL, dpR, dqL, dqR, t1, t2 fr.Element
	for b := start; b < end; b++ {
		bh := b + half
		eq := &eqRem[b]

		// X = 0: (pL[b] + lambda*qL[b])*qR[b] + pR[b]*qL[b]
		t1.Mul(&lambda, &qL[b]).Add(&t1, &pL[b]).Mul(&t1, &qR[b])
		t2.Mul(&pR[b], &qL[b])
		t1.Add(&t1, &t2).Mul(&t1, eq)
		sum0.Add(&sum0, &t1)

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

	return sum0, sum1, sumInf
}
