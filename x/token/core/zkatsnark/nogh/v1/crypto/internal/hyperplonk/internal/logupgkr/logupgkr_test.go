/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package logupgkr

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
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

func randNonZeroElems(t *testing.T, n int) []fr.Element {
	t.Helper()
	out := make([]fr.Element, n)
	for i := range out {
		for out[i].IsZero() {
			_, err := out[i].SetRandom()
			require.NoError(t, err)
		}
	}

	return out
}

func directRationalSum(pLeaves, qLeaves []fr.Element) fr.Element {
	var sum, inv, term fr.Element
	for i := range pLeaves {
		inv.Inverse(&qLeaves[i])
		term.Mul(&pLeaves[i], &inv)
		sum.Add(&sum, &term)
	}

	return sum
}

func TestTreeRationalSum(t *testing.T) {
	for _, k := range []int{0, 1, 2, 8, 14} {
		n := 1 << k
		pLeaves := randElems(t, n)
		qLeaves := randNonZeroElems(t, n)

		// Include zero numerators and duplicate entries when n >= 4.
		if n >= 4 {
			pLeaves[0].SetZero()
			pLeaves[n-1].SetZero()
			pLeaves[2] = pLeaves[1]
			qLeaves[2] = qLeaves[1]
		}

		tree := Build(pLeaves, qLeaves)
		require.Len(t, tree.P, k+1, "k=%d", k)
		require.Len(t, tree.Q, k+1, "k=%d", k)
		for i := range k + 1 {
			require.Len(t, tree.P[i], 1<<i, "k=%d layer=%d", k, i)
			require.Len(t, tree.Q[i], 1<<i, "k=%d layer=%d", k, i)
		}

		// Verify P_0[0] / Q_0[0] == Σ_i P_k[i] / Q_k[i].
		var rootInv, gotRatio fr.Element
		require.False(t, tree.Q[0][0].IsZero(), "k=%d", k)
		rootInv.Inverse(&tree.Q[0][0])
		gotRatio.Mul(&tree.P[0][0], &rootInv)
		wantRatio := directRationalSum(pLeaves, qLeaves)
		assert.Equal(t, wantRatio, gotRatio, "rational sum mismatch at k=%d", k)

		// Verify BuildInto with exact SlabLen(n) and with 2*n slab matches Build.
		exactSlab := make([]fr.Element, SlabLen(n))
		treeExact := BuildInto(pLeaves, qLeaves, exactSlab)
		for i := range k + 1 {
			assert.Equal(t, tree.P[i], treeExact.P[i], "BuildInto exact slab P mismatch k=%d layer=%d", k, i)
			assert.Equal(t, tree.Q[i], treeExact.Q[i], "BuildInto exact slab Q mismatch k=%d layer=%d", k, i)
		}

		largeSlab := make([]fr.Element, 2*n)
		treeLarge := BuildInto(pLeaves, qLeaves, largeSlab)
		for i := range k + 1 {
			assert.Equal(t, tree.P[i], treeLarge.P[i], "BuildInto large slab P mismatch k=%d layer=%d", k, i)
			assert.Equal(t, tree.Q[i], treeLarge.Q[i], "BuildInto large slab Q mismatch k=%d layer=%d", k, i)
		}
	}
}

func TestLookupSoundness(t *testing.T) {
	// Table of 16 entries across 2 table IDs; 16384 queries to also exercise par.Range in BuildLeavesQuery.
	const (
		tableSize = 16
		querySize = 1 << 14
	)

	tID := make([]fr.Element, tableSize)
	tKey := make([]fr.Element, tableSize)
	tVal := make([]fr.Element, tableSize)
	for j := range tableSize {
		tID[j].SetUint64(uint64(j/8) + 1)
		tKey[j].SetUint64(uint64(j % 8))
		tVal[j].SetUint64(uint64((j*7 + 3) % 100))
	}

	qLuSel := make([]fr.Element, querySize)
	qLuTID := make([]fr.Element, querySize)
	a := make([]fr.Element, querySize)
	b := make([]fr.Element, querySize)
	mult := make([]fr.Element, tableSize)
	var one fr.Element
	one.SetOne()

	for i := range querySize {
		if i%3 == 0 {
			// Unselected row: qLuSel = 0, arbitrary a, b, qLuTID.
			qLuSel[i].SetZero()
			qLuTID[i].SetUint64(999)
			a[i].SetUint64(uint64(i + 12345))
			b[i].SetUint64(uint64(i + 67890))

			continue
		}
		// Selected row: lookup an entry from the first 12 table rows (leaving 4 unused).
		idx := i % 12
		qLuSel[i] = one
		qLuTID[i] = tID[idx]
		a[i] = tKey[idx]
		b[i] = tVal[idx]
		mult[idx].Add(&mult[idx], &one)
	}

	challenges := randElems(t, 2)
	beta, gamma := challenges[0], challenges[1]

	checkCrossProd := func(sel, qtid, qa, qb, m []fr.Element) bool {
		qP := make([]fr.Element, querySize)
		qQ := make([]fr.Element, querySize)
		tP := make([]fr.Element, tableSize)
		tQ := make([]fr.Element, tableSize)

		BuildLeavesQuery(qP, qQ, sel, qtid, qa, qb, beta, gamma)
		BuildLeavesTable(tP, tQ, m, tID, tKey, tVal, beta, gamma)

		qTree := Build(qP, qQ)
		tTree := Build(tP, tQ)

		var lhs, rhs fr.Element
		lhs.Mul(&qTree.P[0][0], &tTree.Q[0][0])
		rhs.Mul(&tTree.P[0][0], &qTree.Q[0][0])

		return lhs.Equal(&rhs)
	}

	// Valid lookup must satisfy P_Q0 * Q_T0 == P_T0 * Q_Q0.
	require.True(t, checkCrossProd(qLuSel, qLuTID, a, b, mult), "valid lookup must satisfy root fraction identity")

	// 1. Out-of-table value on a selected row (i = 1 is selected).
	badB := append([]fr.Element(nil), b...)
	badB[1].Add(&badB[1], &one)
	require.False(t, checkCrossProd(qLuSel, qLuTID, a, badB, mult), "out-of-table value must fail root fraction identity")

	// 2. Wrong table ID on a selected row.
	badTID := append([]fr.Element(nil), qLuTID...)
	badTID[1].Add(&badTID[1], &one)
	require.False(t, checkCrossProd(qLuSel, badTID, a, b, mult), "wrong table ID must fail root fraction identity")

	// 3. Wrong multiplicity (off by 1 on an entry).
	badMult := append([]fr.Element(nil), mult...)
	badMult[0].Add(&badMult[0], &one)
	require.False(t, checkCrossProd(qLuSel, qLuTID, a, b, badMult), "wrong multiplicity must fail root fraction identity")
}

func TestHalvesCombineFoldClaim(t *testing.T) {
	// Test both small and large (parallel) Halves / HalvesInto.
	for _, n := range []int{8, 1 << 15} {
		pLayer := randElems(t, n)
		qLayer := randElems(t, n)

		pL, pR, qL, qR := Halves(pLayer, qLayer)
		half := n / 2
		require.Len(t, pL, half)
		require.Len(t, pR, half)
		require.Len(t, qL, half)
		require.Len(t, qR, half)

		dst := make([]fr.Element, 2*n)
		pL2, pR2, qL2, qR2 := HalvesInto(pLayer, qLayer, dst)
		assert.Equal(t, pL, pL2)
		assert.Equal(t, pR, pR2)
		assert.Equal(t, qL, qL2)
		assert.Equal(t, qR, qR2)

		for x := range half {
			if !pL[x].Equal(&pLayer[2*x]) || !pR[x].Equal(&pLayer[2*x+1]) ||
				!qL[x].Equal(&qLayer[2*x]) || !qR[x].Equal(&qLayer[2*x+1]) {
				t.Fatalf("Halves mismatch at n=%d x=%d", n, x)
			}
		}
	}

	// Test Combine and FoldClaim at random and boundary t.
	vals := randElems(t, 6)
	p0, q0, p1, q1, tRand, lambda := vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]
	var zero, one fr.Element
	one.SetOne()

	for _, tv := range []fr.Element{zero, one, tRand} {
		p, q := Combine(p0, q0, p1, q1, tv)
		var oneMinusT, wantP, wantQ, tmp fr.Element
		oneMinusT.Sub(&one, &tv)
		wantP.Mul(&oneMinusT, &p0)
		tmp.Mul(&tv, &p1)
		wantP.Add(&wantP, &tmp)
		wantQ.Mul(&oneMinusT, &q0)
		tmp.Mul(&tv, &q1)
		wantQ.Add(&wantQ, &tmp)

		assert.Equal(t, wantP, p)
		assert.Equal(t, wantQ, q)

		var wantFold fr.Element
		wantFold.Mul(&lambda, &wantQ).Add(&wantFold, &wantP)
		assert.Equal(t, wantFold, FoldClaim(p0, q0, p1, q1, tv, lambda))
	}
}

func buildEqSuffixesForTest(z []fr.Element) [][]fr.Element {
	k := len(z)
	suffixes := make([][]fr.Element, k)
	for j := range k {
		rem := z[j+1:]
		eq := make(polynomial.MultiLin, 1<<len(rem))
		eq[0].SetOne()
		if len(rem) > 0 {
			eq.Eq(rem)
		}
		suffixes[j] = eq
	}

	return suffixes
}

func evalMLE(table []fr.Element, pt []fr.Element) fr.Element {
	if len(pt) == 0 {
		return table[0]
	}
	ml := polynomial.MultiLin(append([]fr.Element(nil), table...))

	return ml.Evaluate(pt, nil)
}

func runLayerGruenCheck(t *testing.T, depth int, forceZOne bool) {
	t.Helper()
	n := 1 << depth
	pLeaves := randElems(t, n)
	qLeaves := randNonZeroElems(t, n)
	tree := Build(pLeaves, qLeaves)

	var one fr.Element
	one.SetOne()

	var z []fr.Element
	claimP := tree.P[0][0]
	claimQ := tree.Q[0][0]

	for i := range depth {
		lambda := randElems(t, 1)[0]
		var claim fr.Element
		claim.Mul(&lambda, &claimQ).Add(&claim, &claimP)

		// Sanity check that claimP == P_i(z) and claimQ == Q_i(z).
		require.Equal(t, evalMLE(tree.P[i], z), claimP, "layer %d claimP", i)
		require.Equal(t, evalMLE(tree.Q[i], z), claimQ, "layer %d claimQ", i)

		pL, pR, qL, qR := Halves(tree.P[i+1], tree.Q[i+1])
		suffixes := buildEqSuffixesForTest(z)

		var eqScale fr.Element
		eqScale.SetOne()
		r := make([]fr.Element, i)

		for j := range i {
			half := len(pL) / 2
			eqRem := suffixes[j]
			zj := z[j]
			var oneMinusZ fr.Element
			oneMinusZ.Sub(&one, &zj)
			needSum0 := oneMinusZ.IsZero()

			var sum0, sum1, sumInf fr.Element
			if needSum0 {
				sum0, sum1, sumInf = frvec.LogUpLayerGruenEvalWithSum0(pL, pR, qL, qR, eqRem, lambda, half)
			} else {
				sum1, sumInf = frvec.LogUpLayerGruenEval(pL, pR, qL, qR, eqRem, lambda, half)
			}

			var h0, h1, hInf, s0, s1 fr.Element
			h1.Mul(&eqScale, &sum1)
			hInf.Mul(&eqScale, &sumInf)
			s1.Mul(&zj, &h1)

			if needSum0 {
				h0.Mul(&eqScale, &sum0)
				s0.Mul(&oneMinusZ, &h0) // 0
			} else {
				s0.Sub(&claim, &s1)
				var inv fr.Element
				inv.Inverse(&oneMinusZ)
				h0.Mul(&s0, &inv)
			}

			// Verify s(0) + s(1) == claim.
			var sumCheck fr.Element
			sumCheck.Add(&s0, &s1)
			require.Equal(t, claim, sumCheck, "layer %d round %d: s(0)+s(1) != claim", i, j)

			// Also verify h(0), h(1) against LogUpLayerGruenEvalWithSum0 directly.
			direct0, direct1, directInf := frvec.LogUpLayerGruenEvalWithSum0(pL, pR, qL, qR, eqRem, lambda, half)
			var wantH0, wantH1, wantHInf fr.Element
			wantH0.Mul(&eqScale, &direct0)
			wantH1.Mul(&eqScale, &direct1)
			wantHInf.Mul(&eqScale, &directInf)
			require.Equal(t, wantH0, h0, "layer %d round %d: h0 mismatch", i, j)
			require.Equal(t, wantH1, h1, "layer %d round %d: h1 mismatch", i, j)
			require.Equal(t, wantHInf, hInf, "layer %d round %d: hInf mismatch", i, j)

			// Choose random r_j (or 1 on degenerate test) and advance.
			rj := randElems(t, 1)[0]
			if forceZOne && j == 0 {
				rj.SetOne()
			}
			r[j] = rj

			var twoZMinus1, eqR, c1, hr fr.Element
			twoZMinus1.Double(&zj).Sub(&twoZMinus1, &one)
			eqR.Mul(&twoZMinus1, &rj).Add(&eqR, &oneMinusZ)
			c1.Sub(&h1, &h0).Sub(&c1, &hInf)
			hr.Mul(&hInf, &rj).Add(&hr, &c1).Mul(&hr, &rj).Add(&hr, &h0)
			claim.Mul(&eqR, &hr)
			eqScale.Mul(&eqScale, &eqR)

			pL = frvec.Fold(polynomial.MultiLin(pL), rj)
			pR = frvec.Fold(polynomial.MultiLin(pR), rj)
			qL = frvec.Fold(polynomial.MultiLin(qL), rj)
			qR = frvec.Fold(polynomial.MultiLin(qR), rj)
		}

		// Final check at the end of layer i sumcheck:
		// claim == eq(z, r) * (pL[0]*qR[0] + pR[0]*qL[0] + lambda*qL[0]*qR[0]).
		var eqZR fr.Element
		eqZR.SetOne()
		if i > 0 {
			eqZR = polynomial.EvalEq(z, r)
		}
		var gFinal, term fr.Element
		gFinal.Mul(&lambda, &qL[0]).Add(&gFinal, &pL[0]).Mul(&gFinal, &qR[0])
		term.Mul(&pR[0], &qL[0])
		gFinal.Add(&gFinal, &term).Mul(&gFinal, &eqZR)
		require.Equal(t, gFinal, claim, "layer %d final sumcheck check failed", i)

		// Fold to next layer with challenge t.
		tChall := randElems(t, 1)[0]
		if forceZOne {
			tChall.SetOne()
		}
		claimP, claimQ = Combine(pL[0], qL[0], pR[0], qR[0], tChall)
		z = append(r, tChall)

		// Verify FoldClaim matches claimP + lambdaNext*claimQ.
		lambdaNext := randElems(t, 1)[0]
		var wantNext fr.Element
		wantNext.Mul(&lambdaNext, &claimQ).Add(&wantNext, &claimP)
		require.Equal(t, wantNext, FoldClaim(pL[0], qL[0], pR[0], qR[0], tChall, lambdaNext))
	}

	// Final leaf-level claims must match the MLEs of the input leaves at z.
	require.Equal(t, evalMLE(pLeaves, z), claimP)
	require.Equal(t, evalMLE(qLeaves, z), claimQ)
}

func TestLayerGruenSumcheckRelation(t *testing.T) {
	t.Run("depth1", func(t *testing.T) { runLayerGruenCheck(t, 1, false) })
	t.Run("depth5", func(t *testing.T) { runLayerGruenCheck(t, 5, false) })
	t.Run("degenerate_z_eq_1", func(t *testing.T) { runLayerGruenCheck(t, 4, true) })
}
