/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/gvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/transcript"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// LookupLayer holds the CBIP-masked sumcheck messages and leaf halves for one
// layer of a Native LogUp-GKR binary fraction-addition tree.
type LookupLayer struct {
	Rounds         [][2]e4.E4
	PL, QL, PR, QR e4.E4
}

// LookupProof holds the Native LogUp-GKR transcript attached to a PIOP Proof
// when LookupTableVars > 0.
type LookupProof struct {
	PQRoot, QQRoot e4.E4
	PTRoot, QTRoot e4.E4
	QueryLayers    []LookupLayer // len = kQ
	TableLayers    []LookupLayer // len = kT
	// Leaf evaluations revealed in clear and bound by WHIR claims:
	// QueryEvals = [QTbl, QActive, QKey, QVal] at qQ
	// TableEvals = [LTbl, LKey, LVal, Mult] at qT
	QueryEvals [4]e4.E4
	TableEvals [4]e4.E4
}

func buildLogUpTree(pLeaves, qLeaves []e4.E4, depth int) (pTree, qTree [][]e4.E4) {
	pTree = make([][]e4.E4, depth+1)
	qTree = make([][]e4.E4, depth+1)
	pTree[depth] = pLeaves
	qTree[depth] = qLeaves
	for lvl := depth - 1; lvl >= 0; lvl-- {
		sz := 1 << lvl
		pCur := whir.GetE4Slab(lvl)
		qCur := whir.GetE4Slab(lvl)
		pNext := pTree[lvl+1]
		qNext := qTree[lvl+1]
		if sz >= 1024 && par.Workers() > 1 {
			par.Range(sz, max(256, sz/par.Workers()), func(s, e int) {
				var a, b e4.E4
				for i := s; i < e; i++ {
					a.Mul(&pNext[2*i], &qNext[2*i+1])
					b.Mul(&pNext[2*i+1], &qNext[2*i])
					pCur[i].Add(&a, &b)
					qCur[i].Mul(&qNext[2*i], &qNext[2*i+1])
				}
			})
		} else {
			var a, b e4.E4
			for i := range sz {
				a.Mul(&pNext[2*i], &qNext[2*i+1])
				b.Mul(&pNext[2*i+1], &qNext[2*i])
				pCur[i].Add(&a, &b)
				qCur[i].Mul(&qNext[2*i], &qNext[2*i+1])
			}
		}
		pTree[lvl] = pCur
		qTree[lvl] = qCur
	}

	return pTree, qTree
}

func releaseLogUpTree(pTree, qTree [][]e4.E4) {
	// Levels 0..depth-1 were allocated via whir.GetE4Slab.
	for lvl := 0; lvl+1 < len(pTree); lvl++ {
		whir.PutE4Slab(pTree[lvl], lvl)
		whir.PutE4Slab(qTree[lvl], lvl)
	}
}

func proveLogUpTree(
	tr *transcript.Transcript,
	tape *padTape,
	pTree, qTree [][]e4.E4,
	depth int,
	domain string,
	curPAff, curQAff Affine,
	linDst *[]e4.E4,
	mults *[][3]Affine,
	linear *[]Affine,
) ([]LookupLayer, []e4.E4, Affine, Affine) {
	layers := make([]LookupLayer, depth)
	curPoint := []e4.E4{}
	one := e4.One()

	for lvl := range depth {
		lam := tr.Challenge(domain + "/lambda")
		layerClaim := curPAff.add(curQAff.scale(lam))

		sz := 1 << lvl
		pL := whir.GetE4Slab(lvl)
		qL := whir.GetE4Slab(lvl)
		pR := whir.GetE4Slab(lvl)
		qR := whir.GetE4Slab(lvl)
		for i := range sz {
			pL[i] = pTree[lvl+1][2*i]
			qL[i] = qTree[lvl+1][2*i]
			pR[i] = pTree[lvl+1][2*i+1]
			qR[i] = qTree[lvl+1][2*i+1]
		}
		pLFull, qLFull, pRFull, qRFull := pL, qL, pR, qR

		var eqBuf []e4.E4
		if lvl > 0 {
			eqBuf = whir.GetE4Slab(lvl - 1)
		}
		lp := LookupLayer{Rounds: make([][2]e4.E4, lvl)}
		nextPt := make([]e4.E4, lvl)
		for round := range lvl {
			eq := eqBuf[:1<<(lvl-1-round)]
			gvec.Eq(eq, curPoint[round+1:])
			t1, t2 := gvec.LogUpLayerGruenEval(pL, qL, pR, qR, eq, lam)
			m1, m2 := tape.mask(t1), tape.mask(t2)
			lp.Rounds[round] = [2]e4.E4{m1, m2}
			tr.AppendE4(domain+"/sc", m1, m2)

			pos0 := tape.pos - 2
			a1 := unmaskAt(m1, pos0)
			a2 := unmaskAt(m2, pos0+1)

			alpha := tr.Challenge(domain + "/alpha")
			nextPt[round] = alpha
			layerClaim = evalGruenDeg2Affine(layerClaim, a1, a2, curPoint[round], alpha)

			gvec.Fold(pL, pL, alpha)
			gvec.Fold(qL, qL, alpha)
			gvec.Fold(pR, pR, alpha)
			gvec.Fold(qR, qR, alpha)
			pL, qL = pL[:len(pL)/2], qL[:len(qL)/2]
			pR, qR = pR[:len(pR)/2], qR[:len(qR)/2]
		}

		lp.PL = tape.mask(pL[0])
		pLAff := unmaskAt(lp.PL, tape.pos-1)
		lp.QL = tape.mask(qL[0])
		qLAff := unmaskAt(lp.QL, tape.pos-1)
		lp.PR = tape.mask(pR[0])
		pRAff := unmaskAt(lp.PR, tape.pos-1)
		lp.QR = tape.mask(qR[0])
		qRAff := unmaskAt(lp.QR, tape.pos-1)
		tr.AppendE4(domain+"/vals", lp.PL, lp.QL, lp.PR, lp.QR)
		layers[lvl] = lp

		// 3 masked products: P1 = pL*qR, P2 = pR*qL, P3 = qL*qR
		var v1, v2, v3 e4.E4
		v1.Mul(&pL[0], &qR[0])
		v2.Mul(&pR[0], &qL[0])
		v3.Mul(&qL[0], &qR[0])
		m1 := tape.mask(v1)
		a1 := unmaskAt(m1, tape.pos-1)
		m2 := tape.mask(v2)
		a2 := unmaskAt(m2, tape.pos-1)
		m3 := tape.mask(v3)
		a3 := unmaskAt(m3, tape.pos-1)
		*linDst = append(*linDst, m1, m2, m3)
		tr.AppendE4(domain+"/prods", m1, m2, m3)

		*mults = append(*mults,
			[3]Affine{pLAff, qRAff, a1},
			[3]Affine{pRAff, qLAff, a2},
			[3]Affine{qLAff, qRAff, a3},
		)
		rhs := a1.add(a2).add(a3.scale(lam))
		*linear = append(*linear, layerClaim.sub(rhs))

		whir.PutE4Slab(pLFull, lvl)
		whir.PutE4Slab(qLFull, lvl)
		whir.PutE4Slab(pRFull, lvl)
		whir.PutE4Slab(qRFull, lvl)
		if eqBuf != nil {
			whir.PutE4Slab(eqBuf, lvl-1)
		}

		tChal := tr.Challenge(domain + "/t")
		var oneMinusT e4.E4
		oneMinusT.Sub(&one, &tChal)
		curPAff = pLAff.scale(oneMinusT).add(pRAff.scale(tChal))
		curQAff = qLAff.scale(oneMinusT).add(qRAff.scale(tChal))
		curPoint = append([]e4.E4{tChal}, nextPt...)
	}

	return layers, curPoint, curPAff, curQAff
}

func verifyLogUpTree(
	tr *transcript.Transcript,
	tape *padTape,
	layers []LookupLayer,
	depth int,
	domain string,
	curPAff, curQAff Affine,
	linSrc []e4.E4,
	linPos *int,
	mults *[][3]Affine,
	linear *[]Affine,
) ([]e4.E4, Affine, Affine) {
	curPoint := []e4.E4{}
	one := e4.One()

	for lvl := range depth {
		lam := tr.Challenge(domain + "/lambda")
		layerClaim := curPAff.add(curQAff.scale(lam))
		lp := &layers[lvl]
		nextPt := make([]e4.E4, lvl)
		for round := range lvl {
			m1, m2 := lp.Rounds[round][0], lp.Rounds[round][1]
			a1 := tape.unmask(m1)
			a2 := tape.unmask(m2)
			tr.AppendE4(domain+"/sc", m1, m2)
			alpha := tr.Challenge(domain + "/alpha")
			nextPt[round] = alpha
			layerClaim = evalGruenDeg2Affine(layerClaim, a1, a2, curPoint[round], alpha)
		}
		pLAff := tape.unmask(lp.PL)
		qLAff := tape.unmask(lp.QL)
		pRAff := tape.unmask(lp.PR)
		qRAff := tape.unmask(lp.QR)
		tr.AppendE4(domain+"/vals", lp.PL, lp.QL, lp.PR, lp.QR)

		m1, m2, m3 := linSrc[*linPos], linSrc[*linPos+1], linSrc[*linPos+2]
		*linPos += 3
		a1 := tape.unmask(m1)
		a2 := tape.unmask(m2)
		a3 := tape.unmask(m3)
		tr.AppendE4(domain+"/prods", m1, m2, m3)

		*mults = append(*mults,
			[3]Affine{pLAff, qRAff, a1},
			[3]Affine{pRAff, qLAff, a2},
			[3]Affine{qLAff, qRAff, a3},
		)
		rhs := a1.add(a2).add(a3.scale(lam))
		*linear = append(*linear, layerClaim.sub(rhs))

		tChal := tr.Challenge(domain + "/t")
		var oneMinusT e4.E4
		oneMinusT.Sub(&one, &tChal)
		curPAff = pLAff.scale(oneMinusT).add(pRAff.scale(tChal))
		curQAff = qLAff.scale(oneMinusT).add(qRAff.scale(tChal))
		curPoint = append([]e4.E4{tChal}, nextPt...)
	}

	return curPoint, curPAff, curQAff
}

func subDomainPoint(sub []e4.E4, mu int, highBitOne bool) []e4.E4 {
	pt := make([]e4.E4, mu)
	copy(pt, sub)
	if highBitOne {
		one := e4.One()
		for i := len(sub); i < mu; i++ {
			pt[i] = one
		}
	}

	return pt
}

func colLastPoint(col int, rowPt []e4.E4) []e4.E4 {
	out := make([]e4.E4, len(rowPt)+2)
	if col&1 != 0 {
		out[0].SetOne()
	}
	if (col>>1)&1 != 0 {
		out[1].SetOne()
	}
	copy(out[2:], rowPt)

	return out
}

func proveLookup(
	idx *Index,
	wCol []fr.Element,
	tr *transcript.Transcript,
	tape *padTape,
	proof *Proof,
	claims *[]Claim,
	mults *[][3]Affine,
	linear *[]Affine,
) {
	mu := idx.NumVars
	n := 1 << mu
	kQ := idx.LookupQueryVars
	kT := idx.LookupTableVars
	nQ := 1 << kQ
	nT := 1 << kT

	zChal := tr.Challenge("lookup/z")
	alphaChal := tr.Challenge("lookup/alpha")
	var alphaSq e4.E4
	alphaSq.Square(&alphaChal)

	// Build query leaf fractions (pQ, qQ) on rows [n-nQ, n).
	pQLeaves := whir.GetE4Slab(kQ)
	qQLeaves := whir.GetE4Slab(kQ)
	qStart := n - nQ
	var t1, t2, comb e4.E4
	for i := range nQ {
		pQLeaves[i].SetBase(&idx.QActive[i])
		comb.SetBase(&idx.QTbl[i])
		t1.MulByBase(&alphaChal, &wCol[qStart+i])
		t2.MulByBase(&alphaSq, &wCol[n+qStart+i])
		comb.Add(&comb, &t1)
		comb.Add(&comb, &t2)
		qQLeaves[i].Sub(&zChal, &comb)
	}
	pQTree, qQTree := buildLogUpTree(pQLeaves, qQLeaves, kQ)
	defer func() {
		releaseLogUpTree(pQTree, qQTree)
		whir.PutE4Slab(pQLeaves, kQ)
		whir.PutE4Slab(qQLeaves, kQ)
	}()

	// Build table leaf fractions (pT, qT) on Mult at col 3 rows [n-nT, n).
	pTLeaves := whir.GetE4Slab(kT)
	qTLeaves := whir.GetE4Slab(kT)
	mStart := n - nT
	for j := range nT {
		pTLeaves[j].SetBase(&wCol[3*n+mStart+j])
		comb.SetBase(&idx.LTbl[j])
		t1.MulByBase(&alphaChal, &idx.LKey[j])
		t2.MulByBase(&alphaSq, &idx.LVal[j])
		comb.Add(&comb, &t1)
		comb.Add(&comb, &t2)
		qTLeaves[j].Sub(&zChal, &comb)
	}
	pTTree, qTTree := buildLogUpTree(pTLeaves, qTLeaves, kT)
	defer func() {
		releaseLogUpTree(pTTree, qTTree)
		whir.PutE4Slab(pTLeaves, kT)
		whir.PutE4Slab(qTLeaves, kT)
	}()

	lp := &LookupProof{}
	lp.PQRoot = tape.mask(pQTree[0][0])
	pQAff := unmaskAt(lp.PQRoot, tape.pos-1)
	lp.QQRoot = tape.mask(qQTree[0][0])
	qQAff := unmaskAt(lp.QQRoot, tape.pos-1)
	lp.PTRoot = tape.mask(pTTree[0][0])
	pTAff := unmaskAt(lp.PTRoot, tape.pos-1)
	lp.QTRoot = tape.mask(qTTree[0][0])
	qTAff := unmaskAt(lp.QTRoot, tape.pos-1)
	tr.AppendE4("lookup/roots", lp.PQRoot, lp.QQRoot, lp.PTRoot, lp.QTRoot)

	// Root identity: pQ * qT == pT * qQ via 2 masked products.
	var lhsVal, rhsVal e4.E4
	lhsVal.Mul(&pQTree[0][0], &qTTree[0][0])
	rhsVal.Mul(&pTTree[0][0], &qQTree[0][0])
	mLHS := tape.mask(lhsVal)
	lhsAff := unmaskAt(mLHS, tape.pos-1)
	mRHS := tape.mask(rhsVal)
	rhsAff := unmaskAt(mRHS, tape.pos-1)
	proof.Lin = append(proof.Lin, mLHS, mRHS)
	tr.AppendE4("lookup/root_prods", mLHS, mRHS)
	*mults = append(*mults,
		[3]Affine{pQAff, qTAff, lhsAff},
		[3]Affine{pTAff, qQAff, rhsAff},
	)
	*linear = append(*linear, lhsAff.sub(rhsAff))

	var qQPt, qTPt []e4.E4
	lp.QueryLayers, qQPt, pQAff, qQAff = proveLogUpTree(tr, tape, pQTree, qQTree, kQ, "lookup/q", pQAff, qQAff, &proof.Lin, mults, linear)
	lp.TableLayers, qTPt, pTAff, qTAff = proveLogUpTree(tr, tape, pTTree, qTTree, kT, "lookup/t", pTAff, qTAff, &proof.Lin, mults, linear)

	// Evaluate leaf base-field polynomials in clear.
	lp.QueryEvals[0] = whir.EvalMultiLinBase(idx.QTbl[:nQ], qQPt)
	lp.QueryEvals[1] = whir.EvalMultiLinBase(idx.QActive[:nQ], qQPt)
	lp.QueryEvals[2] = whir.EvalMultiLinBase(wCol[qStart:n], qQPt)
	lp.QueryEvals[3] = whir.EvalMultiLinBase(wCol[n+qStart:2*n], qQPt)
	tr.AppendE4("lookup/q_evals", lp.QueryEvals[:]...)

	lp.TableEvals[0] = whir.EvalMultiLinBase(idx.LTbl[:nT], qTPt)
	lp.TableEvals[1] = whir.EvalMultiLinBase(idx.LKey[:nT], qTPt)
	lp.TableEvals[2] = whir.EvalMultiLinBase(idx.LVal[:nT], qTPt)
	lp.TableEvals[3] = whir.EvalMultiLinBase(wCol[3*n+mStart:4*n], qTPt)
	tr.AppendE4("lookup/t_evals", lp.TableEvals[:]...)

	// Leaf linear constraints.
	var wantQQ, wantQT e4.E4
	t1.Mul(&alphaChal, &lp.QueryEvals[2])
	t2.Mul(&alphaSq, &lp.QueryEvals[3])
	comb.Add(&lp.QueryEvals[0], &t1)
	comb.Add(&comb, &t2)
	wantQQ.Sub(&zChal, &comb)
	*linear = append(*linear,
		pQAff.sub(constAffine(lp.QueryEvals[1])),
		qQAff.sub(constAffine(wantQQ)),
	)

	t1.Mul(&alphaChal, &lp.TableEvals[1])
	t2.Mul(&alphaSq, &lp.TableEvals[2])
	comb.Add(&lp.TableEvals[0], &t1)
	comb.Add(&comb, &t2)
	wantQT.Sub(&zChal, &comb)
	*linear = append(*linear,
		pTAff.sub(constAffine(lp.TableEvals[3])),
		qTAff.sub(constAffine(wantQT)),
	)

	// Emit WHIR evaluation claims.
	qQPrePt := subDomainPoint(qQPt, mu, false)
	qQRowPt := subDomainPoint(qQPt, mu, true)
	qTPrePt := subDomainPoint(qTPt, mu, false)
	qTRowPt := subDomainPoint(qTPt, mu, true)
	*claims = append(*claims,
		Claim{Oracle: OracleQTbl, Point: qQPrePt, Value: lp.QueryEvals[0]},
		Claim{Oracle: OracleQActive, Point: qQPrePt, Value: lp.QueryEvals[1]},
		Claim{Oracle: OracleW, Point: colLastPoint(0, qQRowPt), Value: lp.QueryEvals[2]},
		Claim{Oracle: OracleW, Point: colLastPoint(1, qQRowPt), Value: lp.QueryEvals[3]},
		Claim{Oracle: OracleLTbl, Point: qTPrePt, Value: lp.TableEvals[0]},
		Claim{Oracle: OracleLKey, Point: qTPrePt, Value: lp.TableEvals[1]},
		Claim{Oracle: OracleLVal, Point: qTPrePt, Value: lp.TableEvals[2]},
		Claim{Oracle: OracleW, Point: colLastPoint(3, qTRowPt), Value: lp.TableEvals[3]},
	)

	proof.Lookup = lp
}

func verifyLookup(
	mu, kQ, kT int,
	tr *transcript.Transcript,
	tape *padTape,
	proof *Proof,
	linPos *int,
	claims *[]Claim,
	mults *[][3]Affine,
	linear *[]Affine,
) {
	lp := proof.Lookup
	zChal := tr.Challenge("lookup/z")
	alphaChal := tr.Challenge("lookup/alpha")
	var alphaSq e4.E4
	alphaSq.Square(&alphaChal)

	pQAff := tape.unmask(lp.PQRoot)
	qQAff := tape.unmask(lp.QQRoot)
	pTAff := tape.unmask(lp.PTRoot)
	qTAff := tape.unmask(lp.QTRoot)
	tr.AppendE4("lookup/roots", lp.PQRoot, lp.QQRoot, lp.PTRoot, lp.QTRoot)

	mLHS, mRHS := proof.Lin[*linPos], proof.Lin[*linPos+1]
	*linPos += 2
	lhsAff := tape.unmask(mLHS)
	rhsAff := tape.unmask(mRHS)
	tr.AppendE4("lookup/root_prods", mLHS, mRHS)
	*mults = append(*mults,
		[3]Affine{pQAff, qTAff, lhsAff},
		[3]Affine{pTAff, qQAff, rhsAff},
	)
	*linear = append(*linear, lhsAff.sub(rhsAff))

	qQPt, pQAff, qQAff := verifyLogUpTree(tr, tape, lp.QueryLayers, kQ, "lookup/q", pQAff, qQAff, proof.Lin, linPos, mults, linear)
	qTPt, pTAff, qTAff := verifyLogUpTree(tr, tape, lp.TableLayers, kT, "lookup/t", pTAff, qTAff, proof.Lin, linPos, mults, linear)

	tr.AppendE4("lookup/q_evals", lp.QueryEvals[:]...)
	tr.AppendE4("lookup/t_evals", lp.TableEvals[:]...)

	var t1, t2, comb, wantQQ, wantQT e4.E4
	t1.Mul(&alphaChal, &lp.QueryEvals[2])
	t2.Mul(&alphaSq, &lp.QueryEvals[3])
	comb.Add(&lp.QueryEvals[0], &t1)
	comb.Add(&comb, &t2)
	wantQQ.Sub(&zChal, &comb)
	*linear = append(*linear,
		pQAff.sub(constAffine(lp.QueryEvals[1])),
		qQAff.sub(constAffine(wantQQ)),
	)

	t1.Mul(&alphaChal, &lp.TableEvals[1])
	t2.Mul(&alphaSq, &lp.TableEvals[2])
	comb.Add(&lp.TableEvals[0], &t1)
	comb.Add(&comb, &t2)
	wantQT.Sub(&zChal, &comb)
	*linear = append(*linear,
		pTAff.sub(constAffine(lp.TableEvals[3])),
		qTAff.sub(constAffine(wantQT)),
	)

	qQPrePt := subDomainPoint(qQPt, mu, false)
	qQRowPt := subDomainPoint(qQPt, mu, true)
	qTPrePt := subDomainPoint(qTPt, mu, false)
	qTRowPt := subDomainPoint(qTPt, mu, true)
	*claims = append(*claims,
		Claim{Oracle: OracleQTbl, Point: qQPrePt, Value: lp.QueryEvals[0]},
		Claim{Oracle: OracleQActive, Point: qQPrePt, Value: lp.QueryEvals[1]},
		Claim{Oracle: OracleW, Point: colLastPoint(0, qQRowPt), Value: lp.QueryEvals[2]},
		Claim{Oracle: OracleW, Point: colLastPoint(1, qQRowPt), Value: lp.QueryEvals[3]},
		Claim{Oracle: OracleLTbl, Point: qTPrePt, Value: lp.TableEvals[0]},
		Claim{Oracle: OracleLKey, Point: qTPrePt, Value: lp.TableEvals[1]},
		Claim{Oracle: OracleLVal, Point: qTPrePt, Value: lp.TableEvals[2]},
		Claim{Oracle: OracleW, Point: colLastPoint(3, qTRowPt), Value: lp.TableEvals[3]},
	)
}
