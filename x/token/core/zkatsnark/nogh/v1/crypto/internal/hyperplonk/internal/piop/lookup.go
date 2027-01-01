/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/logupgkr"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

// LookupLayer holds the CBIP-masked messages of one layer of a LogUp-GKR
// projective-fraction binary tree.
type LookupLayer struct {
	Rounds [][]fr.Element // sumcheck rounds, 3 masked values each
	// pL, pR, qL, qR, u1 = pL*qR, u2 = pR*qL, u3 = qL*qR (all CBIP-masked).
	Vals [7]fr.Element
}

// LookupProof holds the Native LogUp-GKR transcript attached to a PIOP Proof
// when LookupTableVars > 0.
type LookupProof struct {
	// P_Q0, Q_Q0, P_T0, Q_T0, RootProd = P_Q0*Q_T0 = P_T0*Q_Q0 (all CBIP-masked).
	Roots       [5]fr.Element
	QueryLayers []LookupLayer // depth NumVars
	TableLayers []LookupLayer // depth LookupTableVars
	// QLuSel(q_Q), QLuTID(q_Q), a(q_Q), b(q_Q), in clear.
	QueryEvals [4]fr.Element
	// TableID(q_T), TableKey(q_T), TableVal(q_T), in clear.
	TableEvals [3]fr.Element
	// M(q_T) + t_{i_M}, CBIP-masked because M has no random rows of its own.
	MaskedM fr.Element
}

// evalMultiLin4 evaluates four tables of equal length 2^m at point (length m)
// using 2D factorization (eqLo, eqHi) and pre-converted AoSoA-8 radix-2^52
// eqLo52, eliminating full 2^m eq table construction and 50% of LOAD8_TO_52.
func evalMultiLin4(dst *[4]fr.Element, polys [4][]fr.Element, point []fr.Element) {
	m := len(point)
	if m == 0 {
		for k := range 4 {
			dst[k] = polys[k][0]
		}

		return
	}
	mLo := m / 2
	if m >= 12 {
		mLo = 10 // 1024 elems = exact 128-iter deferred-schoolbook chunk
	}
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi
	var eqLoBuf [1024]fr.Element
	var eqHiBuf [512]fr.Element
	var eqLo, eqHi polynomial.MultiLin
	if nLo <= len(eqLoBuf) {
		eqLo = eqLoBuf[:nLo]
	} else {
		eqLo = make(polynomial.MultiLin, nLo)
	}
	if nHi <= len(eqHiBuf) {
		eqHi = eqHiBuf[:nHi]
	} else {
		eqHi = make(polynomial.MultiLin, nHi)
	}
	eqLo[0].SetOne()
	frvec.Eq(eqLo, point[mHi:])
	eqHi[0].SetOne()
	frvec.Eq(eqHi, point[:mHi])

	var eqLo52Buf [5 * 1024]uint64
	var eqLo52 []uint64
	if frvec.HasPreconvEq52() && nLo >= 8 {
		need52 := 5 * (nLo &^ 7)
		if need52 <= len(eqLo52Buf) {
			eqLo52 = eqLo52Buf[:need52]
		} else {
			eqLo52 = make([]uint64, need52)
		}
		frvec.ToSOA52(eqLo52, eqLo)
	}

	if len(polys[0]) >= 1<<12 && par.Workers() > 1 {
		var mu sync.Mutex
		var acc [4]fr.Element
		par.Range(nHi, 8, func(start, end int) {
			var loc [4]fr.Element
			var ip, tmp fr.Element
			for hi := start; hi < end; hi++ {
				lo, hiEnd := hi*nLo, (hi+1)*nLo
				wHi := &eqHi[hi]
				for k := range 4 {
					ip = frvec.InnerProdEq52(polys[k][lo:hiEnd], eqLo52, eqLo)
					tmp.Mul(&ip, wHi)
					loc[k].Add(&loc[k], &tmp)
				}
			}
			mu.Lock()
			for k := range 4 {
				acc[k].Add(&acc[k], &loc[k])
			}
			mu.Unlock()
		})
		*dst = acc

		return
	}

	var acc [4]fr.Element
	var ip, tmp fr.Element
	for hi := range nHi {
		lo, hiEnd := hi*nLo, (hi+1)*nLo
		wHi := &eqHi[hi]
		for k := range 4 {
			ip = frvec.InnerProdEq52(polys[k][lo:hiEnd], eqLo52, eqLo)
			tmp.Mul(&ip, wHi)
			acc[k].Add(&acc[k], &tmp)
		}
	}
	*dst = acc
}

func fold4Par(a, b, c, d []fr.Element, rj fr.Element, half int) ([]fr.Element, []fr.Element, []fr.Element, []fr.Element) {
	if half < 2048 || par.Workers() <= 1 {
		frvec.FoldRange(a[:half], a[half:], rj)
		frvec.FoldRange(b[:half], b[half:], rj)
		frvec.FoldRange(c[:half], c[half:], rj)
		frvec.FoldRange(d[:half], d[half:], rj)

		return a[:half], b[:half], c[:half], d[:half]
	}
	par.Range(half, 1024, func(start, end int) {
		frvec.FoldRange(a[start:end], a[half+start:half+end], rj)
		frvec.FoldRange(b[start:end], b[half+start:half+end], rj)
		frvec.FoldRange(c[start:end], c[half+start:half+end], rj)
		frvec.FoldRange(d[start:end], d[half+start:half+end], rj)
	})

	return a[:half], b[:half], c[:half], d[:half]
}

// halvesLogUpAndLayerGruenEvalPar fuses LogUp layer deinterleaving, algebraic
// lambda pre-combination (pL' = pL + lambda*qL), and Round 0 LayerGruenEval
// (pL'*qR + pR*qL) into a single L1D-tiled par.Range pass.
func halvesLogUpAndLayerGruenEvalPar(
	pL, pR, qL, qR, pLayer, qLayer []fr.Element,
	lambda fr.Element,
	eqRem []fr.Element,
	evalRound0 bool,
) (sum1, sumInf fr.Element) {
	half := len(pL) / 2
	runRange := func(start, end int) (s1, sInf fr.Element) {
		for off := start; off < end; off += 2048 {
			tEnd := min(off+2048, end)
			frvec.Deinterleave(pL[off:tEnd], pR[off:tEnd], pLayer[2*off:2*tEnd])
			frvec.Deinterleave(pL[half+off:half+tEnd], pR[half+off:half+tEnd], pLayer[2*(half+off):2*(half+tEnd)])
			frvec.Deinterleave(qL[off:tEnd], qR[off:tEnd], qLayer[2*off:2*tEnd])
			frvec.Deinterleave(qL[half+off:half+tEnd], qR[half+off:half+tEnd], qLayer[2*(half+off):2*(half+tEnd)])
			frvec.AddScaled(pL[off:tEnd], qL[off:tEnd], &lambda)
			frvec.AddScaled(pL[half+off:half+tEnd], qL[half+off:half+tEnd], &lambda)
			if evalRound0 {
				p1, pInf := frvec.LayerGruenEvalRange(pL, qR, pR, qL, eqRem, off, tEnd, half)
				s1.Add(&s1, &p1)
				sInf.Add(&sInf, &pInf)
			}
		}

		return s1, sInf
	}
	if half < 1024 || par.Workers() <= 1 {
		return runRange(0, half)
	}
	var mu sync.Mutex
	par.Range(half, 512, func(start, end int) {
		s1, sInf := runRange(start, end)
		mu.Lock()
		sum1.Add(&sum1, &s1)
		sumInf.Add(&sumInf, &sInf)
		mu.Unlock()
	})

	return sum1, sumInf
}

// proveLogUpLayerGruen runs a LogUp-GKR layer sumcheck of k > 0 rounds using
// Gruen's trick and algebraic lambda elimination:
//
//	g(X) = (pL(X) + lambda*qL(X))*qR(X) + pR(X)*qL(X)
//
// Pre-combining pL' = pL + lambda*qL once during layer deinterleaving lets all
// rounds reuse the faster LayerGruenEval kernel and L1D-tiled Fold+Eval fusion,
// recovering pL(r) = pL'(r) - lambda*qL(r) at the end of the layer.
func proveLogUpLayerGruen(
	tr sumcheck.Challenger,
	tape *cbip.Tape,
	pLayer, qLayer, halvesBuf []fr.Element,
	z []fr.Element,
	lambda, initClaim fr.Element,
	eqBuf, pointDst []fr.Element,
	roundsDst [][]fr.Element,
	evalsDst []fr.Element,
) ([][]fr.Element, []fr.Element, fr.Element, fr.Element, fr.Element, fr.Element) {
	k := len(z)
	sz := 1 << k
	pL := halvesBuf[0:sz:sz]
	pR := halvesBuf[sz : 2*sz : 2*sz]
	qL := halvesBuf[2*sz : 3*sz : 3*sz]
	qR := halvesBuf[3*sz : 4*sz : 4*sz]

	var sufArr [32][]fr.Element
	var suffixes [][]fr.Element
	if k <= len(sufArr) {
		suffixes = sufArr[:k]
	} else {
		suffixes = make([][]fr.Element, k)
	}
	buildEqSuffixes(suffixes, eqBuf[:sz], z)

	var rounds [][]fr.Element
	if len(roundsDst) >= k {
		rounds = roundsDst[:k:k]
	} else {
		rounds = make([][]fr.Element, k)
	}
	var point []fr.Element
	if len(pointDst) >= k {
		point = pointDst[:k]
	} else {
		point = make([]fr.Element, k, k+1)
	}
	var evalsFlat []fr.Element
	if len(evalsDst) >= k*3 {
		evalsFlat = evalsDst[: k*3 : k*3]
	} else {
		evalsFlat = make([]fr.Element, k*3)
	}

	claim := initClaim
	var eqScale, one fr.Element
	one.SetOne()
	eqScale.SetOne()

	var omz0 fr.Element
	omz0.Sub(&one, &z[0])
	evalR0 := !omz0.IsZero()
	prefSum1, prefSumInf := halvesLogUpAndLayerGruenEvalPar(pL, pR, qL, qR, pLayer, qLayer, lambda, suffixes[0], evalR0)
	hasPref := evalR0

	for j := range k {
		half := len(pL) / 2
		eqRem := suffixes[j]
		zj := z[j]
		var oneMinusZ fr.Element
		oneMinusZ.Sub(&one, &zj)
		needSum0 := oneMinusZ.IsZero()

		var sum0, sum1, sumInf fr.Element
		if hasPref {
			sum1, sumInf = prefSum1, prefSumInf
			hasPref = false
		} else if !needSum0 {
			if half < 1024 || par.Workers() <= 1 {
				sum1, sumInf = frvec.LayerGruenEval(pL, qR, pR, qL, eqRem, half)
			} else {
				sum1, sumInf = layerGruenEvalPar(pL, qR, pR, qL, eqRem, half)
			}
		} else {
			var dPL, dPR, dQL, dQR, a, c fr.Element
			for b := range half {
				bh := b + half
				eq := &eqRem[b]

				a.Mul(&pL[bh], &qR[bh])
				c.Mul(&pR[bh], &qL[bh])
				a.Add(&a, &c).Mul(&a, eq)
				sum1.Add(&sum1, &a)

				dPL.Sub(&pL[bh], &pL[b])
				dPR.Sub(&pR[bh], &pR[b])
				dQL.Sub(&qL[bh], &qL[b])
				dQR.Sub(&qR[bh], &qR[b])
				a.Mul(&dPL, &dQR)
				c.Mul(&dPR, &dQL)
				a.Add(&a, &c).Mul(&a, eq)
				sumInf.Add(&sumInf, &a)

				a.Mul(&pL[b], &qR[b])
				c.Mul(&pR[b], &qL[b])
				a.Add(&a, &c).Mul(&a, eq)
				sum0.Add(&sum0, &a)
			}
		}

		var h0, h1, hInf fr.Element
		h1.Mul(&eqScale, &sum1)
		hInf.Mul(&eqScale, &sumInf)

		var s1 fr.Element
		s1.Mul(&zj, &h1)
		if needSum0 {
			h0.Mul(&eqScale, &sum0)
		} else {
			var s0, inv fr.Element
			s0.Sub(&claim, &s1)
			inv.Inverse(&oneMinusZ)
			h0.Mul(&s0, &inv)
		}

		// h(X) = h0 + (h1 - h0 - hInf)*X + hInf*X²
		// h(2) = 2*h1 - h0 + 2*hInf
		// h(3) = 3*h1 - 2*h0 + 6*hInf
		var twoH1, twoInf, h2, h3, tmp fr.Element
		twoH1.Double(&h1)
		twoInf.Double(&hInf)
		h2.Sub(&twoH1, &h0).Add(&h2, &twoInf)

		h3.Add(&twoH1, &h1)
		tmp.Double(&h0)
		h3.Sub(&h3, &tmp)
		tmp.Double(&twoInf).Add(&tmp, &twoInf) // 6*hInf
		h3.Add(&h3, &tmp)

		var twoZMinus1, eq2, eq3 fr.Element
		twoZMinus1.Double(&zj).Sub(&twoZMinus1, &one)
		eq2.Add(&zj, &twoZMinus1)
		eq3.Add(&eq2, &twoZMinus1)

		evals := evalsFlat[j*3 : (j+1)*3 : (j+1)*3]
		evals[0] = tape.Mask(s1)
		evals[1].Mul(&eq2, &h2)
		evals[1] = tape.Mask(evals[1])
		evals[2].Mul(&eq3, &h3)
		evals[2] = tape.Mask(evals[2])

		rounds[j] = evals
		tr.AppendElements("cbip/round", evals...)
		rj := tr.Challenge("cbip/r")
		point[j] = rj

		var eqR, c1, hr fr.Element
		eqR.Mul(&twoZMinus1, &rj).Add(&eqR, &oneMinusZ)
		c1.Sub(&h1, &h0).Sub(&c1, &hInf)
		hr.Mul(&hInf, &rj).Add(&hr, &c1).Mul(&hr, &rj).Add(&hr, &h0)
		claim.Mul(&eqR, &hr)
		eqScale.Mul(&eqScale, &eqR)

		canFuseNext := false
		if j < k-1 {
			var omzNext fr.Element
			omzNext.Sub(&one, &z[j+1])
			canFuseNext = !omzNext.IsZero()
		}
		if canFuseNext {
			pL, qR, pR, qL, prefSum1, prefSumInf = fold4AndLayerGruenEvalPar(pL, qR, pR, qL, rj, suffixes[j+1])
			hasPref = true
		} else if half < 2*2048 || par.Workers() <= 1 {
			pL = frvec.Fold(pL, rj)
			pR = frvec.Fold(pR, rj)
			qL = frvec.Fold(qL, rj)
			qR = frvec.Fold(qR, rj)
		} else {
			pL, pR, qL, qR = fold4Par(pL, pR, qL, qR, rj, half)
		}
	}

	// Recover vPL = pL'(r) - lambda * qL(r).
	var vPL, tmp fr.Element
	tmp.Mul(&lambda, &qL[0])
	vPL.Sub(&pL[0], &tmp)

	return rounds, point, vPL, pR[0], qL[0], qR[0]
}

// runLookupProver executes the Native LogUp-GKR prover inside run, reusing
// p.buf for all leaf, tree, and layer scratch buffers.
func (p *proverSide) runLookup(tr sumcheck.Challenger, tape *cbip.Tape, proof *Proof) error {
	idx := p.idx
	numVars := idx.NumVars
	tableVars := idx.LookupTableVars
	queryVars := idx.EffectiveLookupQueryVars()
	n := 1 << numVars
	nQ := 1 << queryVars
	nT := 1 << tableVars
	qOff := n - nQ

	luBeta := tr.Challenge("lookup/beta")
	luGamma := tr.Challenge("lookup/gamma")

	// Carve all leaf, tree, and layer buffers from p.buf (length >= 26*n).
	off := 0
	qLeafP := p.buf[off : off+nQ : off+nQ]
	off += nQ
	qLeafQ := p.buf[off : off+nQ : off+nQ]
	off += nQ
	qTreeSlabLen := logupgkr.SlabLen(nQ)
	qTreeSlab := p.buf[off : off+qTreeSlabLen : off+qTreeSlabLen]
	off += qTreeSlabLen

	tLeafP := p.buf[off : off+nT : off+nT]
	off += nT
	tLeafQ := p.buf[off : off+nT : off+nT]
	off += nT
	tTreeSlabLen := logupgkr.SlabLen(nT)
	tTreeSlab := p.buf[off : off+tTreeSlabLen : off+tTreeSlabLen]
	off += tTreeSlabLen

	maxHalf := max(nQ/2, nT/2)
	eqBuf := p.buf[off : off+maxHalf : off+maxHalf]
	off += maxHalf
	halvesBuf := p.buf[off : off+4*maxHalf : off+4*maxHalf]

	aCol := p.w[0:n]
	bCol := p.w[n : 2*n]
	col3 := p.w[3*n : 4*n]

	qSel := idx.QLuSel[qOff : qOff+nQ]
	qTID := idx.QLuTID[qOff : qOff+nQ]
	qA := aCol[qOff : qOff+nQ]
	qB := bCol[qOff : qOff+nQ]

	logupgkr.BuildLeavesQuery(qLeafP, qLeafQ, qSel, qTID, qA, qB, luBeta, luGamma)
	qTree := logupgkr.BuildInto(qLeafP, qLeafQ, qTreeSlab)

	// Extract multiplicities M[0..nT-1] from column 3 of w.
	mult := tLeafP
	for j := range nT {
		mult[j] = col3[MultRow(numVars, tableVars, j)]
	}
	logupgkr.BuildLeavesTable(tLeafP, tLeafQ, mult, idx.TableID, idx.TableKey, idx.TableVal, luBeta, luGamma)
	tTree := logupgkr.BuildInto(tLeafP, tLeafQ, tTreeSlab)

	lp := &LookupProof{
		QueryLayers: make([]LookupLayer, queryVars),
		TableLayers: make([]LookupLayer, tableVars),
	}
	proof.Lookup = lp

	// Roots: P_Q0, Q_Q0, P_T0, Q_T0, RootProd = P_Q0*Q_T0 = P_T0*Q_Q0.
	pQ0, qQ0 := qTree.P[0][0], qTree.Q[0][0]
	pT0, qT0 := tTree.P[0][0], tTree.Q[0][0]
	var rootProd fr.Element
	rootProd.Mul(&pQ0, &qT0)

	lp.Roots[0] = tape.Mask(pQ0)
	lp.Roots[1] = tape.Mask(qQ0)
	lp.Roots[2] = tape.Mask(pT0)
	lp.Roots[3] = tape.Mask(qT0)
	lp.Roots[4] = tape.Mask(rootProd)
	tr.AppendElements("lookup/roots", lp.Roots[:]...)

	p.mult[0] = append(p.mult[0], pQ0, pT0)
	p.mult[1] = append(p.mult[1], qT0, qQ0)
	p.mult[2] = append(p.mult[2], rootProd, rootProd)

	// Query tree GKR layers (over the 2^queryVars suffix sub-domain).
	qQ, err := p.proveLookupTree(tr, tape, qTree, queryVars, "lookup/q", lp.QueryLayers, pQ0, qQ0, eqBuf, halvesBuf)
	if err != nil {
		return err
	}

	// Query leaf evaluations in clear using 2D-factorized evalMultiLin4.
	qPolys := [4][]fr.Element{qSel, qTID, qA, qB}
	evalMultiLin4(&lp.QueryEvals, qPolys, qQ)
	tr.AppendElements("lookup/q/evals", lp.QueryEvals[:]...)

	// Table tree GKR layers.
	qT, err := p.proveLookupTree(tr, tape, tTree, tableVars, "lookup/t", lp.TableLayers, pT0, qT0, eqBuf, halvesBuf)
	if err != nil {
		return err
	}

	// Table leaf evaluations: preprocessed (TableID, TableKey, TableVal) in clear,
	// witness-dependent multiplicity M(q_T) CBIP-masked.
	tPolys := [4][]fr.Element{idx.TableID, idx.TableKey, idx.TableVal, mult}
	var tRes [4]fr.Element
	evalMultiLin4(&tRes, tPolys, qT)
	lp.TableEvals[0], lp.TableEvals[1], lp.TableEvals[2] = tRes[0], tRes[1], tRes[2]
	mAt := tRes[3]
	lp.MaskedM = tape.Mask(mAt)
	tr.AppendElements("lookup/t/evals", lp.TableEvals[:]...)
	maskedMBuf := [1]fr.Element{lp.MaskedM}
	tr.AppendElements("lookup/t/masked_m", maskedMBuf[:]...)

	return tape.Err()
}

func (p *proverSide) proveLookupTree(
	tr sumcheck.Challenger,
	tape *cbip.Tape,
	tree logupgkr.Tree,
	depth int,
	prefix string,
	layers []LookupLayer,
	cP, cQ fr.Element,
	eqBuf, halvesBuf []fr.Element,
) ([]fr.Element, error) {
	lblLambda := prefix + "/lambda"
	lblLayer := prefix + "/layer"
	lblT := prefix + "/t"
	zBuf := make([]fr.Element, depth)
	totalRounds := depth * (depth - 1) / 2
	roundsSlab := make([][]fr.Element, totalRounds)
	evalsSlab := make([]fr.Element, totalRounds*3)
	roundsOff := 0
	var z []fr.Element
	for i := range depth {
		lambda := tr.Challenge(lblLambda)

		var vPL, vPR, vQL, vQR fr.Element
		if i == 0 {
			vPL, vPR = tree.P[1][0], tree.P[1][1]
			vQL, vQR = tree.Q[1][0], tree.Q[1][1]
		} else {
			var layerClaim fr.Element
			layerClaim.Mul(&lambda, &cQ).Add(&layerClaim, &cP)
			rDst := roundsSlab[roundsOff : roundsOff+i : roundsOff+i]
			eDst := evalsSlab[roundsOff*3 : (roundsOff+i)*3 : (roundsOff+i)*3]
			roundsOff += i
			layers[i].Rounds, _, vPL, vPR, vQL, vQR = proveLogUpLayerGruen(
				tr, tape, tree.P[i+1], tree.Q[i+1], halvesBuf, z, lambda, layerClaim, eqBuf, zBuf[:i], rDst, eDst,
			)
		}

		var u1, u2, u3 fr.Element
		u1.Mul(&vPL, &vQR)
		u2.Mul(&vPR, &vQL)
		u3.Mul(&vQL, &vQR)

		l := &layers[i]
		l.Vals[0] = tape.Mask(vPL)
		l.Vals[1] = tape.Mask(vPR)
		l.Vals[2] = tape.Mask(vQL)
		l.Vals[3] = tape.Mask(vQR)
		l.Vals[4] = tape.Mask(u1)
		l.Vals[5] = tape.Mask(u2)
		l.Vals[6] = tape.Mask(u3)
		tr.AppendElements(lblLayer, l.Vals[:]...)

		p.mult[0] = append(p.mult[0], vPL, vPR, vQL)
		p.mult[1] = append(p.mult[1], vQR, vQL, vQR)
		p.mult[2] = append(p.mult[2], u1, u2, u3)

		t := tr.Challenge(lblT)
		cP, cQ = logupgkr.Combine(vPL, vQL, vPR, vQR, t)
		zBuf[i] = t
		z = zBuf[:i+1]
	}

	return z, tape.Err()
}

// runLookup executes the Native LogUp-GKR verifier inside run.
func (v *verifierSide) runLookup(tr sumcheck.Challenger, tape *cbip.Tape, proof *Proof) error {
	lp := proof.Lookup
	if lp == nil {
		return ErrProofShape
	}
	numVars := v.numVars
	tableVars := v.lookupTableVars
	queryVars := v.lookupQueryVars
	if queryVars <= 0 || queryVars > numVars {
		queryVars = numVars
	}
	if len(lp.QueryLayers) != queryVars || len(lp.TableLayers) != tableVars {
		return ErrProofShape
	}
	for i, l := range lp.QueryLayers {
		if len(l.Rounds) != i {
			return ErrProofShape
		}
	}
	for i, l := range lp.TableLayers {
		if len(l.Rounds) != i {
			return ErrProofShape
		}
	}

	luBeta := tr.Challenge("lookup/beta")
	luGamma := tr.Challenge("lookup/gamma")

	pQ0 := tape.Unmask(lp.Roots[0])
	qQ0 := tape.Unmask(lp.Roots[1])
	pT0 := tape.Unmask(lp.Roots[2])
	qT0 := tape.Unmask(lp.Roots[3])
	rootProd := tape.Unmask(lp.Roots[4])
	tr.AppendElements("lookup/roots", lp.Roots[:]...)

	// Soundness invariant: WCommit is absorbed into tr before luBeta and luGamma
	// are sampled (see VerifyWithScratch), so the probability that any leaf
	// denominator Q_Q[i] or Q_T[j] vanishes (collapsing Q_Q0 or Q_T0 to 0 and
	// making P_Q0*Q_T0 == P_T0*Q_Q0 hold vacuously as 0 == 0) is at most
	// (n + n_T) / |Fr| <= 2^-236 over BN254.
	v.cs.Mult = append(v.cs.Mult,
		[3]cbip.Affine{pQ0, qT0, rootProd},
		[3]cbip.Affine{pT0, qQ0, rootProd},
	)

	// Verify query GKR tree (over the 2^queryVars suffix sub-domain).
	qQ, cQP, cQQ, err := v.verifyLookupTree(tr, tape, queryVars, "lookup/q", lp.QueryLayers, pQ0, qQ0)
	if err != nil {
		return err
	}

	// Expand qQ to the full numVars point [1, ..., 1, qQ...] so OracleLuQ and
	// OracleW evaluate on the suffix sub-domain [2^numVars - 2^queryVars, 2^numVars).
	if cap(v.luQBuf) < numVars {
		v.luQBuf = make([]fr.Element, numVars)
	}
	qQCopy := v.luQBuf[:numVars]
	var one fr.Element
	one.SetOne()
	prefixOnes := numVars - queryVars
	for i := range prefixOnes {
		qQCopy[i] = one
	}
	copy(qQCopy[prefixOnes:], qQ)

	// Query leaf check.
	tr.AppendElements("lookup/q/evals", lp.QueryEvals[:]...)
	cQP.C.Sub(&cQP.C, &lp.QueryEvals[0])
	v.cs.Linear = append(v.cs.Linear, cQP)

	var wantQ fr.Element
	wantQ.Mul(&luBeta, &lp.QueryEvals[3]).
		Add(&wantQ, &lp.QueryEvals[2]).
		Mul(&wantQ, &luBeta).
		Add(&wantQ, &lp.QueryEvals[1]).
		Add(&wantQ, &luGamma)
	cQQ.C.Sub(&cQQ.C, &wantQ)
	v.cs.Linear = append(v.cs.Linear, cQQ)

	var zero fr.Element
	needCol := 2 * (numVars + 2)
	if cap(v.luColArena) < needCol {
		v.luColArena = make([]fr.Element, needCol)
	}
	luColArena := v.luColArena[:needCol]
	col0 := luColArena[0 : numVars+2 : numVars+2]
	col0[0], col0[1] = zero, zero
	copy(col0[2:], qQCopy)
	col1 := luColArena[numVars+2 : 2*(numVars+2) : 2*(numVars+2)]
	col1[0], col1[1] = zero, one
	copy(col1[2:], qQCopy)

	v.claims = append(v.claims,
		Claim{Oracle: OracleLuQ, OracleIdx: 0, Point: qQCopy, Value: lp.QueryEvals[0]},
		Claim{Oracle: OracleLuQ, OracleIdx: 1, Point: qQCopy, Value: lp.QueryEvals[1]},
		Claim{Oracle: OracleW, Point: col0, Value: lp.QueryEvals[2]},
		Claim{Oracle: OracleW, Point: col1, Value: lp.QueryEvals[3]},
	)

	// Verify table GKR tree.
	qT, cTP, cTQ, err := v.verifyLookupTree(tr, tape, tableVars, "lookup/t", lp.TableLayers, pT0, qT0)
	if err != nil {
		return err
	}
	if cap(v.luTBuf) < tableVars {
		v.luTBuf = make([]fr.Element, tableVars)
	}
	qTCopy := v.luTBuf[:tableVars]
	copy(qTCopy, qT)

	// Table leaf check.
	tr.AppendElements("lookup/t/evals", lp.TableEvals[:]...)
	maskedMBuf := [1]fr.Element{lp.MaskedM}
	tr.AppendElements("lookup/t/masked_m", maskedMBuf[:]...)

	padIdx := tape.Used()
	mAff := tape.Unmask(lp.MaskedM)
	var minusOne fr.Element
	minusOne.SetOne().Neg(&minusOne)
	l2 := [2]fr.Element{one, minusOne}
	m2 := [2]cbip.Affine{cTP, mAff}
	v.cs.Linear = append(v.cs.Linear, tape.Combination(l2[:], m2[:]))

	var wantT fr.Element
	wantT.Mul(&luBeta, &lp.TableEvals[2]).
		Add(&wantT, &lp.TableEvals[1]).
		Mul(&wantT, &luBeta).
		Add(&wantT, &lp.TableEvals[0]).
		Add(&wantT, &luGamma)
	cTQ.C.Sub(&cTQ.C, &wantT)
	v.cs.Linear = append(v.cs.Linear, cTQ)

	v.claims = append(v.claims,
		Claim{Oracle: OracleLuT, OracleIdx: 0, Point: qTCopy, Value: lp.TableEvals[0]},
		Claim{Oracle: OracleLuT, OracleIdx: 1, Point: qTCopy, Value: lp.TableEvals[1]},
		Claim{Oracle: OracleLuT, OracleIdx: 2, Point: qTCopy, Value: lp.TableEvals[2]},
		Claim{Oracle: OracleW, Point: qTCopy, Value: lp.MaskedM, Blinded: true, PadIdx: padIdx},
	)

	return tape.Err()
}

func (v *verifierSide) verifyLookupTree(
	tr sumcheck.Challenger,
	tape *cbip.Tape,
	depth int,
	prefix string,
	layers []LookupLayer,
	cP, cQ cbip.Affine,
) ([]fr.Element, cbip.Affine, cbip.Affine, error) {
	var one, minusOne fr.Element
	one.SetOne()
	minusOne.Neg(&one)

	lblLambda := prefix + "/lambda"
	lblLayer := prefix + "/layer"
	lblT := prefix + "/t"
	if cap(v.luZBuf) < depth {
		v.luZBuf = make([]fr.Element, 0, depth)
	}
	z := v.luZBuf[:0]
	for i := range depth {
		lambda := tr.Challenge(lblLambda)
		l2 := [2]fr.Element{one, lambda}
		m2 := [2]cbip.Affine{cP, cQ}
		claim := tape.Combination(l2[:], m2[:])

		l := &layers[i]
		r := v.layerRBuf[:i]
		if i > 0 {
			var err error
			claim, err = cbip.VerifyRoundsInto(r, tr, tape, claim, 3, l.Rounds)
			if err != nil {
				return nil, cbip.Affine{}, cbip.Affine{}, err
			}
		}

		mpL := tape.Unmask(l.Vals[0])
		mpR := tape.Unmask(l.Vals[1])
		mqL := tape.Unmask(l.Vals[2])
		mqR := tape.Unmask(l.Vals[3])
		mu1 := tape.Unmask(l.Vals[4])
		mu2 := tape.Unmask(l.Vals[5])
		mu3 := tape.Unmask(l.Vals[6])
		tr.AppendElements(lblLayer, l.Vals[:]...)

		v.cs.Mult = append(v.cs.Mult,
			[3]cbip.Affine{mpL, mqR, mu1},
			[3]cbip.Affine{mpR, mqL, mu2},
			[3]cbip.Affine{mqL, mqR, mu3},
		)

		eq := one
		if i > 0 {
			eq = polynomial.EvalEq(z, r)
		}
		var eqLambda fr.Element
		eqLambda.Mul(&eq, &lambda)
		l4 := [4]fr.Element{eq, eq, eqLambda, minusOne}
		m4 := [4]cbip.Affine{mu1, mu2, mu3, claim}
		v.cs.Linear = append(v.cs.Linear, tape.Combination(l4[:], m4[:]))

		t := tr.Challenge(lblT)
		var oneMinusT fr.Element
		oneMinusT.Sub(&one, &t)
		lt := [2]fr.Element{oneMinusT, t}
		mpPair := [2]cbip.Affine{mpL, mpR}
		mqPair := [2]cbip.Affine{mqL, mqR}
		cP = tape.Combination(lt[:], mpPair[:])
		cQ = tape.Combination(lt[:], mqPair[:])

		z = append(v.luZBuf[:0], r...)
		z = append(z, t)
	}

	return z, cP, cQ, nil
}
