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

// proveLogUpLayerGruen runs a LogUp-GKR layer sumcheck of k > 0 rounds using
// Gruen's trick: factoring eq(z_j, X) out of s(X) = eq(z_j, X)*h(X) lowers the
// inner polynomial h(X) to degree 2:
//
//	g(X) = pL(X)*qR(X) + pR(X)*qL(X) + lambda*qL(X)*qR(X)
//
// requiring only X = 1 and X = ∞ per round (plus X = 0 in the degenerate
// 1 - z_j == 0 case).
func logUpLayerGruenEvalPar(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, half int) (sum1, sumInf fr.Element) {
	if half < 2048 || par.Workers() <= 1 {
		return frvec.LogUpLayerGruenEvalRange(pL, pR, qL, qR, eqRem, lambda, 0, half, half)
	}
	var mu sync.Mutex
	par.Range(half, 1024, func(start, end int) {
		l1, lInf := frvec.LogUpLayerGruenEvalRange(pL, pR, qL, qR, eqRem, lambda, start, end, half)
		mu.Lock()
		sum1.Add(&sum1, &l1)
		sumInf.Add(&sumInf, &lInf)
		mu.Unlock()
	})

	return sum1, sumInf
}

func logUpLayerGruenEvalWithSum0Par(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, half int) (sum0, sum1, sumInf fr.Element) {
	if half < 2048 || par.Workers() <= 1 {
		return frvec.LogUpLayerGruenEvalWithSum0Range(pL, pR, qL, qR, eqRem, lambda, 0, half, half)
	}
	var mu sync.Mutex
	par.Range(half, 2048, func(start, end int) {
		l0, l1, lInf := frvec.LogUpLayerGruenEvalWithSum0Range(pL, pR, qL, qR, eqRem, lambda, start, end, half)
		mu.Lock()
		sum0.Add(&sum0, &l0)
		sum1.Add(&sum1, &l1)
		sumInf.Add(&sumInf, &lInf)
		mu.Unlock()
	})

	return sum0, sum1, sumInf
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

// eqTablePar fills dst (length 1<<len(pt)) with eq(pt, ·), using parallel
// 32-way subtree expansion when len(dst) >= 8192 and workers are available.
func eqTablePar(dst, pt []fr.Element) {
	if len(pt) == 0 {
		dst[0].SetOne()

		return
	}
	const topVars = 5
	if len(pt) < topVars+6 || len(dst) < 8192 || par.Workers() <= 1 {
		dst[0].SetOne()
		frvec.Eq(dst, pt)

		return
	}
	var topBuf [1 << topVars]fr.Element
	topBuf[0].SetOne()
	frvec.Eq(topBuf[:], pt[:topVars])
	subSize := 1 << (len(pt) - topVars)
	rest := pt[topVars:]
	par.Range(1<<topVars, 1, func(start, end int) {
		for k := start; k < end; k++ {
			sub := dst[k*subSize : (k+1)*subSize]
			sub[0] = topBuf[k]
			frvec.Eq(sub, rest)
		}
	})
}

// innerProd4Par computes dst[k] = <polys[k], eq> for k in 0..3 using chunked
// work-stealing across all available workers.
func innerProd4Par(dst *[4]fr.Element, polys [4][]fr.Element, eq []fr.Element) {
	n := len(eq)
	if n < 2048 || par.Workers() <= 1 {
		for k := range 4 {
			dst[k] = frvec.InnerProd(polys[k], eq)
		}

		return
	}
	var mu sync.Mutex
	var acc [4]fr.Element
	par.Range(n, 1024, func(start, end int) {
		eqSub := eq[start:end]
		l0 := frvec.InnerProd(polys[0][start:end], eqSub)
		l1 := frvec.InnerProd(polys[1][start:end], eqSub)
		l2 := frvec.InnerProd(polys[2][start:end], eqSub)
		l3 := frvec.InnerProd(polys[3][start:end], eqSub)
		mu.Lock()
		acc[0].Add(&acc[0], &l0)
		acc[1].Add(&acc[1], &l1)
		acc[2].Add(&acc[2], &l2)
		acc[3].Add(&acc[3], &l3)
		mu.Unlock()
	})
	*dst = acc
}

func proveLogUpLayerGruen(
	tr sumcheck.Challenger,
	tape *cbip.Tape,
	pL, pR, qL, qR []fr.Element,
	z []fr.Element,
	lambda, initClaim fr.Element,
	eqBuf, pointDst []fr.Element,
	roundsDst [][]fr.Element,
	evalsDst []fr.Element,
) ([][]fr.Element, []fr.Element, fr.Element, fr.Element, fr.Element, fr.Element) {
	k := len(z)
	var sufArr [32][]fr.Element
	var suffixes [][]fr.Element
	if k <= len(sufArr) {
		suffixes = sufArr[:k]
	} else {
		suffixes = make([][]fr.Element, k)
	}
	buildEqSuffixes(suffixes, eqBuf[:1<<k], z)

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

	for j := range k {
		half := len(pL) / 2
		eqRem := suffixes[j]
		zj := z[j]
		var oneMinusZ fr.Element
		oneMinusZ.Sub(&one, &zj)
		needSum0 := oneMinusZ.IsZero()

		var sum0, sum1, sumInf fr.Element
		if !needSum0 {
			if half < 1024 || par.Workers() <= 1 {
				sum1, sumInf = frvec.LogUpLayerGruenEval(pL, pR, qL, qR, eqRem, lambda, half)
			} else {
				sum1, sumInf = logUpLayerGruenEvalPar(pL, pR, qL, qR, eqRem, lambda, half)
			}
		} else {
			if half < 2*2048 || par.Workers() <= 1 {
				sum0, sum1, sumInf = frvec.LogUpLayerGruenEvalWithSum0(pL, pR, qL, qR, eqRem, lambda, half)
			} else {
				sum0, sum1, sumInf = logUpLayerGruenEvalWithSum0Par(pL, pR, qL, qR, eqRem, lambda, half)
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

		if half < 2*2048 || par.Workers() <= 1 {
			pL = frvec.Fold(pL, rj)
			pR = frvec.Fold(pR, rj)
			qL = frvec.Fold(qL, rj)
			qR = frvec.Fold(qR, rj)
		} else {
			pL, pR, qL, qR = fold4Par(pL, pR, qL, qR, rj, half)
		}
	}

	return rounds, point, pL[0], pR[0], qL[0], qR[0]
}

// runLookupProver executes the Native LogUp-GKR prover inside run, reusing
// p.buf for all leaf, tree, and layer scratch buffers.
func (p *proverSide) runLookup(tr sumcheck.Challenger, tape *cbip.Tape, proof *Proof) error {
	idx := p.idx
	numVars := idx.NumVars
	tableVars := idx.LookupTableVars
	n := 1 << numVars
	nT := 1 << tableVars

	luBeta := tr.Challenge("lookup/beta")
	luGamma := tr.Challenge("lookup/gamma")

	// Carve all leaf, tree, and layer buffers from p.buf (length >= 26*n).
	off := 0
	qLeafP := p.buf[off : off+n : off+n]
	off += n
	qLeafQ := p.buf[off : off+n : off+n]
	off += n
	qTreeSlabLen := logupgkr.SlabLen(n)
	qTreeSlab := p.buf[off : off+qTreeSlabLen : off+qTreeSlabLen]
	off += qTreeSlabLen

	tLeafP := p.buf[off : off+nT : off+nT]
	off += nT
	tLeafQ := p.buf[off : off+nT : off+nT]
	off += nT
	tTreeSlabLen := logupgkr.SlabLen(nT)
	tTreeSlab := p.buf[off : off+tTreeSlabLen : off+tTreeSlabLen]
	off += tTreeSlabLen

	maxHalf := max(n/2, nT/2)
	eqBuf := p.buf[off : off+maxHalf : off+maxHalf]
	off += maxHalf
	halvesBuf := p.buf[off : off+4*maxHalf : off+4*maxHalf]

	aCol := p.w[0:n]
	bCol := p.w[n : 2*n]
	col3 := p.w[3*n : 4*n]

	logupgkr.BuildLeavesQuery(qLeafP, qLeafQ, idx.QLuSel, idx.QLuTID, aCol, bCol, luBeta, luGamma)
	qTree := logupgkr.BuildInto(qLeafP, qLeafQ, qTreeSlab)

	// Extract multiplicities M[0..nT-1] from column 3 of w.
	mult := tLeafP
	for j := range nT {
		mult[j] = col3[MultRow(numVars, tableVars, j)]
	}
	logupgkr.BuildLeavesTable(tLeafP, tLeafQ, mult, idx.TableID, idx.TableKey, idx.TableVal, luBeta, luGamma)
	tTree := logupgkr.BuildInto(tLeafP, tLeafQ, tTreeSlab)

	lp := &LookupProof{
		QueryLayers: make([]LookupLayer, numVars),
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

	// Query tree GKR layers.
	qQ, err := p.proveLookupTree(tr, tape, qTree, numVars, "lookup/q", lp.QueryLayers, pQ0, qQ0, eqBuf, halvesBuf)
	if err != nil {
		return err
	}

	// Query leaf evaluations in clear (sharing a single eq(qQ) table in halvesBuf[:n]).
	eqQ := halvesBuf[:n]
	eqTablePar(eqQ, qQ)
	qPolys := [4][]fr.Element{idx.QLuSel, idx.QLuTID, aCol, bCol}
	innerProd4Par(&lp.QueryEvals, qPolys, eqQ)
	tr.AppendElements("lookup/q/evals", lp.QueryEvals[:]...)

	// Table tree GKR layers.
	qT, err := p.proveLookupTree(tr, tape, tTree, tableVars, "lookup/t", lp.TableLayers, pT0, qT0, eqBuf, halvesBuf)
	if err != nil {
		return err
	}

	// Table leaf evaluations: preprocessed (TableID, TableKey, TableVal) in clear,
	// witness-dependent multiplicity M(q_T) CBIP-masked (sharing eq(qT) in halvesBuf[:nT]).
	eqT := halvesBuf[:nT]
	eqTablePar(eqT, qT)
	tPolys := [4][]fr.Element{idx.TableID, idx.TableKey, idx.TableVal, mult}
	var tRes [4]fr.Element
	innerProd4Par(&tRes, tPolys, eqT)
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
		pL, pR, qL, qR := logupgkr.HalvesInto(tree.P[i+1], tree.Q[i+1], halvesBuf)

		var vPL, vPR, vQL, vQR fr.Element
		if i == 0 {
			vPL, vPR, vQL, vQR = pL[0], pR[0], qL[0], qR[0]
		} else {
			var layerClaim fr.Element
			layerClaim.Mul(&lambda, &cQ).Add(&layerClaim, &cP)
			rDst := roundsSlab[roundsOff : roundsOff+i : roundsOff+i]
			eDst := evalsSlab[roundsOff*3 : (roundsOff+i)*3 : (roundsOff+i)*3]
			roundsOff += i
			layers[i].Rounds, _, vPL, vPR, vQL, vQR = proveLogUpLayerGruen(
				tr, tape, pL, pR, qL, qR, z, lambda, layerClaim, eqBuf, zBuf[:i], rDst, eDst,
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
	if len(lp.QueryLayers) != numVars || len(lp.TableLayers) != tableVars {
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

	// Verify query GKR tree.
	qQ, cQP, cQQ, err := v.verifyLookupTree(tr, tape, numVars, "lookup/q", lp.QueryLayers, pQ0, qQ0)
	if err != nil {
		return err
	}

	// Copy qQ into dedicated buffer so table tree does not overwrite it.
	if cap(v.luQBuf) < numVars {
		v.luQBuf = make([]fr.Element, numVars)
	}
	qQCopy := v.luQBuf[:numVars]
	copy(qQCopy, qQ)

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

	var zero, one fr.Element
	one.SetOne()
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
