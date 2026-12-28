/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"sort"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/scs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
)

// SynthLinearOp defines a prover-only synthetic linear accumulator wire:
//
//	values[Dst] = Σ_k Coefs[k] * values[Srcs[k]]
//
// evaluated in topological order immediately after SparseR1CS.SolveValues.
type SynthLinearOp struct {
	Dst   int32
	Srcs  []int32
	Coefs []fr.Element
}

type packLinEq struct {
	id    int
	terms map[int]fr.Element
	cst   fr.Element
	dead  bool
}

type packQuadGate struct {
	xa, xb, xc         int
	qL, qR, qM, qO, qC fr.Element
	isBool             bool
}

type packRow struct {
	a, b, c, d         int // wire ID or -1
	qL, qR, qM, qO, qC fr.Element
	qLA, qRB, qOC, qD  fr.Element
	luQueryIdx         int // >= 0 if this row carries spec.Queries[luQueryIdx]
	luTID              uint32
}

type packPair struct {
	even  packRow
	odd   packRow
	usesD bool
}

func emptyPackRow() packRow {
	return packRow{a: -1, b: -1, c: -1, d: -1, luQueryIdx: -1}
}

func sortedMapKeys(m map[int]fr.Element) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)

	return keys
}

// tryPackPairedIndex attempts to pack (spr, spec) into an M2+M3 PairedGate
// Index of size n = 1<<mu (with table sub-domain 1<<kT).
//
// Returns (idx, true, nil) on success, or (nil, false, nil) if the circuit
// does not fit in 2^mu.
func tryPackPairedIndex(spr *scs.SparseR1CS, spec *nativelookup.Spec, mu, kT, minCol3Blinding int) (*Index, bool, error) {
	if mu < 4 || mu > MaxLogSize || spec == nil || len(spec.Tables) == 0 {
		return nil, false, nil
	}
	n := 1 << mu
	pubPairs := (spr.NbPublic + 1) / 2
	minRandPairs := (whir.MinPairedRandomRows + 1) / 2
	nbLookupPairs := (len(spec.Queries) + 1) / 2

	// Try the smallest sub-domain kQ <= mu whose suffix [n - 2^kQ, n - 2*minRandPairs)
	// can hold all lookup pairs without overlapping public rows.
	for kQ := 1; kQ < mu; kQ++ {
		nQ := 1 << kQ
		if nQ/2 >= nbLookupPairs+minRandPairs && pubPairs <= (n-nQ)/2 {
			idx, ok, err := tryPackPairedIndexWithKQ(spr, spec, mu, kT, kQ, minCol3Blinding)
			if err != nil || ok {
				return idx, ok, err
			}

			break
		}
	}

	return tryPackPairedIndexWithKQ(spr, spec, mu, kT, mu, minCol3Blinding)
}

func tryPackPairedIndexWithKQ(spr *scs.SparseR1CS, spec *nativelookup.Spec, mu, kT, kQ, minCol3Blinding int) (*Index, bool, error) {
	n := 1 << mu
	nbPublic := spr.NbPublic
	nbOrigWires := max(spr.NbWires(), 1)
	nT := 1 << kT
	nQ := 1 << kQ
	padCoords := whir.PadSizeWithLookups(mu, kT, kQ)
	col3Blinding := max(whir.MinPairedRandomRows, minCol3Blinding)
	if kQ > mu || kT >= mu || padCoords+col3Blinding+nT > n {
		return nil, false, nil
	}

	pubPairs := (nbPublic + 1) / 2
	nHalf := n >> 1
	minRandPairs := (whir.MinPairedRandomRows + 1) / 2
	usableEnd := nHalf - minRandPairs
	if usableEnd <= pubPairs {
		return nil, false, nil
	}

	splitSuffix := kQ < mu
	sfxStart := pubPairs
	if splitSuffix {
		sfxStart = (n - nQ) >> 1
		if sfxStart < pubPairs {
			return nil, false, nil
		}
	}

	// Column-3 free rows (disjoint from CBIP pad [0, padCoords), contiguous
	// HVZK Round-0 blinding [n-nT-col3Blinding, n-nT), and Mult [n-nT, n)).
	dFreeStart := padCoords
	dFreeEnd := n - nT - col3Blinding

	pfxDFree := make([]int, 0, max(0, (dFreeEnd-dFreeStart)/2))
	pfxNonD := make([]int, 0, usableEnd-pubPairs)
	sfxDFree := make([]int, 0, max(0, (dFreeEnd-dFreeStart)/2))
	sfxNonD := make([]int, 0, usableEnd-sfxStart)
	for k := pubPairs; k < usableEnd; k++ {
		evenRow := 2 * k
		isDFree := evenRow >= dFreeStart && evenRow+1 < dFreeEnd
		if splitSuffix && k >= sfxStart {
			if isDFree {
				sfxDFree = append(sfxDFree, k)
			} else {
				sfxNonD = append(sfxNonD, k)
			}
		} else {
			if isDFree {
				pfxDFree = append(pfxDFree, k)
			} else {
				pfxNonD = append(pfxNonD, k)
			}
		}
	}

	maxDPairs := len(pfxDFree)
	if splitSuffix {
		maxDPairs = len(sfxDFree)
	}

	// Step 1: Extract quadratic gates and linear equations, and mark pinned wires.
	pinned := make([]bool, nbOrigWires)
	for i := range nbPublic {
		pinned[i] = true
	}
	for _, q := range spec.Queries {
		if q.KeyVID < 0 || q.KeyVID >= nbOrigWires || q.ValVID < 0 || q.ValVID >= nbOrigWires {
			return nil, false, errors.New("goldilocks/piop: lookup query wire out of range")
		}
		pinned[q.KeyVID] = true
		pinned[q.ValVID] = true
	}

	var linEqs []*packLinEq
	var boolGates []packQuadGate
	var otherQuads []packQuadGate
	for i := range spr.Constraints {
		g := &spr.Constraints[i]
		if !g.QM.IsZero() {
			if g.XA >= 0 {
				pinned[g.XA] = true
			}
			if g.XB >= 0 {
				pinned[g.XB] = true
			}
			if !g.QO.IsZero() && g.XC >= 0 {
				pinned[g.XC] = true
			}
			qg := packQuadGate{
				xa: g.XA, xb: g.XB, xc: g.XC,
				qL: g.QL, qR: g.QR, qM: g.QM, qO: g.QO, qC: g.QC,
				isBool: g.XA >= 0 && g.XA == g.XB && g.QO.IsZero(),
			}
			if qg.isBool {
				boolGates = append(boolGates, qg)
			} else {
				otherQuads = append(otherQuads, qg)
			}

			continue
		}
		eq := &packLinEq{id: len(linEqs), terms: make(map[int]fr.Element, 3), cst: g.QC}
		addTerm := func(v int, coef fr.Element) {
			if v < 0 || coef.IsZero() {
				return
			}
			cur := eq.terms[v]
			cur.Add(&cur, &coef)
			if cur.IsZero() {
				delete(eq.terms, v)
			} else {
				eq.terms[v] = cur
			}
		}
		addTerm(g.XA, g.QL)
		addTerm(g.XB, g.QR)
		addTerm(g.XC, g.QO)
		if len(eq.terms) > 0 {
			linEqs = append(linEqs, eq)
		} else if !eq.cst.IsZero() {
			return nil, false, nil
		}
	}

	// Step 2: Collapse fan-out-1 unpinned internal linear intermediates.
	varEqs := make([][]int, nbOrigWires)
	for ei, eq := range linEqs {
		for v := range eq.terms {
			varEqs[v] = append(varEqs[v], ei)
		}
	}
	changed := true
	for changed {
		changed = false
		for v := nbPublic + spr.NbSecret; v < nbOrigWires; v++ {
			if pinned[v] {
				continue
			}
			live := varEqs[v][:0]
			for _, ei := range varEqs[v] {
				if !linEqs[ei].dead {
					if _, ok := linEqs[ei].terms[v]; ok {
						live = append(live, ei)
					}
				}
			}
			varEqs[v] = live
			if len(live) != 2 || live[0] == live[1] {
				continue
			}
			e0, e1 := linEqs[live[0]], linEqs[live[1]]
			c0, c1 := e0.terms[v], e1.terms[v]
			var scale, prod fr.Element
			scale.Div(&c1, &c0)
			scale.Neg(&scale)
			for _, u := range sortedMapKeys(e0.terms) {
				cu := e0.terms[u]
				prod.Mul(&scale, &cu)
				cur, existed := e1.terms[u]
				cur.Add(&cur, &prod)
				if cur.IsZero() {
					delete(e1.terms, u)
				} else {
					e1.terms[u] = cur
					if u != v && !existed {
						varEqs[u] = append(varEqs[u], live[1])
					}
				}
			}
			prod.Mul(&scale, &e0.cst)
			e1.cst.Add(&e1.cst, &prod)
			e0.dead = true
			changed = true
		}
	}

	// Rebuild varEqs for surviving linear equations.
	varEqs = make([][]int, nbOrigWires)
	for ei, eq := range linEqs {
		if eq.dead {
			continue
		}
		if len(eq.terms) == 0 {
			if !eq.cst.IsZero() {
				return nil, false, nil
			}
			eq.dead = true

			continue
		}
		for _, v := range sortedMapKeys(eq.terms) {
			varEqs[v] = append(varEqs[v], ei)
		}
	}

	nextSynth := nbOrigWires
	var synthOps []SynthLinearOp
	addSynth := func(srcs []int, coefs []fr.Element) int {
		dst := nextSynth
		nextSynth++
		s32 := make([]int32, len(srcs))
		for i, v := range srcs {
			s32[i] = int32(v) //nolint:gosec // bounded
		}
		cCopy := make([]fr.Element, len(coefs))
		copy(cCopy, coefs)
		synthOps = append(synthOps, SynthLinearOp{Dst: int32(dst), Srcs: s32, Coefs: cCopy}) //nolint:gosec // bounded

		return dst
	}

	var pairs []packPair
	dPairsUsed := 0
	var one, negOne fr.Element
	one.SetOne()
	negOne.Neg(&one)

	// Step 3 (Phase 1): Group lookup queries by (firstKeyEq, firstValEq) and
	// pack them into M2+M3 pairs with piggybacked linear reductions.
	type qItem struct {
		idx, kEq, vEq int
	}
	qItems := make([]qItem, len(spec.Queries))
	for i, q := range spec.Queries {
		ke, ve := -1, -1
		if len(varEqs[q.KeyVID]) > 0 {
			ke = varEqs[q.KeyVID][0]
		}
		if len(varEqs[q.ValVID]) > 0 {
			ve = varEqs[q.ValVID][0]
		}
		qItems[i] = qItem{idx: i, kEq: ke, vEq: ve}
	}
	sort.Slice(qItems, func(i, j int) bool {
		if qItems[i].kEq != qItems[j].kEq {
			return qItems[i].kEq < qItems[j].kEq
		}
		if qItems[i].vEq != qItems[j].vEq {
			return qItems[i].vEq < qItems[j].vEq
		}

		return qItems[i].idx < qItems[j].idx
	})

	bindEqOnRow := func(eq *packLinEq, own, partner *packRow, canUseD bool) bool {
		type slotRef struct {
			wire int
			coef *fr.Element
		}
		cands := []slotRef{
			{own.a, &own.qL},
			{own.b, &own.qR},
			{partner.a, &own.qLA},
			{partner.b, &own.qRB},
		}
		if partner.c >= 0 {
			cands = append(cands, slotRef{partner.c, &own.qOC})
		}

		matched := make([]slotRef, 0, len(cands)+1)
		seen := make(map[int]bool, len(cands)+2)
		for _, s := range cands {
			if s.wire < 0 || seen[s.wire] {
				continue
			}
			if _, ok := eq.terms[s.wire]; ok {
				seen[s.wire] = true
				matched = append(matched, s)
			}
		}
		if len(matched) == 0 {
			return false
		}

		extraD := -1
		rem := len(eq.terms) - len(matched)
		if canUseD && own.d < 0 && rem >= 1 {
			for _, u := range sortedMapKeys(eq.terms) {
				if !seen[u] {
					extraD = u
					seen[u] = true
					rem--

					break
				}
			}
		}

		if rem == 0 {
			for _, s := range matched {
				*s.coef = eq.terms[s.wire]
			}
			if extraD >= 0 {
				own.d = extraD
				own.qD = eq.terms[extraD]
			}
			own.qC = eq.cst
			eq.dead = true

			return extraD >= 0
		}
		if rem == 1 && own.c < 0 {
			var lastU int
			for _, u := range sortedMapKeys(eq.terms) {
				if !seen[u] {
					lastU = u

					break
				}
			}
			for _, s := range matched {
				*s.coef = eq.terms[s.wire]
			}
			if extraD >= 0 {
				own.d = extraD
				own.qD = eq.terms[extraD]
			}
			own.c = lastU
			own.qO = eq.terms[lastU]
			own.qC = eq.cst
			eq.dead = true

			return extraD >= 0
		}

		totalMatched := len(matched)
		if extraD >= 0 {
			totalMatched++
		}
		if totalMatched < 2 || own.c >= 0 {
			return false
		}

		srcs := make([]int, 0, totalMatched)
		coefs := make([]fr.Element, 0, totalMatched)
		for _, s := range matched {
			co := eq.terms[s.wire]
			*s.coef = co
			srcs = append(srcs, s.wire)
			coefs = append(coefs, co)
			delete(eq.terms, s.wire)
		}
		if extraD >= 0 {
			co := eq.terms[extraD]
			own.d = extraD
			own.qD = co
			srcs = append(srcs, extraD)
			coefs = append(coefs, co)
			delete(eq.terms, extraD)
		}
		acc := addSynth(srcs, coefs)
		own.c = acc
		own.qO = negOne
		eq.terms[acc] = one

		return extraD >= 0
	}

	pickBestEq := func(avail []int, exclude int) int {
		bestE, bestCnt := -1, 0
		candSeen := make(map[int]bool, 8)
		for _, w := range avail {
			if w < 0 || w >= len(varEqs) {
				continue
			}
			for _, ei := range varEqs[w] {
				if ei == exclude || candSeen[ei] || linEqs[ei].dead {
					continue
				}
				candSeen[ei] = true
				cnt := 0
				wSeen := make(map[int]bool, len(avail))
				for _, u := range avail {
					if u < 0 || wSeen[u] {
						continue
					}
					wSeen[u] = true
					if _, ok := linEqs[ei].terms[u]; ok {
						cnt++
					}
				}
				if cnt > bestCnt || (cnt == bestCnt && cnt > 0 && bestE >= 0 && len(linEqs[ei].terms) < len(linEqs[bestE].terms)) {
					bestE, bestCnt = ei, cnt
				}
			}
		}

		return bestE
	}

	for i := 0; i < len(qItems); i += 2 {
		q0Idx := qItems[i].idx
		q0 := spec.Queries[q0Idx]
		p := packPair{even: emptyPackRow(), odd: emptyPackRow()}
		p.even.a, p.even.b = q0.KeyVID, q0.ValVID
		p.even.luQueryIdx = q0Idx
		p.even.luTID = uint32(q0.TableID)

		avail := []int{q0.KeyVID, q0.ValVID}
		if i+1 < len(qItems) {
			q1Idx := qItems[i+1].idx
			q1 := spec.Queries[q1Idx]
			p.odd.a, p.odd.b = q1.KeyVID, q1.ValVID
			p.odd.luQueryIdx = q1Idx
			p.odd.luTID = uint32(q1.TableID)
			avail = append(avail, q1.KeyVID, q1.ValVID)
		}

		canD := dPairsUsed < maxDPairs
		eA := pickBestEq(avail, -1)
		if eA >= 0 {
			if bindEqOnRow(linEqs[eA], &p.even, &p.odd, canD) {
				p.usesD = true
			}
			if p.even.c >= 0 {
				avail = append(avail, p.even.c)
			}
		}
		eB := pickBestEq(avail, eA)
		if eB >= 0 {
			if bindEqOnRow(linEqs[eB], &p.odd, &p.even, canD) {
				p.usesD = true
			}
		}
		if p.usesD {
			dPairsUsed++
		}
		pairs = append(pairs, p)
	}

	nbSfxPairs := len(pairs)
	sfxDPairsUsed := dPairsUsed
	if splitSuffix {
		if nbSfxPairs > len(sfxDFree)+len(sfxNonD) || sfxDPairsUsed > len(sfxDFree) {
			return nil, false, nil
		}
		dPairsUsed = 0
		maxDPairs = len(pfxDFree)
	}

	// Step 4 (Phase 2): Pack remaining linear equations, pairing with boolean gates.
	boolCursor := 0
	popBoolRow := func() (packRow, bool) {
		if boolCursor >= len(boolGates) {
			return packRow{}, false
		}
		bg := boolGates[boolCursor]
		boolCursor++
		r := emptyPackRow()
		r.a, r.b, r.c = bg.xa, bg.xb, -1
		r.qL, r.qR, r.qM, r.qO, r.qC = bg.qL, bg.qR, bg.qM, bg.qO, bg.qC

		return r, true
	}

	var singleRows []packRow
	for _, eq := range linEqs {
		if eq.dead || len(eq.terms) == 0 {
			continue
		}
		for !eq.dead && len(eq.terms) > 0 {
			vars := sortedMapKeys(eq.terms)
			m := len(vars)
			if m <= 3 {
				r := emptyPackRow()
				r.a, r.qL = vars[0], eq.terms[vars[0]]
				if m >= 2 {
					r.b, r.qR = vars[1], eq.terms[vars[1]]
				}
				if m >= 3 {
					r.c, r.qO = vars[2], eq.terms[vars[2]]
				}
				r.qC = eq.cst
				singleRows = append(singleRows, r)
				eq.dead = true

				break
			}

			if boolCursor < len(boolGates) {
				bRow, _ := popBoolRow()
				lRow := emptyPackRow()
				canD := dPairsUsed < maxDPairs
				useD := false

				if m == 4 || (m == 5 && canD) {
					lRow.a, lRow.qL = vars[0], eq.terms[vars[0]]
					lRow.b, lRow.qR = vars[1], eq.terms[vars[1]]
					lRow.c, lRow.qO = vars[2], eq.terms[vars[2]]
					bRow.c, lRow.qOC = vars[3], eq.terms[vars[3]]
					if m == 5 {
						lRow.d, lRow.qD = vars[4], eq.terms[vars[4]]
						useD = true
					}
					lRow.qC = eq.cst
					eq.dead = true
				} else {
					kPeel := 3
					if canD {
						kPeel = 4
						useD = true
					}
					srcs := vars[:kPeel]
					coefs := make([]fr.Element, kPeel)
					for i, v := range srcs {
						coefs[i] = eq.terms[v]
						delete(eq.terms, v)
					}
					acc := addSynth(srcs, coefs)
					lRow.a, lRow.qL = srcs[0], coefs[0]
					lRow.b, lRow.qR = srcs[1], coefs[1]
					bRow.c, lRow.qOC = srcs[2], coefs[2]
					if useD {
						lRow.d, lRow.qD = srcs[3], coefs[3]
					}
					lRow.c, lRow.qO = acc, negOne
					eq.terms[acc] = one
				}
				if useD {
					dPairsUsed++
				}
				pairs = append(pairs, packPair{even: bRow, odd: lRow, usesD: useD})

				continue
			}

			canD := dPairsUsed < maxDPairs
			p := packPair{even: emptyPackRow(), odd: emptyPackRow()}
			maxFinish := 6
			if canD {
				maxFinish = 7
			}
			if m <= maxFinish {
				p.even.a, p.even.qL = vars[0], eq.terms[vars[0]]
				p.even.b, p.even.qR = vars[1], eq.terms[vars[1]]
				p.even.c, p.even.qO = vars[2], eq.terms[vars[2]]
				p.odd.a, p.even.qLA = vars[3], eq.terms[vars[3]]
				if m >= 5 {
					p.odd.b, p.even.qRB = vars[4], eq.terms[vars[4]]
				}
				if m >= 6 {
					p.odd.c, p.even.qOC = vars[5], eq.terms[vars[5]]
				}
				if m == 7 {
					p.even.d, p.even.qD = vars[6], eq.terms[vars[6]]
					p.usesD = true
					dPairsUsed++
				}
				p.even.qC = eq.cst
				eq.dead = true
			} else {
				kPeel := 5
				if canD {
					kPeel = 6
					p.usesD = true
					dPairsUsed++
				}
				srcs := vars[:kPeel]
				coefs := make([]fr.Element, kPeel)
				for i, v := range srcs {
					coefs[i] = eq.terms[v]
					delete(eq.terms, v)
				}
				acc := addSynth(srcs, coefs)
				p.even.a, p.even.qL = srcs[0], coefs[0]
				p.even.b, p.even.qR = srcs[1], coefs[1]
				p.even.c, p.even.qO = acc, negOne
				p.odd.a, p.even.qLA = srcs[2], coefs[2]
				p.odd.b, p.even.qRB = srcs[3], coefs[3]
				p.odd.c, p.even.qOC = srcs[4], coefs[4]
				if kPeel == 6 {
					p.even.d, p.even.qD = srcs[5], coefs[5]
				}
				eq.terms[acc] = one
			}
			pairs = append(pairs, p)
		}
	}

	// Step 5 (Phase 3): Remaining unpaired boolean & quad gates.
	for boolCursor < len(boolGates) {
		r, _ := popBoolRow()
		singleRows = append(singleRows, r)
	}
	for _, qg := range otherQuads {
		r := emptyPackRow()
		r.a, r.b = qg.xa, qg.xb
		if !qg.qO.IsZero() {
			r.c = qg.xc
		}
		r.qL, r.qR, r.qM, r.qO, r.qC = qg.qL, qg.qR, qg.qM, qg.qO, qg.qC
		singleRows = append(singleRows, r)
	}
	for i := 0; i < len(singleRows); i += 2 {
		p := packPair{even: singleRows[i], odd: emptyPackRow()}
		if i+1 < len(singleRows) {
			p.odd = singleRows[i+1]
		}
		pairs = append(pairs, p)
	}

	if splitSuffix {
		nbPfxPairs := len(pairs) - nbSfxPairs
		if nbPfxPairs > len(pfxDFree)+len(pfxNonD) || dPairsUsed > len(pfxDFree) {
			return nil, false, nil
		}
	} else if len(pairs) > len(pfxDFree)+len(pfxNonD) || dPairsUsed > len(pfxDFree) {
		return nil, false, nil
	}

	// Step 6: Materialize aligned (2k, 2k+1) rows into Index.
	ql := make([]fr.Element, n)
	qr := make([]fr.Element, n)
	qm := make([]fr.Element, n)
	qo := make([]fr.Element, n)
	qc := make([]fr.Element, n)
	qLA := make([]fr.Element, n)
	qRB := make([]fr.Element, n)
	qOC := make([]fr.Element, n)
	qD := make([]fr.Element, n)
	qTbl := make([]fr.Element, n)
	qActive := make([]fr.Element, n)
	lTbl := make([]fr.Element, n)
	lKey := make([]fr.Element, n)
	lVal := make([]fr.Element, n)
	slotVar := make([]int32, 4*n)
	for i := range slotVar {
		slotVar[i] = -1
	}

	// Public-input identity gates in rows [0, nbPublic): 1*w_a - public[i] == 0.
	for i := range nbPublic {
		ql[i] = one
		slotVar[i] = int32(i)
	}

	qStart := n - nQ
	placeRow := func(row int, r packRow) {
		ql[row] = r.qL
		qr[row] = r.qR
		qm[row] = r.qM
		qo[row] = r.qO
		qc[row] = r.qC
		qLA[row] = r.qLA
		qRB[row] = r.qRB
		qOC[row] = r.qOC
		qD[row] = r.qD
		if r.a >= 0 {
			slotVar[row] = int32(r.a) //nolint:gosec // bounded
		}
		if r.b >= 0 {
			slotVar[n+row] = int32(r.b) //nolint:gosec // bounded
		}
		if r.c >= 0 {
			slotVar[2*n+row] = int32(r.c) //nolint:gosec // bounded
		}
		if r.d >= 0 {
			slotVar[3*n+row] = int32(r.d) //nolint:gosec // bounded
		}
		if r.luQueryIdx >= 0 {
			qIdx := row - qStart
			qTbl[qIdx].SetUint64(uint64(r.luTID))
			qActive[qIdx] = one
		}
	}

	assignPool := func(batch []packPair, dPool, nonDPool []int) {
		dCur, ndCur := 0, 0
		for _, p := range batch {
			var k int
			if p.usesD {
				k = dPool[dCur]
				dCur++
			} else if ndCur < len(nonDPool) {
				k = nonDPool[ndCur]
				ndCur++
			} else {
				k = dPool[dCur]
				dCur++
			}
			placeRow(2*k, p.even)
			placeRow(2*k+1, p.odd)
		}
	}
	if splitSuffix {
		assignPool(pairs[:nbSfxPairs], sfxDFree, sfxNonD)
		assignPool(pairs[nbSfxPairs:], pfxDFree, pfxNonD)
	} else {
		assignPool(pairs, pfxDFree, pfxNonD)
	}

	// Populate static lookup table entries in [0, numT).
	tableOffset := make([]int, len(spec.Tables))
	pos := 0
	for tIdx, tbl := range spec.Tables {
		tableOffset[tIdx] = pos
		for k, v := range tbl.Entries {
			lTbl[pos].SetUint64(uint64(tbl.ID))
			lKey[pos].SetUint64(uint64(k))
			lVal[pos].SetUint64(v)
			pos++
		}
	}

	// Build copy-constraint permutation Sigma over ALL 4*n positions (including
	// any col-3 d slots wired via slotVar[3*n..4*n)).
	sigma := make([]fr.Element, 4*n)
	for i := range 4 * n {
		sigma[i].SetUint64(uint64(i))
	}
	firstPos := make([]int, nextSynth)
	prevPos := make([]int, nextSynth)
	for i := range firstPos {
		firstPos[i] = -1
		prevPos[i] = -1
	}
	for p := range 4 * n {
		vid := int(slotVar[p])
		if vid < 0 {
			continue
		}
		if firstPos[vid] < 0 {
			firstPos[vid] = p
			prevPos[vid] = p
		} else {
			sigma[prevPos[vid]].SetUint64(uint64(p))
			prevPos[vid] = p
		}
	}
	for vid := range nextSynth {
		if firstPos[vid] >= 0 {
			sigma[prevPos[vid]].SetUint64(uint64(firstPos[vid]))
		}
	}

	idx := &Index{
		NumVars:         mu,
		NbPublic:        nbPublic,
		Used:            n - 2*minRandPairs,
		QL:              ql,
		QR:              qr,
		QM:              qm,
		QO:              qo,
		QC:              qc,
		Sigma:           sigma,
		PairedGate:      true,
		QLA:             qLA,
		QRB:             qRB,
		QOC:             qOC,
		QD:              qD,
		SynthOps:        synthOps,
		TotalWires:      nextSynth,
		LookupQueryVars: kQ,
		LookupTableVars: kT,
		LookupSpec:      spec,
		QTbl:            qTbl,
		QActive:         qActive,
		LTbl:            lTbl,
		LKey:            lKey,
		LVal:            lVal,
		tableOffset:     tableOffset,
		SlotVar:         slotVar,
	}
	idx.Digest = idx.computeDigest()

	return idx, true, nil
}
