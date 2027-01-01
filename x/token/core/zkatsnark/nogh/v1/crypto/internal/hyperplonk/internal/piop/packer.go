/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"math/bits"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/permcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
)

// MinPairedRandomRows is the minimum number of unwired random rows in columns
// a, b, c when PairedGate is enabled (columns a, b, c are opened at r, r_w,
// r_flip, and q_Q = up to 4 points; 6 random rows give full HVZK rank margin).
const MinPairedRandomRows = 6

// SynthLinearOp defines a prover-only synthetic linear accumulator wire:
//
//	values[Dst] = Σ_k Coefs[k] * values[Srcs[k]]
//
// evaluated in topological order right after fastSolveSparseR1CS.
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
	isBool             bool // xa == xb && qO == 0
}

// packRow holds the uncompressed contents of one row before assignment to a
// concrete pair (2k, 2k+1) in the 2^mu domain.
type packRow struct {
	a, b, c, d         int // variable ID or -1
	qL, qR, qM, qO, qC fr.Element
	qLA, qRB, qOC, qD  fr.Element
	luQueryIdx         int // >= 0 if this row carries spec.Queries[luQueryIdx], else -1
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

// tryPackPairedIndex attempts to pack (spr, spec) into a PairedGate (M2+M3)
// Index of target size n = 1<<mu (with table size 1<<kT) using:
//   - Gaussian elimination of fan-out-1 unpinned linear intermediates,
//   - Lookup-query piggybacking onto M2+M3 pairs (row 2k, row 2k+1),
//   - Boolean-row + linear-row pairing, and
//   - Optional col3 (d) slots strictly on the both-free bit-reversed col3 pairs
//     e(2k) ∈ [PadSize, 2^kT), preserving the contiguous uniform blinding tail
//     e ∈ [n/2 + 2^kT, n) of length n/2 - 2^kT.
//
// Returns (idx, true, nil) on success, or (nil, false, nil) if the circuit
// does not fit in 2^mu.
func tryPackPairedIndex(spr *cs.SparseR1CS, spec *nativelookup.Spec, mu, kT int) (*Index, bool, error) {
	n := 1 << mu
	pubPairs := (len(spr.Public) + 1) / 2
	minRandPairs := (MinPairedRandomRows + 1) / 2
	nbLookupPairs := (len(spec.Queries) + 1) / 2

	// Try the smallest sub-domain kQ < mu whose suffix [n - 2^kQ, n) can hold
	// all lookup pairs plus minRandPairs unwired random pairs without overlapping
	// public rows. Shrinks the LogUp-GKR query tree and CBIP pad for both prover
	// and verifier.
	for kQ := 1; kQ < mu; kQ++ {
		nQ := 1 << kQ
		if nQ/2 >= nbLookupPairs+minRandPairs && pubPairs <= (n-nQ)/2 {
			idx, ok, err := tryPackPairedIndexWithKQ(spr, spec, mu, kT, kQ)
			if err != nil || ok {
				return idx, ok, err
			}

			break
		}
	}

	return tryPackPairedIndexWithKQ(spr, spec, mu, kT, mu)
}

func tryPackPairedIndexWithKQ(spr *cs.SparseR1CS, spec *nativelookup.Spec, mu, kT, kQ int) (*Index, bool, error) {
	n := 1 << mu
	nbPublic := len(spr.Public)
	nbOrigWires := max(spr.NbInternalVariables+nbPublic+len(spr.Secret), 1)

	padSize := PadSizeWithLookupsAndQuery(mu, kT, kQ)
	if 1<<kT < padSize || kT > mu-2 {
		return nil, false, nil
	}

	// Reserve the final minRandPairs aligned pairs [nHalf-minRandPairs, nHalf)
	// as unwired random rows for HVZK. Partition the remaining usable pairs
	// k ∈ [pubPairs, nHalf-minRandPairs) into prefix (non-lookup) and suffix
	// (lookup) pools when kQ < mu, or a single pool when kQ == mu.
	pubPairs := (nbPublic + 1) / 2
	nHalf := n >> 1
	minRandPairs := (MinPairedRandomRows + 1) / 2
	usableEnd := nHalf - minRandPairs
	if usableEnd <= pubPairs {
		return nil, false, nil
	}
	nT := 1 << kT
	splitSuffix := kQ < mu
	sfxStart := pubPairs
	if splitSuffix {
		sfxStart = (n - (1 << kQ)) >> 1
	}

	pfxDFree := make([]int, 0, max(0, nT-padSize))
	pfxNonD := make([]int, 0, usableEnd-pubPairs)
	sfxDFree := make([]int, 0, max(0, nT-padSize))
	sfxNonD := make([]int, 0, usableEnd-sfxStart)
	for k := pubPairs; k < usableEnd; k++ {
		eEven := int(bits.Reverse64(uint64(2*k)) >> (64 - mu)) //nolint:gosec // mu <= MaxLogSize
		isDFree := eEven >= padSize && eEven < nT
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

	var maxDPairs int
	if splitSuffix {
		maxDPairs = len(sfxDFree)
	} else {
		maxDPairs = len(pfxDFree)
	}

	// Step 1: Extract quadratic gates and linear equations, and mark pinned wires.
	pinned := make([]bool, nbOrigWires)
	for i := range nbPublic {
		pinned[i] = true
	}
	for _, q := range spec.Queries {
		if q.KeyVID >= nbOrigWires || q.ValVID >= nbOrigWires {
			return nil, false, errors.Errorf("hyperplonk: lookup query wire out of range")
		}
		pinned[q.KeyVID] = true
		pinned[q.ValVID] = true
	}

	var linEqs []*packLinEq
	var boolGates []packQuadGate
	var otherQuads []packQuadGate
	it := spr.GetSparseR1CIterator()
	for c := it.Next(); c != nil; c = it.Next() {
		qM := spr.Coefficients[c.QM]
		qL := spr.Coefficients[c.QL]
		qR := spr.Coefficients[c.QR]
		qO := spr.Coefficients[c.QO]
		qC := spr.Coefficients[c.QC]
		xa, xb, xc := int(c.XA), int(c.XB), int(c.XC)
		if !qM.IsZero() {
			pinned[xa] = true
			pinned[xb] = true
			if !qO.IsZero() {
				pinned[xc] = true
			}
			qg := packQuadGate{
				xa: xa, xb: xb, xc: xc,
				qL: qL, qR: qR, qM: qM, qO: qO, qC: qC,
				isBool: xa == xb && qO.IsZero(),
			}
			if qg.isBool {
				boolGates = append(boolGates, qg)
			} else {
				otherQuads = append(otherQuads, qg)
			}

			continue
		}
		eq := &packLinEq{id: len(linEqs), terms: make(map[int]fr.Element, 3), cst: qC}
		addTerm := func(v int, coef fr.Element) {
			if coef.IsZero() {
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
		addTerm(xa, qL)
		addTerm(xb, qR)
		addTerm(xc, qO)
		if len(eq.terms) > 0 {
			linEqs = append(linEqs, eq)
		} else if !eq.cst.IsZero() {
			// Unsatisfiable constant equation (0 + qC = 0 with qC != 0):
			// fall back to unpacked mode so the contradiction is preserved.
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
		for v := nbPublic + len(spr.Secret); v < nbOrigWires; v++ {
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
			// Deterministic iteration order over e0.terms.
			e0Vars := sortedMapKeys(e0.terms)
			for _, u := range e0Vars {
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
				// Gaussian elimination derived a constant contradiction (0 + c = 0, c != 0):
				// fall back to unpacked mode so unsatisfiability is preserved.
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
			s32[i] = int32(v) //nolint:gosec // bounded by total wires
		}
		cCopy := make([]fr.Element, len(coefs))
		copy(cCopy, coefs)
		synthOps = append(synthOps, SynthLinearOp{Dst: int32(dst), Srcs: s32, Coefs: cCopy}) //nolint:gosec // bounded by total wires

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

	// bindEqOnRow peels terms of eq present in the pair's already-placed slots
	// (own a,b; partner a_f,b_f,c_f) plus optionally 1 extra term into own d
	// (if canUseD) and finishes or writes a synthetic accumulator into own c.
	bindEqOnRow := func(eq *packLinEq, own, partner *packRow, canUseD bool) bool {
		// Slots readable by own: (own.a -> qL), (own.b -> qR), (partner.a -> qLA),
		// (partner.b -> qRB), (partner.c -> qOC if >= 0).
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

		// Optionally pull 1 extra remaining term of eq into own.d.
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
			// Finish eq completely on own without needing own.c!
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
			// Finish eq completely by placing the sole remaining term in own.c!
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

		// Peel totalMatched >= 2 terms into synthetic wire acc placed in own.c.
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

	// End of Phase 1 (lookup pairs). When splitSuffix is active, switch the
	// d-pair budget to the prefix pool for Phase 2 & 3 non-lookup pairs.
	nbSfxPairs := len(pairs)
	sfxDPairsUsed := dPairsUsed
	if splitSuffix {
		if nbSfxPairs > len(sfxDFree)+len(sfxNonD) || sfxDPairsUsed > len(sfxDFree) {
			return nil, false, nil
		}
		dPairsUsed = 0
		maxDPairs = len(pfxDFree)
	}

	// Step 4 (Phase 2): Pack all remaining linear equations, pairing with free
	// boolean gates (a=bit, b=bit, c=free) whenever profitable.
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

			// Try pairing 1 linear row with 1 boolean row:
			//   even = boolean row (a=bit, b=bit, c=extra term for odd!)
			//   odd  = linear row reading (a, b, c, c_flip=even.c, optional d) = 4 or 5 terms!
			if boolCursor < len(boolGates) {
				bRow, _ := popBoolRow()
				lRow := emptyPackRow()
				canD := dPairsUsed < maxDPairs
				useD := false

				if m == 4 || (m == 5 && canD) {
					// Finish eq in 1 linear row + 1 bool row!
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
					// Peel 3 terms (or 4 with d) into synthetic acc in lRow.c:
					// net -2 terms (or -3 with d) for 1 linear row!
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

			// Full M2 (or M2+M3) pair of 2 linear rows:
			//   can finish up to 6 terms (7 with d) or peel 5 terms (6 with d) into acc!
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

	// Step 5 (Phase 3): Collect remaining unpaired boolean gates and other
	// quadratic gates into singleRows, then pair up singleRows.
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
	} else {
		if len(pairs) > len(pfxDFree)+len(pfxNonD) || dPairsUsed > len(pfxDFree) {
			return nil, false, nil
		}
	}

	// Step 6: Assign every packPair to a concrete aligned pair (2k, 2k+1) in [0, n).
	idx := &Index{
		NumVars:         mu,
		NbPublic:        nbPublic,
		Used:            n - 2*minRandPairs, // reserved unwired pairs remain in RandomSlots
		LookupTableVars: kT,
		LookupQueryVars: kQ,
		NbSCSRows:       spr.GetNbConstraints() + nbPublic,
		NbLookupQueries: len(spec.Queries),
		PairedGate:      true,
		NbOrigWires:     nbOrigWires,
		SynthOps:        synthOps,
	}
	idx.InitSynthLevels()
	idx.QL = make(polynomial.MultiLin, n)
	idx.QR = make(polynomial.MultiLin, n)
	idx.QM = make(polynomial.MultiLin, n)
	idx.QO = make(polynomial.MultiLin, n)
	idx.QC = make(polynomial.MultiLin, n)
	idx.QLA = make(polynomial.MultiLin, n)
	idx.QRB = make(polynomial.MultiLin, n)
	idx.QOC = make(polynomial.MultiLin, n)
	idx.QD = make(polynomial.MultiLin, n)
	idx.QLuSel = make(polynomial.MultiLin, n)
	idx.QLuTID = make(polynomial.MultiLin, n)
	idx.LookupRows = make([]int32, len(spec.Queries))
	idx.SlotVar = make([]int32, 4*n)
	for i := range idx.SlotVar {
		idx.SlotVar[i] = -1
	}

	// Public-input rows [0, nbPublic): -a_i + PI_i = 0.
	for i := range nbPublic {
		idx.QL[i] = negOne
		idx.SlotVar[i] = int32(i)
		idx.SlotVar[n+i] = 0
		idx.SlotVar[2*n+i] = 0
	}

	pfxDCur, pfxNDCur := 0, 0
	sfxDCur, sfxNDCur := 0, 0
	writeRow := func(row int, r packRow) {
		idx.QL[row] = r.qL
		idx.QR[row] = r.qR
		idx.QM[row] = r.qM
		idx.QO[row] = r.qO
		idx.QC[row] = r.qC
		idx.QLA[row] = r.qLA
		idx.QRB[row] = r.qRB
		idx.QOC[row] = r.qOC
		idx.QD[row] = r.qD
		if r.a >= 0 {
			idx.SlotVar[row] = int32(r.a) //nolint:gosec // bounded by total wires
		}
		if r.b >= 0 {
			idx.SlotVar[n+row] = int32(r.b) //nolint:gosec // bounded by total wires
		}
		if r.c >= 0 {
			idx.SlotVar[2*n+row] = int32(r.c) //nolint:gosec // bounded by total wires
		}
		if r.d >= 0 {
			idx.SlotVar[3*n+row] = int32(r.d) //nolint:gosec // bounded by total wires
		}
		if r.luQueryIdx >= 0 {
			idx.QLuSel[row] = one
			idx.QLuTID[row].SetUint64(uint64(r.luTID))
			idx.LookupRows[r.luQueryIdx] = int32(row) //nolint:gosec // row < n
		}
	}

	for pi, p := range pairs {
		var k int
		if splitSuffix && pi < nbSfxPairs {
			if p.usesD {
				k = sfxDFree[sfxDCur]
				sfxDCur++
			} else if sfxNDCur < len(sfxNonD) {
				k = sfxNonD[sfxNDCur]
				sfxNDCur++
			} else {
				k = sfxDFree[sfxDCur]
				sfxDCur++
			}
		} else {
			if p.usesD {
				k = pfxDFree[pfxDCur]
				pfxDCur++
			} else if pfxNDCur < len(pfxNonD) {
				k = pfxNonD[pfxNDCur]
				pfxNDCur++
			} else {
				k = pfxDFree[pfxDCur]
				pfxDCur++
			}
		}
		writeRow(2*k, p.even)
		writeRow(2*k+1, p.odd)
	}

	// Build 4-column copy permutation Sigma over SlotVar[0..4*n).
	perm := buildPermFromSlots(idx.SlotVar, nextSynth, n)
	idx.perm = perm
	var serr error
	if idx.Sigma, serr = permcheck.SigmaTable(perm); serr != nil {
		return nil, false, serr
	}

	// Populate unified flat lookup tables (TableID, TableKey, TableVal).
	idx.TableID = make(polynomial.MultiLin, nT)
	idx.TableKey = make(polynomial.MultiLin, nT)
	idx.TableVal = make(polynomial.MultiLin, nT)
	pos := 0
	for _, tbl := range spec.Tables {
		for k, val := range tbl.Entries {
			idx.TableID[pos].SetUint64(uint64(tbl.ID))
			idx.TableKey[pos].SetUint64(uint64(k))
			idx.TableVal[pos].SetUint64(val)
			pos++
		}
	}
	for ; pos < nT; pos++ {
		idx.TableID[pos] = idx.TableID[0]
		idx.TableKey[pos] = idx.TableKey[0]
		idx.TableVal[pos] = idx.TableVal[0]
	}

	if err := idx.InitLookupTables(); err != nil {
		return nil, false, err
	}
	idx.Digest = idx.ComputeDigest()

	return idx, true, nil
}

func sortedMapKeys(m map[int]fr.Element) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)

	return keys
}

// buildPermFromSlots constructs the 4*n wiring permutation over slotVar[0..4*n)
// where slots sharing the same non-negative variable ID form a cycle and
// unwired (-1) slots are fixed points.
func buildPermFromSlots(slotVar []int32, nbVariables, n int) []int {
	first := make([]int, nbVariables)
	prev := make([]int, nbVariables)
	for i := range first {
		first[i] = -1
		prev[i] = -1
	}
	perm := make([]int, 4*n)
	for s := range 4 * n {
		v := int(slotVar[s])
		if v < 0 {
			perm[s] = s

			continue
		}
		if first[v] < 0 {
			first[v] = s
		} else {
			perm[prev[v]] = s
		}
		prev[v] = s
	}
	for v := range nbVariables {
		if first[v] >= 0 {
			perm[prev[v]] = first[v]
		}
	}

	return perm
}

var synthBufPool sync.Pool

func getSynthBuf(n int) []fr.Element {
	if v := synthBufPool.Get(); v != nil {
		if sp, ok := v.(*[]fr.Element); ok && cap(*sp) >= n {
			return (*sp)[:n]
		}
	}

	return make([]fr.Element, n)
}

func putSynthBuf(s []fr.Element) {
	frvec.Clear(s)
	synthBufPool.Put(&s)
}

var (
	frOneConst    = fr.NewElement(1)
	frNegOneConst = func() fr.Element {
		var e fr.Element
		e.SetInt64(-1)

		return e
	}()
)

// InitSynthLevels precomputes topological levels of idx.SynthOps for parallel
// evaluation in WiresFromValuesRotated. If SynthOps is non-topological,
// contains duplicate destinations, or has out-of-range references, synthLevels is
// left nil so WiresFromValuesRotated falls back to sequential evaluation.
func (idx *Index) InitSynthLevels() {
	idx.synthLevels = nil
	nbSynth := len(idx.SynthOps)
	if nbSynth == 0 {
		return
	}
	nbOrig := idx.NbOrigWires
	depths := make([]int, nbSynth)
	seen := make([]bool, nbSynth)
	maxDepth := 0
	for i := range idx.SynthOps {
		op := &idx.SynthOps[i]
		dstOff := int(op.Dst) - nbOrig
		if dstOff < 0 || dstOff >= nbSynth || seen[dstOff] {
			return
		}
		d := 0
		for _, src := range op.Srcs {
			s := int(src)
			if s < 0 {
				return
			}
			if s >= nbOrig {
				srcOff := s - nbOrig
				if srcOff >= nbSynth || !seen[srcOff] {
					return
				}
				if sd := depths[srcOff] + 1; sd > d {
					d = sd
				}
			}
		}
		seen[dstOff] = true
		depths[dstOff] = d
		if d > maxDepth {
			maxDepth = d
		}
	}
	counts := make([]int, maxDepth+1)
	for i := range idx.SynthOps {
		counts[depths[int(idx.SynthOps[i].Dst)-nbOrig]]++
	}
	levels := make([][]int, maxDepth+1)
	for l, c := range counts {
		levels[l] = make([]int, 0, c)
	}
	for i := range idx.SynthOps {
		d := depths[int(idx.SynthOps[i].Dst)-nbOrig]
		levels[d] = append(levels[d], i)
	}
	idx.synthLevels = levels
}

// WiresFromValuesRotated builds the 4*n wire slab (and optional column-last
// rotated slab) directly from solved SparseR1CS wire values for a PairedGate
// Index: evaluates SynthOps in topological order, fills random slots, scatters
// SlotVar into w[0..3] and rotSlab, and computes lookup multiplicities M into
// column 3.
func (idx *Index) WiresFromValuesRotated(slab, rotSlab, origValues []fr.Element) ([4][]fr.Element, error) {
	n := 1 << idx.NumVars
	var w [4][]fr.Element
	if !idx.PairedGate {
		return w, errors.New("hyperplonk: WiresFromValuesRotated requires PairedGate index")
	}
	if len(origValues) < idx.NbOrigWires {
		return w, errors.New("hyperplonk: wire values shorter than circuit")
	}
	if len(slab) != 4*n {
		return w, errors.Errorf("hyperplonk: wire slab must have %d entries", 4*n)
	}
	if rotSlab != nil && len(rotSlab) != 4*n {
		return w, errors.Errorf("hyperplonk: rotated wire slab must have %d entries", 4*n)
	}

	nbOrig := idx.NbOrigWires
	var synthVals []fr.Element
	if nbSynth := len(idx.SynthOps); nbSynth > 0 {
		synthVals = getSynthBuf(nbSynth)
		defer putSynthBuf(synthVals)
		evalOp := func(op *SynthLinearOp) {
			var acc, prod fr.Element
			for k, src := range op.Srcs {
				var val fr.Element
				if s := int(src); s < nbOrig {
					val = origValues[s]
				} else {
					val = synthVals[s-nbOrig]
				}
				c := &op.Coefs[k]
				switch *c {
				case frOneConst:
					acc.Add(&acc, &val)
				case frNegOneConst:
					acc.Sub(&acc, &val)
				default:
					prod.Mul(c, &val)
					acc.Add(&acc, &prod)
				}
			}
			synthVals[int(op.Dst)-nbOrig] = acc
		}
		levels := idx.synthLevels
		if levels != nil && par.Workers() > 1 {
			for _, level := range levels {
				if len(level) >= 256 {
					par.Range(len(level), 64, func(start, end int) {
						for j := start; j < end; j++ {
							evalOp(&idx.SynthOps[level[j]])
						}
					})
				} else {
					for _, opIdx := range level {
						evalOp(&idx.SynthOps[opIdx])
					}
				}
			}
		} else {
			for i := range idx.SynthOps {
				evalOp(&idx.SynthOps[i])
			}
		}
	}

	w[0] = slab[0:n:n]
	w[1] = slab[n : 2*n : 2*n]
	w[2] = slab[2*n : 3*n : 3*n]
	w[3] = slab[3*n : 4*n : 4*n]

	slotVar := idx.SlotVar
	w0, w1, w2, w3 := w[0], w[1], w[2], w[3]

	// When using crypto/rand.Reader, fuse AES-CTR randomness generation into
	// scatterRange so unwired slots receive fresh exact-uniform elements while
	// wired slots are written once without wasted RNG or double memory writes.
	aesStream, err := rnd.NewParallelAESStream()
	if err != nil {
		return w, err
	}
	if aesStream != nil {
		scatterFused := func(start, end int) {
			rw := aesStream.Worker(uint64(start)) //nolint:gosec // start >= 0
			defer rw.Close()
			if rotSlab == nil {
				for i := start; i < end; i++ {
					if v := int(slotVar[i]); v >= 0 {
						if v < nbOrig {
							w0[i] = origValues[v]
						} else {
							w0[i] = synthVals[v-nbOrig]
						}
					} else {
						w0[i] = rw.Next()
					}
					if v := int(slotVar[n+i]); v >= 0 {
						if v < nbOrig {
							w1[i] = origValues[v]
						} else {
							w1[i] = synthVals[v-nbOrig]
						}
					} else {
						w1[i] = rw.Next()
					}
					if v := int(slotVar[2*n+i]); v >= 0 {
						if v < nbOrig {
							w2[i] = origValues[v]
						} else {
							w2[i] = synthVals[v-nbOrig]
						}
					} else {
						w2[i] = rw.Next()
					}
					if v := int(slotVar[3*n+i]); v >= 0 {
						if v < nbOrig {
							w3[i] = origValues[v]
						} else {
							w3[i] = synthVals[v-nbOrig]
						}
					} else {
						w3[i] = rw.Next()
					}
				}

				return
			}
			for i := start; i < end; i++ {
				var a, b, c, d fr.Element
				if v := int(slotVar[i]); v >= 0 {
					if v < nbOrig {
						a = origValues[v]
					} else {
						a = synthVals[v-nbOrig]
					}
				} else {
					a = rw.Next()
				}
				if v := int(slotVar[n+i]); v >= 0 {
					if v < nbOrig {
						b = origValues[v]
					} else {
						b = synthVals[v-nbOrig]
					}
				} else {
					b = rw.Next()
				}
				if v := int(slotVar[2*n+i]); v >= 0 {
					if v < nbOrig {
						c = origValues[v]
					} else {
						c = synthVals[v-nbOrig]
					}
				} else {
					c = rw.Next()
				}
				if v := int(slotVar[3*n+i]); v >= 0 {
					if v < nbOrig {
						d = origValues[v]
					} else {
						d = synthVals[v-nbOrig]
					}
				} else {
					d = rw.Next()
				}
				w0[i], w1[i], w2[i], w3[i] = a, b, c, d
				base := 4 * i
				rotSlab[base], rotSlab[base+1], rotSlab[base+2], rotSlab[base+3] = a, b, c, d
			}
		}
		if n < 2*1024 || par.Workers() <= 1 {
			scatterFused(0, n)
		} else {
			par.Range(n, 1024, scatterFused)
		}
	} else {
		// Custom deterministic test Reader: preserve exact Fill(slab) stream order.
		if err := rnd.Fill(slab); err != nil {
			return w, err
		}
		scatterRange := func(start, end int) {
			if rotSlab == nil {
				for i := start; i < end; i++ {
					if v := int(slotVar[i]); v >= 0 {
						if v < nbOrig {
							w0[i] = origValues[v]
						} else {
							w0[i] = synthVals[v-nbOrig]
						}
					}
					if v := int(slotVar[n+i]); v >= 0 {
						if v < nbOrig {
							w1[i] = origValues[v]
						} else {
							w1[i] = synthVals[v-nbOrig]
						}
					}
					if v := int(slotVar[2*n+i]); v >= 0 {
						if v < nbOrig {
							w2[i] = origValues[v]
						} else {
							w2[i] = synthVals[v-nbOrig]
						}
					}
					if v := int(slotVar[3*n+i]); v >= 0 {
						if v < nbOrig {
							w3[i] = origValues[v]
						} else {
							w3[i] = synthVals[v-nbOrig]
						}
					}
				}

				return
			}
			for i := start; i < end; i++ {
				a, b, c, d := w0[i], w1[i], w2[i], w3[i]
				if v := int(slotVar[i]); v >= 0 {
					if v < nbOrig {
						a = origValues[v]
					} else {
						a = synthVals[v-nbOrig]
					}
					w0[i] = a
				}
				if v := int(slotVar[n+i]); v >= 0 {
					if v < nbOrig {
						b = origValues[v]
					} else {
						b = synthVals[v-nbOrig]
					}
					w1[i] = b
				}
				if v := int(slotVar[2*n+i]); v >= 0 {
					if v < nbOrig {
						c = origValues[v]
					} else {
						c = synthVals[v-nbOrig]
					}
					w2[i] = c
				}
				if v := int(slotVar[3*n+i]); v >= 0 {
					if v < nbOrig {
						d = origValues[v]
					} else {
						d = synthVals[v-nbOrig]
					}
					w3[i] = d
				}
				base := 4 * i
				rotSlab[base], rotSlab[base+1], rotSlab[base+2], rotSlab[base+3] = a, b, c, d
			}
		}
		if n < 2*1024 || par.Workers() <= 1 {
			scatterRange(0, n)
		} else {
			par.Range(n, 1024, scatterRange)
		}
	}

	// Compute lookup multiplicities M[0..nT-1] from idx.LookupRows.
	if idx.LookupTableVars > 0 {
		nT := 1 << idx.LookupTableVars
		nbQ := idx.NbLookupQueries
		workers := par.Workers()
		if nbQ >= 2048 && workers > 1 {
			numShards := min(workers, nbQ/1024)
			hists := getMultHist(numShards * nT)
			defer putMultHist(hists)
			var errMu sync.Mutex
			var firstErr error
			var hasErr atomic.Bool
			shardSize := (nbQ + numShards - 1) / numShards
			par.Range(numShards, 1, func(s0, s1 int) {
				for s := s0; s < s1; s++ {
					qStart := s * shardSize
					qEnd := min(nbQ, qStart+shardSize)
					hist := hists[s*nT : (s+1)*nT]
					for i := qStart; i < qEnd; i++ {
						if hasErr.Load() {
							return
						}
						row := int(idx.LookupRows[i])
						keyFr, valFr := w0[row], w1[row]
						tid := int(idx.queryTIDs[i])
						kb := keyFr.Bits()
						if (kb[1] | kb[2] | kb[3]) != 0 {
							errMu.Lock()
							if firstErr == nil {
								firstErr = errors.Errorf("hyperplonk: lookup query %d key %s is not a uint64", i, keyFr.String())
								hasErr.Store(true)
							}
							errMu.Unlock()

							return
						}
						key := kb[0]
						if key >= uint64(idx.tableLens[tid]) { //nolint:gosec // non-negative length
							errMu.Lock()
							if firstErr == nil {
								firstErr = errors.Errorf("hyperplonk: lookup query %d key %d out of range for table %d (len=%d)", i, key, tid, idx.tableLens[tid])
								hasErr.Store(true)
							}
							errMu.Unlock()

							return
						}
						entryIdx := idx.tableOffsets[tid] + int(key) //nolint:gosec // bounded by tableLens[tid]
						if !valFr.Equal(&idx.TableVal[entryIdx]) {
							errMu.Lock()
							if firstErr == nil {
								firstErr = errors.Errorf("hyperplonk: lookup query %d value mismatch for table %d key %d", i, tid, key)
								hasErr.Store(true)
							}
							errMu.Unlock()

							return
						}
						hist[entryIdx]++
					}
				}
			})
			if firstErr != nil {
				return [4][]fr.Element{}, firstErr
			}
			par.Range(nT, 1024, func(start, end int) {
				for j := start; j < end; j++ {
					var m uint64
					for s := range numShards {
						m += uint64(hists[s*nT+j])
					}
					mr := MultRow(idx.NumVars, idx.LookupTableVars, j)
					var v fr.Element
					if m < uint64(len(smallMontFr)) {
						v = smallMontFr[m]
					} else {
						v.SetUint64(m)
					}
					w3[mr] = v
					if rotSlab != nil {
						rotSlab[4*mr+3] = v
					}
				}
			})
		} else {
			mult := getMultHist(nT)
			defer putMultHist(mult)
			for i := range nbQ {
				row := int(idx.LookupRows[i])
				keyFr, valFr := w0[row], w1[row]
				tid := int(idx.queryTIDs[i])
				kb := keyFr.Bits()
				if (kb[1] | kb[2] | kb[3]) != 0 {
					return [4][]fr.Element{}, errors.Errorf("hyperplonk: lookup query %d key %s is not a uint64", i, keyFr.String())
				}
				key := kb[0]
				if key >= uint64(idx.tableLens[tid]) { //nolint:gosec // non-negative length
					return [4][]fr.Element{}, errors.Errorf("hyperplonk: lookup query %d key %d out of range for table %d (len=%d)", i, key, tid, idx.tableLens[tid])
				}
				entryIdx := idx.tableOffsets[tid] + int(key) //nolint:gosec // bounded by tableLens[tid]
				if !valFr.Equal(&idx.TableVal[entryIdx]) {
					return [4][]fr.Element{}, errors.Errorf("hyperplonk: lookup query %d value mismatch for table %d key %d", i, tid, key)
				}
				mult[entryIdx]++
			}
			for j := range mult {
				mr := MultRow(idx.NumVars, idx.LookupTableVars, j)
				m := uint64(mult[j])
				var v fr.Element
				if m < uint64(len(smallMontFr)) {
					v = smallMontFr[m]
				} else {
					v.SetUint64(m)
				}
				w3[mr] = v
				if rotSlab != nil {
					rotSlab[4*mr+3] = v
				}
			}
		}
	}

	return w, nil
}
