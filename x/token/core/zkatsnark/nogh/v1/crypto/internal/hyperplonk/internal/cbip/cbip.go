/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package cbip implements the "commit, blindly interact, prove" way of
// running a sumcheck-based protocol (Feneuil, Provin, Rivain, ePrint
// 2026/2880, §3; docs/hyperplonk/ZK-SECURITY.md, step 2).
//
// The prover has committed to a random pad t ∈ F^τ. Every field element m it
// would send, it sends as m + t_i for a fresh index i. The messages are then
// uniform whatever the witness is (one-time pad). The verifier can no longer
// compute with the messages; instead it computes, for every quantity v it
// would have had, the affine map v̂ : F^τ → F with v̂(t) = v — the masked
// message minus the pad coordinate, and linear operations on such maps. Its
// checks become constraints on t:
//
//   - a check that is affine in the messages becomes a linear constraint
//     v̂(t) = 0;
//   - a product of two message-dependent values becomes a multiplication
//     constraint ψ₁(t)·ψ₂(t) = ψ₃(t), which Linearize (linearize.go) reduces
//     to linear constraints.
//
// The commitment scheme then proves the linear constraints about the
// committed pad. Masking is a bijection on the messages for a fixed t, so
// round-by-round soundness is that of the unmasked protocol (their Lemma 3).
package cbip

import (
	"cmp"
	"slices"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

// Term is one non-zero coefficient Coef·t[Idx] of an Affine map.
type Term struct {
	Idx  int
	Coef fr.Element
}

// Affine is the sparse map t ↦ C + Σ_k terms[k].Coef·t[terms[k].Idx] on F^size.
// terms is kept sorted by strictly increasing Idx.
type Affine struct {
	C     fr.Element
	size  int
	terms []Term
}

// Size returns the pad dimension τ of the affine map.
func (a Affine) Size() int { return a.size }

// Terms returns the sparse non-zero terms of the affine map, sorted by Idx.
func (a Affine) Terms() []Term { return a.terms }

// Constant returns the constant map c on F^size.
func Constant(c fr.Element, size int) Affine {
	return Affine{C: c, size: size}
}

func (a Affine) clone() Affine {
	if len(a.terms) == 0 {
		return Affine{C: a.C, size: a.size}
	}
	t := make([]Term, len(a.terms))
	copy(t, a.terms)

	return Affine{C: a.C, size: a.size, terms: t}
}

func (a *Affine) addTerm(idx int, delta fr.Element) {
	if delta.IsZero() {
		return
	}
	if n := len(a.terms); n == 0 || idx > a.terms[n-1].Idx {
		a.terms = append(a.terms, Term{Idx: idx, Coef: delta})

		return
	}
	pos, found := slices.BinarySearchFunc(a.terms, idx, func(t Term, target int) int {
		return cmp.Compare(t.Idx, target)
	})
	if found {
		a.terms[pos].Coef.Add(&a.terms[pos].Coef, &delta)
		if a.terms[pos].Coef.IsZero() {
			a.terms = slices.Delete(a.terms, pos, pos+1)
		}

		return
	}
	a.terms = slices.Insert(a.terms, pos, Term{Idx: idx, Coef: delta})
}

// SetCoeff sets the coefficient of t[idx] to v.
func (a *Affine) SetCoeff(idx int, v fr.Element) {
	pos, found := slices.BinarySearchFunc(a.terms, idx, func(t Term, target int) int {
		return cmp.Compare(t.Idx, target)
	})
	if found {
		if v.IsZero() {
			a.terms = slices.Delete(a.terms, pos, pos+1)
		} else {
			a.terms[pos].Coef = v
		}

		return
	}
	if !v.IsZero() {
		a.terms = slices.Insert(a.terms, pos, Term{Idx: idx, Coef: v})
	}
}

// Add returns a + b.
func (a Affine) Add(b Affine) Affine {
	var c fr.Element
	c.Add(&a.C, &b.C)
	out := make([]Term, 0, len(a.terms)+len(b.terms))
	i, j := 0, 0
	for i < len(a.terms) && j < len(b.terms) {
		ai, bj := a.terms[i], b.terms[j]
		switch {
		case ai.Idx < bj.Idx:
			out = append(out, ai)
			i++
		case bj.Idx < ai.Idx:
			out = append(out, bj)
			j++
		default:
			var sum fr.Element
			sum.Add(&ai.Coef, &bj.Coef)
			if !sum.IsZero() {
				out = append(out, Term{Idx: ai.Idx, Coef: sum})
			}
			i++
			j++
		}
	}
	out = append(out, a.terms[i:]...)
	out = append(out, b.terms[j:]...)

	return Affine{C: c, size: a.size, terms: out}
}

// Sub returns a − b.
func (a Affine) Sub(b Affine) Affine {
	var c fr.Element
	c.Sub(&a.C, &b.C)
	out := make([]Term, 0, len(a.terms)+len(b.terms))
	i, j := 0, 0
	for i < len(a.terms) && j < len(b.terms) {
		ai, bj := a.terms[i], b.terms[j]
		switch {
		case ai.Idx < bj.Idx:
			out = append(out, ai)
			i++
		case bj.Idx < ai.Idx:
			var neg fr.Element
			neg.Neg(&bj.Coef)
			out = append(out, Term{Idx: bj.Idx, Coef: neg})
			j++
		default:
			var diff fr.Element
			diff.Sub(&ai.Coef, &bj.Coef)
			if !diff.IsZero() {
				out = append(out, Term{Idx: ai.Idx, Coef: diff})
			}
			i++
			j++
		}
	}
	out = append(out, a.terms[i:]...)
	for ; j < len(b.terms); j++ {
		var neg fr.Element
		neg.Neg(&b.terms[j].Coef)
		out = append(out, Term{Idx: b.terms[j].Idx, Coef: neg})
	}

	return Affine{C: c, size: a.size, terms: out}
}

// Scale returns s·a.
func (a Affine) Scale(s fr.Element) Affine {
	if s.IsZero() {
		return Affine{size: a.size}
	}
	var c fr.Element
	c.Mul(&a.C, &s)
	if len(a.terms) == 0 {
		return Affine{C: c, size: a.size}
	}
	out := make([]Term, len(a.terms))
	for i := range a.terms {
		out[i].Idx = a.terms[i].Idx
		out[i].Coef.Mul(&a.terms[i].Coef, &s)
	}

	return Affine{C: c, size: a.size, terms: out}
}

// AddConst returns a + c.
func (a Affine) AddConst(c fr.Element) Affine {
	r := a.clone()
	r.C.Add(&r.C, &c)

	return r
}

// Combination returns Σ_j l[j]·maps[j] on F^size, accumulated sparsely.
func Combination(size int, l []fr.Element, maps []Affine) Affine {
	return combination(nil, size, l, maps)
}

// Combination returns Σ_j l[j]·maps[j], allocating its term slice from the tape's
// arena to avoid per-call heap allocations.
func (tp *Tape) Combination(l []fr.Element, maps []Affine) Affine {
	return combination(tp, tp.size, l, maps)
}

func combination(tp *Tape, size int, l []fr.Element, maps []Affine) Affine {
	var c, x fr.Element
	total := 0
	for j := range maps {
		x.Mul(&maps[j].C, &l[j])
		c.Add(&c, &x)
		if !l[j].IsZero() {
			total += len(maps[j].terms)
		}
	}
	if total == 0 {
		return Affine{C: c, size: size}
	}
	var terms []Term
	if tp != nil {
		terms = tp.allocTerms(total)[:0]
	} else {
		terms = make([]Term, 0, total)
	}
	strictlySorted := true
	lastIdx := -1
	for j := range maps {
		if l[j].IsZero() {
			continue
		}
		lj := &l[j]
		for _, tm := range maps[j].terms {
			x.Mul(&tm.Coef, lj)
			if x.IsZero() {
				continue
			}
			if tm.Idx <= lastIdx {
				strictlySorted = false
			}
			lastIdx = tm.Idx
			terms = append(terms, Term{Idx: tm.Idx, Coef: x})
		}
	}
	if !strictlySorted && len(terms) > 1 {
		slices.SortFunc(terms, func(a, b Term) int {
			return cmp.Compare(a.Idx, b.Idx)
		})
		dst := 0
		for i := 0; i < len(terms); {
			acc := terms[i]
			i++
			for i < len(terms) && terms[i].Idx == acc.Idx {
				acc.Coef.Add(&acc.Coef, &terms[i].Coef)
				i++
			}
			if !acc.Coef.IsZero() {
				terms[dst] = acc
				dst++
			}
		}
		terms = terms[:dst]
	}

	return Affine{C: c, size: size, terms: terms}
}

// Eval returns a(t).
func (a Affine) Eval(t []fr.Element) fr.Element {
	res := a.C
	var x fr.Element
	for i := range a.terms {
		x.Mul(&a.terms[i].Coef, &t[a.terms[i].Idx])
		res.Add(&res, &x)
	}

	return res
}

// ErrTape is returned when a protocol uses more pad coordinates than exist.
var ErrTape = errors.New("cbip: pad exhausted")

// Tape hands out pad coordinates in order. Prover and verifier run the same
// protocol code path, so they consume the same indices.
type Tape struct {
	pad   []fr.Element // prover only
	arena []Term       // verifier only: backing slice for single-term Unmask/Fresh maps
	size  int
	next  int
	err   error
}

// NewProverTape returns a tape over the pad t.
func NewProverTape(pad []fr.Element) *Tape { return &Tape{pad: pad, size: len(pad)} }

// NewVerifierTape returns a tape for a pad of the given length.
func NewVerifierTape(size int) *Tape {
	return &Tape{size: size, arena: make([]Term, 0, max(size*4, 512))}
}

// Reset prepares the tape for a new verifier run of the given pad size,
// reusing its internal term arena.
func (tp *Tape) Reset(size int) {
	tp.pad = nil
	tp.size = size
	tp.next = 0
	tp.err = nil
	if cap(tp.arena) < max(size*4, 512) {
		tp.arena = make([]Term, 0, max(size*4, 512))
	} else {
		tp.arena = tp.arena[:0]
	}
}

func (tp *Tape) allocTerms(n int) []Term {
	if n == 0 {
		return nil
	}
	if cap(tp.arena)-len(tp.arena) < n {
		tp.arena = make([]Term, 0, max(n, max(cap(tp.arena)*2, 512)))
	}
	start := len(tp.arena)
	tp.arena = tp.arena[:start+n]

	return tp.arena[start : start+n : start+n]
}

// Size is the pad length τ.
func (tp *Tape) Size() int { return tp.size }

// Used is the number of coordinates consumed so far.
func (tp *Tape) Used() int { return tp.next }

// Err reports whether the pad was exhausted.
func (tp *Tape) Err() error { return tp.err }

func (tp *Tape) index() int {
	if tp.next >= tp.size {
		tp.err = ErrTape

		return 0
	}
	tp.next++

	return tp.next - 1
}

// Mask is used by the prover: it returns m + t_i for the next index i.
func (tp *Tape) Mask(m fr.Element) fr.Element {
	i := tp.index()
	if tp.err != nil {
		return fr.Element{}
	}
	m.Add(&m, &tp.pad[i])

	return m
}

func (tp *Tape) singleTerm(idx int, coef fr.Element) []Term {
	s := tp.allocTerms(1)
	s[0] = Term{Idx: idx, Coef: coef}

	return s
}

// Unmask is used by the verifier: for a received masked message m̄ it returns
// the map t ↦ m̄ − t_i for the next index i.
func (tp *Tape) Unmask(masked fr.Element) Affine {
	i := tp.index()
	if tp.err != nil {
		return Affine{C: masked, size: tp.size}
	}
	var negOne fr.Element
	negOne.SetOne()
	negOne.Neg(&negOne)

	return Affine{C: masked, size: tp.size, terms: tp.singleTerm(i, negOne)}
}

// Fresh is used by the verifier for a pad coordinate that masks nothing sent:
// it returns the map t ↦ t_i for the next index i. The prover calls Take.
func (tp *Tape) Fresh() Affine {
	i := tp.index()
	if tp.err != nil {
		return Affine{size: tp.size}
	}
	var one fr.Element
	one.SetOne()

	return Affine{size: tp.size, terms: tp.singleTerm(i, one)}
}

// Take is the prover's counterpart of Fresh: it returns t_i.
func (tp *Tape) Take() fr.Element {
	i := tp.index()
	if tp.err != nil {
		return fr.Element{}
	}

	return tp.pad[i]
}

// Constraints collects what the verifier's checks have become.
type Constraints struct {
	Linear []Affine    // each must vanish at t
	Mult   [][3]Affine // ψ₁(t)·ψ₂(t) = ψ₃(t)
}

// maxCachedFactorial is the maximum n for which (n!)⁻¹ is precomputed.
// Lagrange denominator for node j in 0..count-1 is (-1)^(count-1-j) * j! * (count-1-j)!.
const maxCachedFactorial = 128

// invFactorial[n] = (n!)⁻¹ for 0 ≤ n ≤ maxCachedFactorial.
var invFactorial = func() [maxCachedFactorial + 1]fr.Element {
	var fact [maxCachedFactorial + 1]fr.Element
	fact[0].SetOne()
	var tmp fr.Element
	for i := 1; i <= maxCachedFactorial; i++ {
		tmp.SetUint64(uint64(i))
		fact[i].Mul(&fact[i-1], &tmp)
	}
	var inv [maxCachedFactorial + 1]fr.Element
	inv[maxCachedFactorial].Inverse(&fact[maxCachedFactorial])
	for i := maxCachedFactorial; i >= 1; i-- {
		tmp.SetUint64(uint64(i))
		inv[i-1].Mul(&inv[i], &tmp)
	}

	return inv
}()

// maxCachedLagrange is kept for stack buffer sizing in VerifyRounds.
const maxCachedLagrange = 8

// fillLagrange writes the coefficients L_j(x) of the interpolation through the
// nodes first, first+1, …, first+len(out)−1 into out in O(count) field
// multiplications and zero field inversions (for count-1 <= maxCachedFactorial).
func fillLagrange(out []fr.Element, first int, x fr.Element) {
	count := len(out)
	if count == 0 {
		return
	}
	if count == 1 {
		out[0].SetOne()

		return
	}
	var one fr.Element
	one.SetOne()

	// diff[k] = x - (first + k)
	var diffBuf [64]fr.Element
	var diff []fr.Element
	if count <= len(diffBuf) {
		diff = diffBuf[:count]
	} else {
		diff = make([]fr.Element, count)
	}
	var cur fr.Element
	cur.SetInt64(int64(first))
	cur.Sub(&x, &cur)
	diff[0] = cur
	for k := 1; k < count; k++ {
		cur.Sub(&cur, &one)
		diff[k] = cur
	}

	// Prefix products into out: out[j] = Π_{k < j} (x - (first + k)).
	out[0].SetOne()
	for j := 1; j < count; j++ {
		out[j].Mul(&out[j-1], &diff[j-1])
	}

	// Suffix products backwards: suff = Π_{k > j} (x - (first + k)).
	var suff, invDen fr.Element
	suff.SetOne()
	nMinus1 := count - 1
	if nMinus1 <= maxCachedFactorial {
		for j := nMinus1; j >= 0; j-- {
			out[j].Mul(&out[j], &suff)
			invDen.Mul(&invFactorial[j], &invFactorial[nMinus1-j])
			if (nMinus1-j)&1 != 0 {
				invDen.Neg(&invDen)
			}
			out[j].Mul(&out[j], &invDen)
			if j > 0 {
				suff.Mul(&suff, &diff[j])
			}
		}

		return
	}

	// Fallback for count-1 > maxCachedFactorial: compute factorials on the fly
	// with a single batch inversion of (count-1)!.
	fact := make([]fr.Element, count)
	fact[0].SetOne()
	var tmp fr.Element
	for i := 1; i < count; i++ {
		tmp.SetUint64(uint64(i))
		fact[i].Mul(&fact[i-1], &tmp)
	}
	invFact := make([]fr.Element, count)
	invFact[nMinus1].Inverse(&fact[nMinus1])
	for i := nMinus1; i >= 1; i-- {
		tmp.SetUint64(uint64(i))
		invFact[i-1].Mul(&invFact[i], &tmp)
	}
	for j := nMinus1; j >= 0; j-- {
		out[j].Mul(&out[j], &suff)
		invDen.Mul(&invFact[j], &invFact[nMinus1-j])
		if (nMinus1-j)&1 != 0 {
			invDen.Neg(&invDen)
		}
		out[j].Mul(&out[j], &invDen)
		if j > 0 {
			suff.Mul(&suff, &diff[j])
		}
	}
}

// ProveRounds is sumcheck.ProveRounds with masked messages: in each round the
// values s(1), …, s(d) are sent masked; s(0) is not sent, the verifier
// derives it from the running claim. The tables are folded in place.
func ProveRounds(tr sumcheck.Challenger, tape *Tape, tables []polynomial.MultiLin, g sumcheck.Gate, k int) ([][]fr.Element, []fr.Element) {
	rounds := make([][]fr.Element, k)
	point := make([]fr.Element, k)
	deg := g.Degree
	evalsFlat := make([]fr.Element, k*deg)
	for i := range k {
		evals := evalsFlat[i*deg : (i+1)*deg : (i+1)*deg]
		sumcheck.RoundEvalsFrom1Into(evals, tables, g)
		for j := range evals {
			evals[j] = tape.Mask(evals[j])
		}
		rounds[i] = evals
		tr.AppendElements("cbip/round", evals...)
		point[i] = tr.Challenge("cbip/r")
		for j := range tables {
			tables[j].Fold(point[i])
		}
	}

	return rounds, point
}

// VerifyRounds is the verifier's side: from the map of the running claim and
// the masked round messages it returns the challenges and the map of the new
// claim. Nothing is checked here; the check of the final claim is the
// caller's and becomes a constraint.
//
// With ĝ(j) = m̄_j − t_{i_j} for j ≥ 1 and ĝ(0) = claim − ĝ(1), the new claim
// Σ_j L_j(r)·ĝ(j) is
//
//	L₀·claim + (L₁ − L₀)·ĝ(1) + Σ_{j≥2} L_j·ĝ(j).
//
// Each ĝ(j) has one non-zero coefficient, so the claim is updated in place:
// one scaling of its coefficient vector and degree single-coordinate updates
// per round, with no Affine allocated. The claim passed in is not modified.
func VerifyRounds(tr sumcheck.Challenger, tape *Tape, claim Affine, degree int, rounds [][]fr.Element) ([]fr.Element, Affine, error) {
	point := make([]fr.Element, len(rounds))
	claim, err := VerifyRoundsInto(point, tr, tape, claim, degree, rounds)
	if err != nil {
		return nil, Affine{}, err
	}

	return point, claim, nil
}

// VerifyRoundsInto is VerifyRounds writing challenges into pointDst (which must
// have len >= len(rounds)) to avoid per-call slice allocations.
//
// Rather than rescaling every accumulated term by L₀(r_i) in each round
// (O(k²·d) multiplications), it defers term scaling to a single backward
// suffix-product pass at the end (O(n₀ + k·d) multiplications, zero inversions).
func VerifyRoundsInto(pointDst []fr.Element, tr sumcheck.Challenger, tape *Tape, claim Affine, degree int, rounds [][]fr.Element) (Affine, error) {
	nRounds := len(rounds)
	initLen := len(claim.terms)
	buf := tape.allocTerms(initLen + nRounds*degree)
	copy(buf[:initLen], claim.terms)

	var idxBuf [maxCachedLagrange]int
	var idx []int
	if degree+1 <= len(idxBuf) {
		idx = idxBuf[:degree+1]
	} else {
		idx = make([]int, degree+1)
	}
	var lBuf [maxCachedLagrange]fr.Element
	var l []fr.Element
	if degree+1 <= len(lBuf) {
		l = lBuf[:degree+1]
	} else {
		l = make([]fr.Element, degree+1)
	}
	var l0Buf [64]fr.Element
	var l0s []fr.Element
	if nRounds <= len(l0Buf) {
		l0s = l0Buf[:nRounds]
	} else {
		l0s = make([]fr.Element, nRounds)
	}

	firstIdx := tape.next
	lastZero := -1
	claimC := claim.C
	var coef, negCoef, x fr.Element
	for i, masked := range rounds {
		if len(masked) != degree {
			return Affine{}, sumcheck.ErrRoundLength
		}
		for j := 1; j <= degree; j++ {
			idx[j] = tape.index()
		}
		tr.AppendElements("cbip/round", masked...)
		pointDst[i] = tr.Challenge("cbip/r")
		fillLagrange(l, 0, pointDst[i])
		if tape.Err() != nil {
			continue
		}
		claimC.Mul(&claimC, &l[0])
		l0s[i] = l[0]
		if l[0].IsZero() {
			lastZero = i
		}
		base := initLen + i*degree
		for j := 1; j <= degree; j++ {
			coef = l[j]
			if j == 1 {
				coef.Sub(&coef, &l[0])
			}
			// coef·ĝ(j) = coef·m̄_j − coef·t_{i_j}
			x.Mul(&coef, &masked[j-1])
			claimC.Add(&claimC, &x)
			negCoef.Neg(&coef)
			buf[base+j-1] = Term{Idx: idx[j], Coef: negCoef}
		}
	}
	if tape.Err() != nil {
		return Affine{}, tape.Err()
	}

	if nRounds == 0 {
		return Affine{C: claimC, size: claim.size, terms: buf[:initLen]}, nil
	}

	startRound := max(lastZero, 0)
	var claimScale fr.Element
	claimScale.SetOne()
	for i := nRounds - 1; i >= startRound; i-- {
		base := initLen + i*degree
		if !claimScale.IsOne() {
			for j := range degree {
				buf[base+j].Coef.Mul(&buf[base+j].Coef, &claimScale)
			}
		}
		if i > startRound || lastZero < 0 {
			claimScale.Mul(&claimScale, &l0s[i])
		}
	}

	// Fast path: all surviving terms are already in strictly increasing Idx order.
	if lastZero >= 0 || initLen == 0 || degree == 0 || buf[initLen-1].Idx < firstIdx {
		dst := 0
		if lastZero < 0 {
			for k := range initLen {
				if !claimScale.IsOne() {
					buf[k].Coef.Mul(&buf[k].Coef, &claimScale)
				}
				if !buf[k].Coef.IsZero() {
					buf[dst] = buf[k]
					dst++
				}
			}
		}
		for k := initLen + startRound*degree; k < initLen+nRounds*degree; k++ {
			if !buf[k].Coef.IsZero() {
				buf[dst] = buf[k]
				dst++
			}
		}

		return Affine{C: claimC, size: claim.size, terms: buf[:dst]}, nil
	}

	// Fallback when the input claim already contains pad indices >= firstIdx.
	outBuf := tape.allocTerms(initLen + nRounds*degree)
	dst := 0
	for k := range initLen {
		if !claimScale.IsOne() {
			buf[k].Coef.Mul(&buf[k].Coef, &claimScale)
		}
		if !buf[k].Coef.IsZero() {
			outBuf[dst] = buf[k]
			dst++
		}
	}
	res := Affine{C: claimC, size: claim.size, terms: outBuf[:dst]}
	for k := initLen; k < initLen+nRounds*degree; k++ {
		res.addTerm(buf[k].Idx, buf[k].Coef)
	}

	return res, nil
}
