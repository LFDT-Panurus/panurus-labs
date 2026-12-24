/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package sumcheck implements the sumcheck protocol and the zerocheck built
// on it, over the bn254 scalar field.
//
// Claim proven: Σ_{b ∈ {0,1}^μ} g(T₁(b), …, T_k(b)) = H, where T₁, …, T_k are
// multilinear polynomials given by their tables on the hypercube and g is a
// polynomial of total degree ≤ d. The summand p(X) = g(T₁(X), …, T_k(X)) then
// has degree ≤ d in each variable.
//
// Protocol (Thaler, "Proofs, Arguments, and Zero-Knowledge", §4.1; HyperPlonk,
// ePrint 2022/1355, §3.1). In round i = 1..μ the prover sends
//
//	sᵢ(X) = Σ_{b ∈ {0,1}^(μ−i)} p(r₁, …, r_{i−1}, X, b),
//
// the verifier checks sᵢ(0) + sᵢ(1) = current claim, draws rᵢ, and the claim
// becomes sᵢ(rᵢ). After round μ the claim must equal p(r₁, …, r_μ); that last
// check needs the values T_j(r) and is left to the caller.
//
// Soundness error ≤ μ·d/|F| (Thaler Prop. 4.1; HyperPlonk Thm 3.1). The proof
// also gives round-by-round soundness with error d/|F| per round: the state
// "claim ≠ true partial sum" is left only if sᵢ(rᵢ) agrees with the true
// polynomial at rᵢ although the two differ (docs/hyperplonk/THEORY.md, H5).
//
// Design choices and their justification:
//
//   - Variable order: X₁ is bound first. This matches gnark-crypto's MultiLin
//     (Fold fixes X₁; table index Σ bᵢ·2^(μ−i)) and WHIR's folding, where
//     Fold(f, α) encodes f̂(α, X₂, …) (ePrint 2024/1586, Claim 4.15).
//   - Message format: sᵢ is sent as its d+1 values at 0, 1, …, d. A polynomial
//     of degree ≤ d is determined by d+1 values, so the degree bound, which
//     the soundness proof needs, holds for every message the verifier can
//     parse; the verifier rejects any other length.
package sumcheck

import (
	"math/bits"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// Challenger is the Fiat–Shamir transcript as the protocol sees it.
type Challenger interface {
	AppendElements(label string, xs ...fr.Element)
	Challenge(label string) fr.Element
}

// Gate is the polynomial g. Eval must be a polynomial of total degree at most
// Degree in its inputs; the prover's messages are wrong otherwise.
// EvalRange, if non-nil, is an optional specialized inner loop that accumulates
// s(startT..Degree) for b ∈ [start, end) into local[0 : Degree+1-startT].
type Gate struct {
	Degree    int
	Eval      func(vals []fr.Element) fr.Element
	EvalRange func(tables []polynomial.MultiLin, start, end, half, startT int, local []fr.Element)
}

// Proof holds, for each round i, the values sᵢ(0), sᵢ(1), …, sᵢ(d).
type Proof struct {
	Rounds [][]fr.Element
}

var (
	// ErrRoundCount is returned when a sumcheck proof has a different number of rounds than numVars.
	ErrRoundCount = errors.New("sumcheck: wrong number of rounds")
	// ErrRoundLength is returned when a round message does not have degree+1 evaluations.
	ErrRoundLength = errors.New("sumcheck: round message has the wrong number of values")
	// ErrRoundSum is returned when s(0) + s(1) disagrees with the running claim.
	ErrRoundSum = errors.New("sumcheck: s(0) + s(1) differs from the current claim")
	// ErrFinalCheck is returned when the final claim disagrees with g(vals).
	ErrFinalCheck = errors.New("sumcheck: final claim differs from the value at the challenge point")
)

func bindStatement(tr Challenger, claim fr.Element, numVars, degree int) {
	var mu, d fr.Element
	mu.SetUint64(uint64(numVars)) //nolint:gosec // numVars and degree are small non-negative counts
	d.SetUint64(uint64(degree))   //nolint:gosec // see above
	tr.AppendElements("sumcheck/statement", mu, d, claim)
}

// Prove runs the prover. It returns the proof, the challenge point
// r = (r₁, …, r_μ) and the values T_j(r). The tables are not modified.
func Prove(tr Challenger, claim fr.Element, tables []polynomial.MultiLin, g Gate) (Proof, []fr.Element, []fr.Element, error) {
	if len(tables) == 0 {
		return Proof{}, nil, nil, errors.New("sumcheck: no tables")
	}
	size := len(tables[0])
	if size == 0 || size&(size-1) != 0 {
		return Proof{}, nil, nil, errors.New("sumcheck: table size must be a power of two")
	}
	for _, t := range tables {
		if len(t) != size {
			return Proof{}, nil, nil, errors.New("sumcheck: tables differ in size")
		}
	}
	if g.Degree < 1 || g.Eval == nil {
		return Proof{}, nil, nil, errors.New("sumcheck: gate needs degree ≥ 1 and an evaluation function")
	}
	numVars := bits.TrailingZeros(uint(size))

	work := make([]polynomial.MultiLin, len(tables))
	for j := range tables {
		work[j] = tables[j].Clone()
	}

	bindStatement(tr, claim, numVars, g.Degree)
	rounds, point := ProveRounds(tr, work, g, numVars)

	final := make([]fr.Element, len(work))
	for j := range work {
		final[j] = work[j][0]
	}

	return Proof{Rounds: rounds}, point, final, nil
}

// ProveRounds runs k sumcheck rounds on tables of equal power-of-two size
// ≥ 2^k and returns the round messages and the challenges. The tables are
// folded in place: afterwards tables[j] is T_j(r₁, …, r_k, ·).
//
// It does not bind any statement; the caller is responsible for what the
// transcript contains before the first round. WHIR uses it to interleave
// sumcheck rounds with its own messages (ePrint 2024/1586, Construction 5.1).
func ProveRounds(tr Challenger, tables []polynomial.MultiLin, g Gate, k int) ([][]fr.Element, []fr.Element) {
	rounds := make([][]fr.Element, k)
	point := make([]fr.Element, k)
	count := g.Degree + 1
	evalsFlat := make([]fr.Element, k*count)
	for i := range k {
		evals := evalsFlat[i*count : (i+1)*count : (i+1)*count]
		roundEvalsInto(evals, tables, g, 0)
		rounds[i] = evals
		tr.AppendElements("sumcheck/round", evals...)
		point[i] = tr.Challenge("sumcheck/r")
		Fold(tables, point[i])
	}

	return rounds, point
}

// ProveRoundsWithClaim runs k sumcheck rounds for the degree-2 product gate
// f(b)*w(b) starting from the known running claim Σ_b f(b)*w(b) = claim.
// It computes only s(1) and s(2) via frvec.ProductEval12, derives
// s(0) = claim - s(1), emits the identical [s(0), s(1), s(2)] round message
// to tr, folds both tables in place (fusing round i's fold with round i+1's
// ProductEval12 in L1D-sized tiles), and returns the round messages, the
// challenges, and the updated running claim.
func ProveRoundsWithClaim(tr Challenger, f, w *polynomial.MultiLin, k int, claim fr.Element) ([][]fr.Element, []fr.Element, fr.Element) {
	rounds := make([][]fr.Element, k)
	point := make([]fr.Element, k)
	if k == 0 {
		return rounds, point, claim
	}
	const count = 3
	evalsFlat := make([]fr.Element, k*count)

	// Round 0 evaluation.
	var s1, s2 fr.Element
	{
		ft, wt := *f, *w
		half := len(ft) / 2
		if half < 2*parallelThreshold || par.Workers() <= 1 {
			s1, s2 = frvec.ProductEval12(ft[:half], ft[half:], wt[:half], wt[half:])
		} else {
			var mu sync.Mutex
			par.Range(half, parallelThreshold, func(start, end int) {
				l1, l2 := frvec.ProductEval12(
					ft[start:end], ft[start+half:end+half],
					wt[start:end], wt[start+half:end+half],
				)
				mu.Lock()
				s1.Add(&s1, &l1)
				s2.Add(&s2, &l2)
				mu.Unlock()
			})
		}
	}

	for i := range k {
		var s0 fr.Element
		s0.Sub(&claim, &s1)
		evals := evalsFlat[i*count : (i+1)*count : (i+1)*count]
		evals[0], evals[1], evals[2] = s0, s1, s2
		rounds[i] = evals
		tr.AppendElements("sumcheck/round", evals...)
		r := tr.Challenge("sumcheck/r")
		point[i] = r
		claim = evalQuad(s0, s1, s2, r)
		if i < k-1 {
			s1, s2 = foldPairAndEval12(f, w, r)
		} else {
			foldPair(f, w, r)
		}
	}

	return rounds, point, claim
}

// foldPairAndEval12 folds (f, w) by r in place and immediately evaluates
// ProductEval12 on the folded tables for the next round in L1D-hot 256-elem tiles,
// collapsing two par.Range barriers into one and avoiding DRAM re-reads.
func foldPairAndEval12(f, w *polynomial.MultiLin, r fr.Element) (s1, s2 fr.Element) {
	ft, wt := *f, *w
	half := len(ft) / 2
	nextHalf := half / 2
	runRange := func(start, end int) (l1, l2 fr.Element) {
		for off := start; off < end; off += 2048 {
			tEnd := min(off+2048, end)
			frvec.FoldRange(ft[off:tEnd], ft[half+off:half+tEnd], r)
			frvec.FoldRange(ft[nextHalf+off:nextHalf+tEnd], ft[half+nextHalf+off:half+nextHalf+tEnd], r)
			frvec.FoldRange(wt[off:tEnd], wt[half+off:half+tEnd], r)
			frvec.FoldRange(wt[nextHalf+off:nextHalf+tEnd], wt[half+nextHalf+off:half+nextHalf+tEnd], r)
			p1, p2 := frvec.ProductEval12(
				ft[off:tEnd], ft[nextHalf+off:nextHalf+tEnd],
				wt[off:tEnd], wt[nextHalf+off:nextHalf+tEnd],
			)
			l1.Add(&l1, &p1)
			l2.Add(&l2, &p2)
		}

		return l1, l2
	}
	if nextHalf < 2*parallelThreshold || par.Workers() <= 1 {
		s1, s2 = runRange(0, nextHalf)
	} else {
		var mu sync.Mutex
		par.Range(nextHalf, parallelThreshold, func(start, end int) {
			l1, l2 := runRange(start, end)
			mu.Lock()
			s1.Add(&s1, &l1)
			s2.Add(&s2, &l2)
			mu.Unlock()
		})
	}
	*f = ft[:half]
	*w = wt[:half]

	return s1, s2
}

// evalQuad evaluates the unique degree-≤2 polynomial s with s(0)=s0, s(1)=s1,
// s(2)=s2 at r: s(X) = a·X² + b·X + s0 with a = (s2 − 2·s1 + s0)/2, b = (s1 − s0) − a.
func evalQuad(s0, s1, s2, r fr.Element) fr.Element {
	var a, b, res fr.Element
	a.Double(&s1)
	a.Sub(&s2, &a).Add(&a, &s0).Mul(&a, &lagrangeInvDen[3][0]) // lagrangeInvDen[3][0] = 1/2
	b.Sub(&s1, &s0).Sub(&b, &a)
	res.Mul(&a, &r).Add(&res, &b).Mul(&res, &r).Add(&res, &s0)

	return res
}

func foldPair(f, w *polynomial.MultiLin, r fr.Element) {
	ft, wt := *f, *w
	half := len(ft) / 2
	if half < 4*parallelThreshold || par.Workers() <= 1 {
		frvec.FoldRange(ft[:half], ft[half:], r)
		frvec.FoldRange(wt[:half], wt[half:], r)
	} else {
		par.Range(half, 2*parallelThreshold, func(start, end int) {
			frvec.FoldRange(ft[start:end], ft[start+half:end+half], r)
			frvec.FoldRange(wt[start:end], wt[start+half:end+half], r)
		})
	}
	*f = ft[:half]
	*w = wt[:half]
}

// parallelThreshold is the least number of table rows per goroutine.
const parallelThreshold = 1 << 10

// RoundEvals returns s(0), s(1), …, s(d) for the round polynomial
// s(X) = Σ_b g(T₁(X, b), …, T_k(X, b)) of the tables in their current state.
// The tables are not modified. The sum over b is split across CPUs.
func RoundEvals(tables []polynomial.MultiLin, g Gate) []fr.Element {
	evals := make([]fr.Element, g.Degree+1)
	roundEvalsInto(evals, tables, g, 0)

	return evals
}

// RoundEvalsFrom1 returns s(1), …, s(d) for the round polynomial, skipping
// s(0). Used by masked sumcheck (cbip) where the verifier derives s(0) from
// the running claim.
func RoundEvalsFrom1(tables []polynomial.MultiLin, g Gate) []fr.Element {
	evals := make([]fr.Element, g.Degree)
	roundEvalsInto(evals, tables, g, 1)

	return evals
}

// RoundEvalsFrom1Into writes s(1), …, s(d) into dst (which must have length
// g.Degree and be zeroed).
func RoundEvalsFrom1Into(dst []fr.Element, tables []polynomial.MultiLin, g Gate) {
	roundEvalsInto(dst, tables, g, 1)
}

func evalRangeGeneric(tables []polynomial.MultiLin, g Gate, start, end, half, startT, count int, local []fr.Element) {
	var valsBuf, diffBuf [16]fr.Element
	var vals, diff []fr.Element
	if len(tables) <= len(valsBuf) {
		vals = valsBuf[:len(tables)]
		diff = diffBuf[:len(tables)]
	} else {
		vals = make([]fr.Element, len(tables))
		diff = make([]fr.Element, len(tables))
	}
	// For each assignment b of the remaining variables, the tables are
	// linear in X₁: T(X, b) = T(0, b) + X·(T(1, b) − T(0, b)). Walk
	// X = startT..d by repeated addition and accumulate g.
	for b := start; b < end; b++ {
		if startT == 0 {
			for j := range tables {
				vals[j] = tables[j][b]
				diff[j].Sub(&tables[j][b+half], &tables[j][b])
			}
		} else {
			for j := range tables {
				vals[j] = tables[j][b+half]
				diff[j].Sub(&tables[j][b+half], &tables[j][b])
			}
		}
		for t := range count {
			if t > 0 {
				for j := range vals {
					vals[j].Add(&vals[j], &diff[j])
				}
			}
			v := g.Eval(vals)
			local[t].Add(&local[t], &v)
		}
	}
}

func roundEvalsInto(evals []fr.Element, tables []polynomial.MultiLin, g Gate, startT int) {
	d := g.Degree
	count := d + 1 - startT
	half := len(tables[0]) / 2
	// Fast serial path avoids allocating the closure, mutex, and local buffer
	// whenever par.Range would run inline anyway (small tables or saturated CPUs).
	if half < 2*parallelThreshold || par.Workers() <= 1 {
		if g.EvalRange != nil {
			g.EvalRange(tables, 0, half, half, startT, evals)
		} else {
			evalRangeGeneric(tables, g, 0, half, half, startT, count, evals)
		}

		return
	}
	var mu sync.Mutex
	par.Range(half, parallelThreshold, func(start, end int) {
		var localBuf [8]fr.Element
		var local []fr.Element
		if count <= len(localBuf) {
			local = localBuf[:count]
		} else {
			local = make([]fr.Element, count)
		}
		if g.EvalRange != nil {
			g.EvalRange(tables, start, end, half, startT, local)
		} else {
			evalRangeGeneric(tables, g, start, end, half, startT, count, local)
		}
		mu.Lock()
		for t := range evals {
			evals[t].Add(&evals[t], &local[t])
		}
		mu.Unlock()
	})
}

// Fold fixes the first variable of every table to r, in place: afterwards
// tables[j] is T_j(r, ·), of half the size.
func Fold(tables []polynomial.MultiLin, r fr.Element) {
	if len(tables) == 2 {
		foldPair(&tables[0], &tables[1], r)

		return
	}
	workers := par.Workers()
	for j := range tables {
		t := tables[j]
		half := len(t) / 2
		if half < 8*parallelThreshold || workers <= 1 {
			frvec.FoldRange(t[:half], t[half:], r)
		} else {
			par.Range(half, 4*parallelThreshold, func(start, end int) {
				frvec.FoldRange(t[start:end], t[start+half:end+half], r)
			})
		}
		tables[j] = t[:half]
	}
}

// Verify checks the round messages and returns the challenge point r and the
// final claim. The proof is valid only if, in addition, the final claim equals
// g(T₁(r), …, T_k(r)); use CheckFinal once those values are known.
func Verify(tr Challenger, claim fr.Element, numVars, degree int, proof Proof) ([]fr.Element, fr.Element, error) {
	if degree < 1 || numVars < 0 {
		return nil, fr.Element{}, errors.New("sumcheck: invalid parameters")
	}
	if len(proof.Rounds) != numVars {
		return nil, fr.Element{}, ErrRoundCount
	}
	bindStatement(tr, claim, numVars, degree)

	return VerifyRounds(tr, claim, degree, proof.Rounds)
}

// VerifyRounds checks the given round messages against the running claim and
// returns the challenges and the new claim. Counterpart of ProveRounds.
func VerifyRounds(tr Challenger, claim fr.Element, degree int, rounds [][]fr.Element) ([]fr.Element, fr.Element, error) {
	point := make([]fr.Element, len(rounds))
	claim, err := VerifyRoundsInto(point, tr, claim, degree, rounds)
	if err != nil {
		return nil, fr.Element{}, err
	}

	return point, claim, nil
}

// VerifyRoundsInto is VerifyRounds writing the challenges into pointDst (which
// must have len >= len(rounds)) to avoid allocating a slice per call.
func VerifyRoundsInto(pointDst []fr.Element, tr Challenger, claim fr.Element, degree int, rounds [][]fr.Element) (fr.Element, error) {
	if degree < 1 || len(pointDst) < len(rounds) {
		return fr.Element{}, errors.New("sumcheck: invalid parameters")
	}
	for i, evals := range rounds {
		if len(evals) != degree+1 {
			return fr.Element{}, errors.Errorf("round %d: %w", i+1, ErrRoundLength)
		}
		var sum fr.Element
		sum.Add(&evals[0], &evals[1])
		if !sum.Equal(&claim) {
			return fr.Element{}, errors.Errorf("round %d: %w", i+1, ErrRoundSum)
		}
		tr.AppendElements("sumcheck/round", evals...)
		pointDst[i] = tr.Challenge("sumcheck/r")
		claim = interpolate(evals, pointDst[i])
	}

	return claim, nil
}

// CheckFinal is the last verifier check: finalClaim = g(vals), where vals are
// the values T_j(r) obtained from the polynomial oracles.
func CheckFinal(g Gate, vals []fr.Element, finalClaim fr.Element) error {
	v := g.Eval(vals)
	if !v.Equal(&finalClaim) {
		return ErrFinalCheck
	}

	return nil
}

const maxCachedLagrange = 8

// lagrangeInvDen[count][t] = (Π_{j≠t} (t − j))⁻¹ for 1 ≤ count ≤ maxCachedLagrange.
var lagrangeInvDen = func() [maxCachedLagrange + 1][maxCachedLagrange]fr.Element {
	var table [maxCachedLagrange + 1][maxCachedLagrange]fr.Element
	var den, tmp fr.Element
	for count := 1; count <= maxCachedLagrange; count++ {
		for t := range count {
			den.SetOne()
			for j := range count {
				if j == t {
					continue
				}
				tmp.SetInt64(int64(t - j))
				den.Mul(&den, &tmp)
			}
			table[count][t].Inverse(&den)
		}
	}

	return table
}()

// interpolate returns s(x) for the polynomial s of degree ≤ d with
// s(t) = evals[t], t = 0..d (Lagrange):
//
//	s(x) = Σ_t evals[t] · Π_{j≠t} (x − j) / (t − j)
//
// The nodes 0..d are distinct in F because d < char F.
func interpolate(evals []fr.Element, x fr.Element) fr.Element {
	count := len(evals)
	d := count - 1
	cached := count <= maxCachedLagrange
	var res, num, den, term, tmp fr.Element
	for t := 0; t <= d; t++ {
		num.SetOne()
		if cached {
			for j := 0; j <= d; j++ {
				if j == t {
					continue
				}
				tmp.SetInt64(int64(j))
				tmp.Sub(&x, &tmp)
				num.Mul(&num, &tmp)
			}
			term.Mul(&evals[t], &num).Mul(&term, &lagrangeInvDen[count][t])
			res.Add(&res, &term)

			continue
		}
		den.SetOne()
		for j := 0; j <= d; j++ {
			if j == t {
				continue
			}
			tmp.SetInt64(int64(j))
			tmp.Sub(&x, &tmp)
			num.Mul(&num, &tmp)
			tmp.SetInt64(int64(t - j))
			den.Mul(&den, &tmp)
		}
		den.Inverse(&den)
		term.Mul(&evals[t], &num).Mul(&term, &den)
		res.Add(&res, &term)
	}

	return res
}
