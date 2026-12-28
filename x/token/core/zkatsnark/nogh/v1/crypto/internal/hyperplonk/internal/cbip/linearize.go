/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package cbip

import (
	"math/bits"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

// Linearization of multiplication constraints (ePrint 2026/2880, §3.2,
// "Linearizing Trace Constraints").
//
// Given m constraints ψ₁ʲ(t)·ψ₂ʲ(t) = ψ₃ʲ(t), j = 1..m:
//
//   - Let p₁, p₂, p₃ interpolate the three families at X = 1..m, with one more
//     condition p₁(m+1) = t* for a fresh pad coordinate t*. The constraints
//     hold iff Z(X) = Π_j (X − j) divides p₁·p₂ − p₃; let q be the quotient,
//     of degree ≤ m − 1.
//   - The prover sends q(1), …, q(m) masked by m fresh pad coordinates.
//   - The verifier draws r outside {1..m}; the prover sends v = p₁(r) in
//     clear. It is uniform, because p₁(r) contains t* with a non-zero
//     coefficient.
//   - With ψ₁, ψ₂, ψ₃, ψ₄ the maps of p₁(r), p₂(r), p₃(r), q(r) (interpolation
//     is linear), two linear constraints replace the m products:
//     ψ₁(t) = v and v·ψ₂(t) − ψ₃(t) − Z(r)·ψ₄(t) = 0.
//
// If some product constraint fails, p₁·p₂ − p₃ − Z·q is a non-zero polynomial
// of degree ≤ 2m − 1 for every q, so the second constraint holds with
// probability at most (2m − 1)/(|F| − m) over r.

// ErrChallenge is returned in the negligible event that the challenge falls
// on an interpolation node.
var ErrChallenge = errors.New("cbip: challenge collides with an interpolation node")

// LinearizationProof holds the prover's messages.
type LinearizationProof struct {
	Quotient []fr.Element // q(1..m), masked
	V        fr.Element   // p₁(r)
}

// PadForLinearization is the number of pad coordinates Linearize uses for m
// multiplication constraints.
func PadForLinearization(m int) int {
	if m == 0 {
		return 0
	}

	return m + 1
}

func drawOutside(tr sumcheck.Challenger, m int) (fr.Element, error) {
	r := tr.Challenge("cbip/linearize")
	if r.IsUint64() && r.Uint64() >= 1 && r.Uint64() <= uint64(m) { //nolint:gosec // m is a small positive count
		return r, ErrChallenge
	}

	return r, nil
}

// interpolate returns the coefficients of the polynomial of degree < len(ys)
// with value ys[j] at first+j.
//
//lint:ignore U1000 used in cbip_test.go
func interpolate(first int, ys []fr.Element) []fr.Element {
	n := len(ys)
	coeffs := make([]fr.Element, n)
	if n == 0 {
		return coeffs
	}
	if n == 1 {
		coeffs[0] = ys[0]

		return coeffs
	}

	// Build P(X) = Π_{k=0..n-1} (X − x_k) in O(n²), where x_k = first + k.
	var prodBuf, invFactBuf [256]fr.Element
	var prod, invFact []fr.Element
	if n < len(prodBuf) {
		prod = prodBuf[:n+1]
		invFact = invFactBuf[:n]
	} else {
		prod = make([]fr.Element, n+1)
		invFact = make([]fr.Element, n)
	}
	prod[0].SetOne()
	var xk, tmp fr.Element
	for k := range n {
		xk.SetInt64(int64(first + k))
		prod[k+1].SetOne()
		for i := k; i >= 1; i-- {
			tmp.Mul(&prod[i], &xk)
			prod[i].Sub(&prod[i-1], &tmp)
		}
		prod[0].Mul(&prod[0], &xk).Neg(&prod[0])
	}

	// Barycentric denominators for consecutive nodes x_j = first + j:
	//   d_j = Π_{k≠j} (j − k) = (−1)^(n−1−j) · j! · (n−1−j)!
	// Compute (n−1)! and invert once, then fill invFact[k] = (k!)⁻¹ in O(n).
	var fact fr.Element
	fact.SetOne()
	for k := 2; k < n; k++ {
		tmp.SetInt64(int64(k))
		fact.Mul(&fact, &tmp)
	}
	invFact[n-1].Inverse(&fact)
	for k := n - 2; k >= 0; k-- {
		tmp.SetInt64(int64(k + 1))
		invFact[k].Mul(&invFact[k+1], &tmp)
	}

	// Accumulate Σ_j w_j · (P(X) / (X − x_j)) via synthetic division in O(n²),
	// where w_j = ys[j] / d_j.
	var xj, w, q fr.Element
	for j := range n {
		if ys[j].IsZero() {
			continue
		}
		w.Mul(&invFact[j], &invFact[n-1-j])
		if (n-1-j)&1 != 0 {
			w.Neg(&w)
		}
		w.Mul(&w, &ys[j])

		xj.SetInt64(int64(first + j))
		q.SetOne()
		coeffs[n-1].Add(&coeffs[n-1], &w)
		for i := n - 2; i >= 0; i-- {
			q.Mul(&q, &xj).Add(&q, &prod[i+1])
			tmp.Mul(&q, &w)
			coeffs[i].Add(&coeffs[i], &tmp)
		}
	}

	return coeffs
}

//lint:ignore U1000 used in cbip_test.go
func evalPoly(coeffs []fr.Element, x fr.Element) fr.Element {
	var res fr.Element
	for i := len(coeffs) - 1; i >= 0; i-- {
		res.Mul(&res, &x).Add(&res, &coeffs[i])
	}

	return res
}

// linPlan caches read-only mathematical constants for ProveLinearization at size m:
//   - w[k]       = 1 / Z'(k+1) = (-1)^(m-1-k) / (k! * (m-1-k)!) for k = 0..m-1
//   - invD[d]    = 1 / d for d = 1..m
//   - harm[j]    = Σ_{k≠j} 1/(j - k) for j = 0..m-1
//   - invFactM   = 1 / m!
//   - dom, kHat  = radix-2 NTT domain of size N = nextPow2(2m-1) and DIF(K)
//     where K[m-1+d] = 1/d for d ∈ [-(m-1), m-1] \ {0}, K[m-1] = 0.
type linPlan struct {
	m        int
	w        []fr.Element
	invD     []fr.Element
	harm     []fr.Element
	invFactM fr.Element
	dom      *fft.Domain
	kHat     []fr.Element
}

var linPlanCache sync.Map // map[int]*linPlan

func getLinPlan(m int) *linPlan {
	if p, ok := linPlanCache.Load(m); ok {
		return p.(*linPlan)
	}
	plan := buildLinPlan(m)
	actual, _ := linPlanCache.LoadOrStore(m, plan)

	return actual.(*linPlan)
}

func buildLinPlan(m int) *linPlan {
	// Batch-compute invFact[k] = 1/k! for k = 0..m and invD[d] = 1/d for d = 1..m
	// using a single field inversion of m!.
	fact := make([]fr.Element, m+1)
	fact[0].SetOne()
	var tmp fr.Element
	for k := 1; k <= m; k++ {
		tmp.SetUint64(uint64(k))
		fact[k].Mul(&fact[k-1], &tmp)
	}
	invFact := make([]fr.Element, m+1)
	invFact[m].Inverse(&fact[m])
	for k := m - 1; k >= 0; k-- {
		tmp.SetUint64(uint64(k + 1))
		invFact[k].Mul(&invFact[k+1], &tmp)
	}

	invD := make([]fr.Element, m+1)
	for d := 1; d <= m; d++ {
		// 1/d = (d-1)! / d!
		invD[d].Mul(&fact[d-1], &invFact[d])
	}

	w := make([]fr.Element, m)
	for k := range m {
		w[k].Mul(&invFact[k], &invFact[m-1-k])
		if (m-1-k)&1 != 0 {
			w[k].Neg(&w[k])
		}
	}

	// Harmonic prefix sums H_t = Σ_{i=1..t} 1/i; harm[j] = H_j - H_{m-1-j}.
	hPrefix := make([]fr.Element, m)
	for t := 1; t < m; t++ {
		hPrefix[t].Add(&hPrefix[t-1], &invD[t])
	}
	harm := make([]fr.Element, m)
	for j := range m {
		harm[j].Sub(&hPrefix[j], &hPrefix[m-1-j])
	}

	plan := &linPlan{
		m:        m,
		w:        w,
		invD:     invD,
		harm:     harm,
		invFactM: invFact[m],
	}

	// Use radix-2 NTT Cauchy convolution for m > 32.
	if m > 32 {
		n := 1 << bits.Len(uint(2*m-2))
		dom := fft.NewDomain(uint64(n)) //nolint:gosec // n is power of two
		kHat := make([]fr.Element, n)
		for d := 1; d < m; d++ {
			kHat[m-1+d] = invD[d]
			kHat[m-1-d].Neg(&invD[d])
		}
		dom.FFT(kHat, fft.DIF, fft.WithNbTasks(1))
		plan.dom = dom
		plan.kHat = kHat
	}

	return plan
}

// ProveLinearization runs the prover for the multiplication constraints whose
// factor values at the pad are a[j]·b[j] = c[j].
//
// Uses the exact L'Hôpital / barycentric Cauchy-convolution identity for
// q(X) = (p₁(X)·p₂(X) − p₃(X)) / Z(X) at X = 1..m:
//
//	p₁(X) = p̃₁(X) + α·Z(X),   α = t*/m! − Σ_{k=1..m} w_k·a_k / (m+1−k)
//	q(j)  = α·b_j + b_j·S_a(j) + a_j·S_b(j) − S_c(j) + w_j·c_j·H(j)
//
// where S_x(j) = Σ_{k≠j} (w_k·x_k) / (j − k) is computed in O(m log m) via
// radix-2 NTT convolution (or directly for m ≤ 32), and v = p₁(r) is evaluated
// in O(m) via fillLagrange.
func ProveLinearization(tr sumcheck.Challenger, tape *Tape, a, b, c []fr.Element) (LinearizationProof, error) {
	m := len(a)
	if m == 0 {
		return LinearizationProof{}, nil
	}
	tStar := tape.Take()
	plan := getLinPlan(m)

	var sa, sb, sc []fr.Element
	var wa, wb, wc []fr.Element
	if plan.dom != nil {
		n := len(plan.kHat)
		buf := make([]fr.Element, 3*n)
		defer clear(buf)
		ya := buf[0:n]
		yb := buf[n : 2*n]
		yc := buf[2*n : 3*n]
		for k := range m {
			ya[k].Mul(&plan.w[k], &a[k])
			yb[k].Mul(&plan.w[k], &b[k])
			yc[k].Mul(&plan.w[k], &c[k])
		}
		// α = t*/m! − Σ_{k=0..m-1} ya[k] / (m - k) before FFT mutates ya.
		var alpha, tmp fr.Element
		alpha.Mul(&tStar, &plan.invFactM)
		for k := range m {
			tmp.Mul(&ya[k], &plan.invD[m-k])
			alpha.Sub(&alpha, &tmp)
		}

		plan.dom.FFT(ya, fft.DIF, fft.WithNbTasks(1))
		plan.dom.FFT(yb, fft.DIF, fft.WithNbTasks(1))
		plan.dom.FFT(yc, fft.DIF, fft.WithNbTasks(1))
		for i := range n {
			kh := &plan.kHat[i]
			ya[i].Mul(&ya[i], kh)
			yb[i].Mul(&yb[i], kh)
			yc[i].Mul(&yc[i], kh)
		}
		plan.dom.FFTInverse(ya, fft.DIT, fft.WithNbTasks(1))
		plan.dom.FFTInverse(yb, fft.DIT, fft.WithNbTasks(1))
		plan.dom.FFTInverse(yc, fft.DIT, fft.WithNbTasks(1))
		sa = ya[m-1 : 2*m-1]
		sb = yb[m-1 : 2*m-1]
		sc = yc[m-1 : 2*m-1]

		proof := LinearizationProof{Quotient: make([]fr.Element, m)}
		var qj, term fr.Element
		for j := range m {
			// q(j+1) = (α + sa[j])*b[j] + a[j]*sb[j] - sc[j] + w[j]*c[j]*harm[j]
			qj.Add(&alpha, &sa[j]).Mul(&qj, &b[j])
			term.Mul(&a[j], &sb[j])
			qj.Add(&qj, &term).Sub(&qj, &sc[j])
			term.Mul(&plan.w[j], &c[j]).Mul(&term, &plan.harm[j])
			qj.Add(&qj, &term)
			proof.Quotient[j] = tape.Mask(qj)
		}

		return finishLinearization(tr, tape, proof, a, tStar)
	}

	// Small-m (m <= 32) direct stack-allocated path.
	var waBuf, wbBuf, wcBuf [32]fr.Element
	wa, wb, wc = waBuf[:m], wbBuf[:m], wcBuf[:m]
	defer func() {
		clear(wa)
		clear(wb)
		clear(wc)
	}()
	for k := range m {
		wa[k].Mul(&plan.w[k], &a[k])
		wb[k].Mul(&plan.w[k], &b[k])
		wc[k].Mul(&plan.w[k], &c[k])
	}
	var alpha, tmp fr.Element
	alpha.Mul(&tStar, &plan.invFactM)
	for k := range m {
		tmp.Mul(&wa[k], &plan.invD[m-k])
		alpha.Sub(&alpha, &tmp)
	}

	proof := LinearizationProof{Quotient: make([]fr.Element, m)}
	for j := range m {
		var saj, sbj, scj, inv fr.Element
		for k := range j {
			inv = plan.invD[j-k]
			tmp.Mul(&wa[k], &inv)
			saj.Add(&saj, &tmp)
			tmp.Mul(&wb[k], &inv)
			sbj.Add(&sbj, &tmp)
			tmp.Mul(&wc[k], &inv)
			scj.Add(&scj, &tmp)
		}
		for k := j + 1; k < m; k++ {
			inv = plan.invD[k-j]
			tmp.Mul(&wa[k], &inv)
			saj.Sub(&saj, &tmp)
			tmp.Mul(&wb[k], &inv)
			sbj.Sub(&sbj, &tmp)
			tmp.Mul(&wc[k], &inv)
			scj.Sub(&scj, &tmp)
		}
		var qj, term fr.Element
		qj.Add(&alpha, &saj).Mul(&qj, &b[j])
		term.Mul(&a[j], &sbj)
		qj.Add(&qj, &term).Sub(&qj, &scj)
		term.Mul(&wc[j], &plan.harm[j])
		qj.Add(&qj, &term)
		proof.Quotient[j] = tape.Mask(qj)
	}

	return finishLinearization(tr, tape, proof, a, tStar)
}

func finishLinearization(tr sumcheck.Challenger, tape *Tape, proof LinearizationProof, a []fr.Element, tStar fr.Element) (LinearizationProof, error) {
	m := len(a)
	tr.AppendElements("cbip/quotient", proof.Quotient...)
	r, err := drawOutside(tr, m)
	if err != nil {
		return proof, err
	}
	var l1Buf [256]fr.Element
	var l1 []fr.Element
	if m+1 <= len(l1Buf) {
		l1 = l1Buf[:m+1]
	} else {
		l1 = make([]fr.Element, m+1)
	}
	fillLagrange(l1, 1, r)
	var v, tmp fr.Element
	for j := range m {
		tmp.Mul(&l1[j], &a[j])
		v.Add(&v, &tmp)
	}
	tmp.Mul(&l1[m], &tStar)
	v.Add(&v, &tmp)
	proof.V = v
	tr.AppendElements("cbip/v", proof.V)

	return proof, tape.Err()
}

// VerifyLinearization replaces the multiplication constraints of cs by two
// linear constraints.
func VerifyLinearization(tr sumcheck.Challenger, tape *Tape, cs *Constraints, proof LinearizationProof) error {
	m := len(cs.Mult)
	if m == 0 {
		if len(proof.Quotient) != 0 {
			return errors.New("cbip: unexpected linearization proof")
		}

		return nil
	}
	if len(proof.Quotient) != m {
		return errors.New("cbip: linearization proof has the wrong length")
	}
	tStar := tape.Fresh()
	var qsBuf, firstsBuf, secondsBuf, thirdsBuf [256]Affine
	var qs, firsts, seconds, thirds []Affine
	if m+1 <= len(firstsBuf) {
		qs = qsBuf[:m]
		firsts = firstsBuf[:m+1]
		seconds = secondsBuf[:m]
		thirds = thirdsBuf[:m]
	} else {
		qs = make([]Affine, m)
		firsts = make([]Affine, m+1)
		seconds = make([]Affine, m)
		thirds = make([]Affine, m)
	}
	for j := range qs {
		qs[j] = tape.Unmask(proof.Quotient[j])
	}
	tr.AppendElements("cbip/quotient", proof.Quotient...)
	r, err := drawOutside(tr, m)
	if err != nil {
		return err
	}
	vBuf := [1]fr.Element{proof.V}
	tr.AppendElements("cbip/v", vBuf[:]...)

	for j, mc := range cs.Mult {
		firsts[j] = mc[0]
		seconds[j], thirds[j] = mc[1], mc[2]
	}
	firsts[m] = tStar

	var l1Buf, lmBuf [256]fr.Element
	var l1, lm []fr.Element
	if m+1 <= len(l1Buf) {
		l1 = l1Buf[:m+1]
		lm = lmBuf[:m]
	} else {
		l1 = make([]fr.Element, m+1)
		lm = make([]fr.Element, m)
	}
	fillLagrange(l1, 1, r)
	fillLagrange(lm, 1, r)
	psi1 := tape.Combination(l1, firsts)
	psi2 := tape.Combination(lm, seconds)
	psi3 := tape.Combination(lm, thirds)
	psi4 := tape.Combination(lm, qs)

	// Z(r) = Π_{j=1..m} (r − j)
	var z, cur, one fr.Element
	one.SetOne()
	z.SetOne()
	cur.Sub(&r, &one)
	for j := range m {
		if j > 0 {
			cur.Sub(&cur, &one)
		}
		z.Mul(&z, &cur)
	}
	// psi1 - v = 0 (psi1 is freshly created by tape.Combination, mutate C in place)
	psi1.C.Sub(&psi1.C, &proof.V)
	// v·psi2 - psi3 - z·psi4 = 0
	var negOne, negZ fr.Element
	negOne.Neg(&one)
	negZ.Neg(&z)
	combL := [3]fr.Element{proof.V, negOne, negZ}
	combM := [3]Affine{psi2, psi3, psi4}
	cs.Linear = append(cs.Linear, psi1, tape.Combination(combL[:], combM[:]))
	cs.Mult = cs.Mult[:0]

	return tape.Err()
}
