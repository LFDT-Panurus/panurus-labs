/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package cbip

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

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
func interpolate(first int, ys []fr.Element) []fr.Element {
	n := len(ys)
	coeffs := make([]fr.Element, n)
	basis := make([]fr.Element, 0, n)
	// Newton-free approach: accumulate ys[j]·Π_{k≠j}(X − x_k)/(x_j − x_k)
	var xk, den, tmp fr.Element
	for j := range n {
		basis = basis[:1]
		basis[0].SetOne()
		den.SetOne()
		for k := range n {
			if k == j {
				continue
			}
			xk.SetInt64(int64(first + k))
			// basis *= (X − x_k)
			basis = append(basis, fr.Element{})
			for i := len(basis) - 1; i >= 1; i-- {
				tmp.Mul(&basis[i], &xk)
				basis[i].Sub(&basis[i-1], &tmp)
			}
			basis[0].Mul(&basis[0], &xk).Neg(&basis[0])
			tmp.SetInt64(int64(j - k))
			den.Mul(&den, &tmp)
		}
		den.Inverse(&den)
		den.Mul(&den, &ys[j])
		for i := range basis {
			tmp.Mul(&basis[i], &den)
			coeffs[i].Add(&coeffs[i], &tmp)
		}
	}

	return coeffs
}

func evalPoly(coeffs []fr.Element, x fr.Element) fr.Element {
	var res fr.Element
	for i := len(coeffs) - 1; i >= 0; i-- {
		res.Mul(&res, &x).Add(&res, &coeffs[i])
	}

	return res
}

// ProveLinearization runs the prover for the multiplication constraints whose
// factor values at the pad are a[j]·b[j] = c[j].
func ProveLinearization(tr sumcheck.Challenger, tape *Tape, a, b, c []fr.Element) (LinearizationProof, error) {
	m := len(a)
	if m == 0 {
		return LinearizationProof{}, nil
	}
	tStar := tape.Take()
	p1 := interpolate(1, append(append([]fr.Element(nil), a...), tStar))
	p2 := interpolate(1, b)
	p3 := interpolate(1, c)

	// num = p₁·p₂ − p₃
	num := make([]fr.Element, len(p1)+len(p2)-1)
	var t fr.Element
	for i := range p1 {
		for j := range p2 {
			t.Mul(&p1[i], &p2[j])
			num[i+j].Add(&num[i+j], &t)
		}
	}
	for i := range p3 {
		num[i].Sub(&num[i], &p3[i])
	}
	// divide by (X − j) for j = 1..m in place (synthetic division; exact for an honest prover)
	q := num
	for j := 1; j <= m; j++ {
		var root, carry fr.Element
		root.SetInt64(int64(j))
		for i := len(q) - 1; i >= 1; i-- {
			carry.Mul(&carry, &root).Add(&carry, &q[i])
			q[i] = carry
		}
		q = q[1:]
	}
	proof := LinearizationProof{Quotient: make([]fr.Element, m)}
	for j := 1; j <= m; j++ {
		var x fr.Element
		x.SetInt64(int64(j))
		proof.Quotient[j-1] = tape.Mask(evalPoly(q, x))
	}
	tr.AppendElements("cbip/quotient", proof.Quotient...)
	r, err := drawOutside(tr, m)
	if err != nil {
		return proof, err
	}
	proof.V = evalPoly(p1, r)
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
	var qsBuf, firstsBuf, secondsBuf, thirdsBuf [64]Affine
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

	var l1Buf, lmBuf [64]fr.Element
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
