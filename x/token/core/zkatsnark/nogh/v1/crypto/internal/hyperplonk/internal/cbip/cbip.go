// Copyright 2020-2026 Consensys Software Inc.
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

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
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

// Affine is the map t ↦ C + Σᵢ T[i]·t[i].
type Affine struct {
	C fr.Element
	T []fr.Element
}

// Constant returns the constant map c on F^size.
func Constant(c fr.Element, size int) Affine {
	return Affine{C: c, T: make([]fr.Element, size)}
}

func (a Affine) clone() Affine {
	return Affine{C: a.C, T: append([]fr.Element(nil), a.T...)}
}

// Add returns a + b.
func (a Affine) Add(b Affine) Affine {
	r := a.clone()
	r.C.Add(&r.C, &b.C)
	for i := range r.T {
		r.T[i].Add(&r.T[i], &b.T[i])
	}

	return r
}

// Sub returns a − b.
func (a Affine) Sub(b Affine) Affine {
	r := a.clone()
	r.C.Sub(&r.C, &b.C)
	for i := range r.T {
		r.T[i].Sub(&r.T[i], &b.T[i])
	}

	return r
}

// Scale returns s·a.
func (a Affine) Scale(s fr.Element) Affine {
	r := a.clone()
	r.C.Mul(&r.C, &s)
	for i := range r.T {
		r.T[i].Mul(&r.T[i], &s)
	}

	return r
}

// AddConst returns a + c.
func (a Affine) AddConst(c fr.Element) Affine {
	r := a.clone()
	r.C.Add(&r.C, &c)

	return r
}

// Combination returns Σ_j l[j]·maps[j] on F^size, accumulated in one
// coefficient vector instead of allocating per term.
func Combination(size int, l []fr.Element, maps []Affine) Affine {
	r := Constant(fr.Element{}, size)
	var x fr.Element
	for j := range maps {
		x.Mul(&maps[j].C, &l[j])
		r.C.Add(&r.C, &x)
		for i := range maps[j].T {
			if !maps[j].T[i].IsZero() {
				x.Mul(&maps[j].T[i], &l[j])
				r.T[i].Add(&r.T[i], &x)
			}
		}
	}

	return r
}

// Eval returns a(t).
func (a Affine) Eval(t []fr.Element) fr.Element {
	res := a.C
	var x fr.Element
	for i := range a.T {
		if !a.T[i].IsZero() {
			x.Mul(&a.T[i], &t[i])
			res.Add(&res, &x)
		}
	}

	return res
}

// ErrTape is returned when a protocol uses more pad coordinates than exist.
var ErrTape = errors.New("cbip: pad exhausted")

// Tape hands out pad coordinates in order. Prover and verifier run the same
// protocol code path, so they consume the same indices.
type Tape struct {
	pad  []fr.Element // prover only
	size int
	next int
	err  error
}

// NewProverTape returns a tape over the pad t.
func NewProverTape(pad []fr.Element) *Tape { return &Tape{pad: pad, size: len(pad)} }

// NewVerifierTape returns a tape for a pad of the given length.
func NewVerifierTape(size int) *Tape { return &Tape{size: size} }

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

// Unmask is used by the verifier: for a received masked message m̄ it returns
// the map t ↦ m̄ − t_i for the next index i.
func (tp *Tape) Unmask(masked fr.Element) Affine {
	a := Constant(masked, tp.size)
	i := tp.index()
	if tp.err == nil {
		a.T[i].SetOne()
		a.T[i].Neg(&a.T[i])
	}

	return a
}

// Fresh is used by the verifier for a pad coordinate that masks nothing sent:
// it returns the map t ↦ t_i for the next index i. The prover calls Take.
func (tp *Tape) Fresh() Affine {
	a := Constant(fr.Element{}, tp.size)
	i := tp.index()
	if tp.err == nil {
		a.T[i].SetOne()
	}

	return a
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

// lagrange returns the coefficients L_j(x) of the interpolation through the
// nodes first, first+1, …, first+count−1: s(x) = Σ_j L_j(x)·s(first+j) for
// every polynomial s of degree < count.
func lagrange(first, count int, x fr.Element) []fr.Element {
	out := make([]fr.Element, count)
	var num, den, tmp fr.Element
	for j := range count {
		num.SetOne()
		den.SetOne()
		for k := range count {
			if k == j {
				continue
			}
			tmp.SetInt64(int64(first + k))
			tmp.Sub(&x, &tmp)
			num.Mul(&num, &tmp)
			tmp.SetInt64(int64(j - k))
			den.Mul(&den, &tmp)
		}
		den.Inverse(&den)
		out[j].Mul(&num, &den)
	}

	return out
}

// ProveRounds is sumcheck.ProveRounds with masked messages: in each round the
// values s(1), …, s(d) are sent masked; s(0) is not sent, the verifier
// derives it from the running claim. The tables are folded in place.
func ProveRounds(tr sumcheck.Challenger, tape *Tape, tables []polynomial.MultiLin, g sumcheck.Gate, k int) ([][]fr.Element, []fr.Element) {
	rounds := make([][]fr.Element, k)
	point := make([]fr.Element, k)
	for i := range k {
		evals := sumcheck.RoundEvals(tables, g)
		masked := make([]fr.Element, g.Degree)
		for j := 1; j <= g.Degree; j++ {
			masked[j-1] = tape.Mask(evals[j])
		}
		rounds[i] = masked
		tr.AppendElements("cbip/round", masked...)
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
	claim = claim.clone()
	idx := make([]int, degree+1)
	var coef, x fr.Element
	for i, masked := range rounds {
		if len(masked) != degree {
			return nil, Affine{}, sumcheck.ErrRoundLength
		}
		for j := 1; j <= degree; j++ {
			idx[j] = tape.index()
		}
		tr.AppendElements("cbip/round", masked...)
		point[i] = tr.Challenge("cbip/r")
		l := lagrange(0, degree+1, point[i])
		if tape.Err() != nil {
			continue
		}
		claim.C.Mul(&claim.C, &l[0])
		for k := range claim.T {
			if !claim.T[k].IsZero() {
				claim.T[k].Mul(&claim.T[k], &l[0])
			}
		}
		for j := 1; j <= degree; j++ {
			coef = l[j]
			if j == 1 {
				coef.Sub(&coef, &l[0])
			}
			// coef·ĝ(j) = coef·m̄_j − coef·t_{i_j}
			x.Mul(&coef, &masked[j-1])
			claim.C.Add(&claim.C, &x)
			claim.T[idx[j]].Sub(&claim.T[idx[j]], &coef)
		}
	}
	if tape.Err() != nil {
		return nil, Affine{}, tape.Err()
	}

	return point, claim, nil
}
