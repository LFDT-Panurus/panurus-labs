/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package grandprod proves that two tables have the same product, with the
// GKR protocol on their product trees (Thaler, "Proofs, Arguments, and
// Zero-Knowledge", §4.6; this special case is the layered-sumcheck grand
// product that Quarks, ePrint 2020/1275 §5, takes as its starting point).
//
// For a table with 2^d entries let V_d be the table and
// V_i(x) = V_{i+1}(x, 0)·V_{i+1}(x, 1) for i < d; V_0 is the product. Nothing
// but the two input tables is committed: the prover only answers questions
// about the multilinear extensions of the layers.
//
// One iteration reduces a claim V_i(z) = c to a claim about V_{i+1}:
//
//  1. V_i(z) = Σ_{x ∈ {0,1}^i} eq(z, x)·V_{i+1}(x, 0)·V_{i+1}(x, 1): both sides
//     are multilinear in z and agree on the hypercube. A sumcheck reduces the
//     claim to the summand at a random point r.
//  2. The prover sends l = V_{i+1}(r, 0) and r' = V_{i+1}(r, 1); the verifier
//     checks eq(z, r)·l·r' against the sumcheck's final claim.
//  3. V_{i+1}(r, T) is linear in T, so for a random t the single claim
//     V_{i+1}(r, t) = (1 − t)·l + t·r' replaces the two: if l or r' is wrong,
//     the combination is right for at most one t.
//
// After d iterations there is one claim on the input table at one point.
// The two tables (numerator and denominator) run through the same
// iterations: each sumcheck is on the combination "first + λ·second" for a
// fresh λ, with the same r and t, so both final claims are at the same point.
//
// Soundness error per iteration i (i variables): 1/|F| for λ, 3i/|F| for the
// sumcheck (degree 3), 1/|F| for t (docs/hyperplonk/THEORY.md, S17).
package grandprod

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

var (
	// ErrProofShape is returned when a grand-product proof has wrong layer or round counts.
	ErrProofShape = errors.New("grandprod: proof has the wrong shape")
	// ErrRoots is returned when the two grand-product tree roots disagree.
	ErrRoots = errors.New("grandprod: the two products differ")
	// ErrLayer is returned when a layer's opened values are inconsistent with its sumcheck claim.
	ErrLayer = errors.New("grandprod: layer values inconsistent with the sumcheck")
)

// LayerProof holds the messages of one iteration.
type LayerProof struct {
	Rounds [][]fr.Element // sumcheck rounds, 4 values each
	Evals  [4]fr.Element  // V(r,0), V(r,1) of the first table, then of the second
}

// Proof is a grand-product equality proof.
type Proof struct {
	Roots  [2]fr.Element // the two products
	Layers []LayerProof  // iteration i reduces layer i to layer i+1
}

// Tree returns the layers V_0, …, V_d of the product tree of leaves.
func Tree(leaves polynomial.MultiLin) []polynomial.MultiLin {
	if len(leaves) <= 1 {
		return []polynomial.MultiLin{leaves}
	}
	slab := make([]fr.Element, len(leaves)-1)

	return TreeInto(slab, leaves)
}

// TreeInto builds the product tree of leaves using pre-allocated slab (which
// must have length at least len(leaves)-1) for internal layers V_0..V_{d-1}.
func TreeInto(slab []fr.Element, leaves polynomial.MultiLin) []polynomial.MultiLin {
	d := 0
	for 1<<d < len(leaves) {
		d++
	}
	layers := make([]polynomial.MultiLin, d+1)
	layers[d] = leaves
	if d == 0 {
		return layers
	}
	buildLayersSubtrees(slab, layers, d)

	return layers
}

// TreeIntoFromLayer builds internal layers V_0..V_{d-2} of a depth-d product
// tree given that layer V_{d-1} (length 1<<(d-1)) has already been written at
// slab[(1<<(d-1))-1 : (1<<d)-1]. The returned slice has length d+1 with
// layers[d] == nil (caller did not materialize leaves).
func TreeIntoFromLayer(slab []fr.Element, layerDm1 polynomial.MultiLin, d int) []polynomial.MultiLin {
	layers := make([]polynomial.MultiLin, d+1)
	if d == 0 {
		return layers
	}
	layers[d-1] = layerDm1
	if d == 1 {
		return layers
	}
	buildLayersSubtrees(slab, layers, d-1)

	return layers
}

// buildLayersSubtrees populates layers[0..startLevel-1] in slab given that
// layers[startLevel] (length 1<<startLevel) is already populated. For large
// trees it reduces independent L2-resident subtrees in a single par.Range
// barrier, eliminating per-level barriers and DRAM round-trips.
func buildLayersSubtrees(slab []fr.Element, layers []polynomial.MultiLin, startLevel int) {
	off := (1 << startLevel) - 1
	for i := startLevel - 1; i >= 0; i-- {
		sz := 1 << i
		off -= sz
		layers[i] = polynomial.MultiLin(slab[off : off+sz : off+sz])
	}
	if startLevel < 12 || par.Workers() <= 1 {
		for i := startLevel - 1; i >= 0; i-- {
			frvec.MulPairs(layers[i], layers[i+1])
		}

		return
	}
	topLevel := 5
	if startLevel >= 15 {
		topLevel = 6
	}
	numSub := 1 << topLevel
	par.Range(numSub, 1, func(start, end int) {
		for s := start; s < end; s++ {
			for i := startLevel - 1; i >= topLevel; i-- {
				sz := 1 << (i - topLevel)
				dstStart := s * sz
				frvec.MulPairs(layers[i][dstStart:dstStart+sz], layers[i+1][2*dstStart:2*(dstStart+sz)])
			}
		}
	})
	for i := topLevel - 1; i >= 0; i-- {
		frvec.MulPairs(layers[i], layers[i+1])
	}
}

// Halves splits V_{i+1} into the tables x ↦ V_{i+1}(x, 0) and x ↦ V_{i+1}(x, 1).
func Halves(v polynomial.MultiLin) (polynomial.MultiLin, polynomial.MultiLin) {
	half := len(v) / 2
	l := make(polynomial.MultiLin, half)
	r := make(polynomial.MultiLin, half)
	HalvesInto(l, r, v)

	return l, r
}

// HalvesInto splits v into pre-allocated slices l and r of length len(v)/2.
func HalvesInto(l, r, v polynomial.MultiLin) {
	half := len(v) / 2
	if half < 2*(1<<13) || par.Workers() <= 1 {
		frvec.Deinterleave(l[:half], r[:half], v)

		return
	}
	par.Range(half, 1<<13, func(start, end int) {
		frvec.Deinterleave(l[start:end], r[start:end], v[2*start:2*end])
	})
}

func halvesScaledIntoPar(l, r, v polynomial.MultiLin, scale *fr.Element, half int) {
	par.Range(half, 1<<12, func(start, end int) {
		frvec.HalvesScaled(l[start:end], r[start:end], v[2*start:2*end], scale)
	})
}

// HalvesScaledInto splits v into l and r of length len(v)/2, multiplying each
// entry of l by scale.
func HalvesScaledInto(l, r, v polynomial.MultiLin, scale fr.Element) {
	half := len(v) / 2
	if half < 2*(1<<12) || par.Workers() <= 1 {
		frvec.HalvesScaled(l, r, v, &scale)

		return
	}
	halvesScaledIntoPar(l, r, v, &scale, half)
}

// Gate is eq·(L₁·R₁ + λ·L₂·R₂) on the values [eq, L₁, R₁, L₂, R₂].
func Gate(lambda fr.Element) sumcheck.Gate {
	return sumcheck.Gate{
		Degree: 3,
		Eval: func(v []fr.Element) fr.Element {
			var a, b fr.Element
			a.Mul(&v[1], &v[2])
			b.Mul(&v[3], &v[4]).Mul(&b, &lambda)
			a.Add(&a, &b).Mul(&a, &v[0])

			return a
		},
		EvalRange: func(tables []polynomial.MultiLin, start, end, half, startT int, local []fr.Element) {
			tEq, tL1, tR1, tL2, tR2 := tables[0], tables[1], tables[2], tables[3], tables[4]
			count := 4 - startT
			var vEq, vL1, vR1, vL2, vR2 fr.Element
			var dEq, dL1, dR1, dL2, dR2 fr.Element
			var a, c fr.Element
			for b := start; b < end; b++ {
				bh := b + half
				dEq.Sub(&tEq[bh], &tEq[b])
				dL1.Sub(&tL1[bh], &tL1[b])
				dR1.Sub(&tR1[bh], &tR1[b])
				dL2.Sub(&tL2[bh], &tL2[b])
				dR2.Sub(&tR2[bh], &tR2[b])
				if startT == 0 {
					vEq, vL1, vR1, vL2, vR2 = tEq[b], tL1[b], tR1[b], tL2[b], tR2[b]
				} else {
					vEq, vL1, vR1, vL2, vR2 = tEq[bh], tL1[bh], tR1[bh], tL2[bh], tR2[bh]
				}
				for t := range count {
					if t > 0 {
						vEq.Add(&vEq, &dEq)
						vL1.Add(&vL1, &dL1)
						vR1.Add(&vR1, &dR1)
						vL2.Add(&vL2, &dL2)
						vR2.Add(&vR2, &dR2)
					}
					a.Mul(&vL1, &vR1)
					c.Mul(&vL2, &vR2).Mul(&c, &lambda)
					a.Add(&a, &c).Mul(&a, &vEq)
					local[t].Add(&local[t], &a)
				}
			}
		},
	}
}

// Line returns (1 − t)·a + t·b.
func Line(a, b, t fr.Element) fr.Element {
	b.Sub(&b, &a).Mul(&b, &t).Add(&b, &a)

	return b
}

// Prove proves that the two tables (of equal power-of-two size) have the
// products it reports in Proof.Roots. It returns the point q and the values
// of the two tables' multilinear extensions at q that the verifier will ask
// the caller to justify.
func Prove(tr sumcheck.Challenger, first, second polynomial.MultiLin) (Proof, []fr.Element, [2]fr.Element, error) {
	n := len(first)
	if n == 0 || n&(n-1) != 0 || len(second) != n {
		return Proof{}, nil, [2]fr.Element{}, errors.New("grandprod: tables must have equal power-of-two size")
	}
	t1, t2 := Tree(first), Tree(second)
	d := len(t1) - 1
	proof := Proof{Roots: [2]fr.Element{t1[0][0], t2[0][0]}, Layers: make([]LayerProof, d)}
	tr.AppendElements("grandprod/roots", proof.Roots[:]...)

	claims := proof.Roots
	var z []fr.Element
	for i := range d {
		lambda := tr.Challenge("grandprod/lambda")
		eq := make(polynomial.MultiLin, 1<<i)
		eq[0].SetOne()
		if i > 0 {
			eq.Eq(z)
		}
		l1, r1 := Halves(t1[i+1])
		l2, r2 := Halves(t2[i+1])
		tables := []polynomial.MultiLin{eq, l1, r1, l2, r2}
		rounds, r := sumcheck.ProveRounds(tr, tables, Gate(lambda), i)
		lp := LayerProof{Rounds: rounds, Evals: [4]fr.Element{tables[1][0], tables[2][0], tables[3][0], tables[4][0]}}
		tr.AppendElements("grandprod/evals", lp.Evals[:]...)
		t := tr.Challenge("grandprod/t")
		claims[0] = Line(lp.Evals[0], lp.Evals[1], t)
		claims[1] = Line(lp.Evals[2], lp.Evals[3], t)
		z = append(r, t)
		proof.Layers[i] = lp
	}

	return proof, z, claims, nil
}

// Verify checks the proof for tables with 2^numVars entries. It returns the
// point q and the two values the tables' multilinear extensions must have at
// q; the proof is valid only if they do, which the caller must check.
func Verify(tr sumcheck.Challenger, numVars int, proof Proof) ([]fr.Element, [2]fr.Element, error) {
	if len(proof.Layers) != numVars {
		return nil, [2]fr.Element{}, ErrProofShape
	}
	if !proof.Roots[0].Equal(&proof.Roots[1]) {
		return nil, [2]fr.Element{}, ErrRoots
	}
	tr.AppendElements("grandprod/roots", proof.Roots[:]...)

	claims := proof.Roots
	var z []fr.Element
	for i, lp := range proof.Layers {
		if len(lp.Rounds) != i {
			return nil, [2]fr.Element{}, ErrProofShape
		}
		lambda := tr.Challenge("grandprod/lambda")
		g := Gate(lambda)
		var claim fr.Element
		claim.Mul(&lambda, &claims[1]).Add(&claim, &claims[0])
		r, final, err := sumcheck.VerifyRounds(tr, claim, g.Degree, lp.Rounds)
		if err != nil {
			return nil, [2]fr.Element{}, errors.Errorf("grandprod: layer %d: %w", i, err)
		}
		var eq fr.Element
		eq.SetOne()
		if i > 0 {
			eq = polynomial.EvalEq(z, r)
		}
		if want := g.Eval([]fr.Element{eq, lp.Evals[0], lp.Evals[1], lp.Evals[2], lp.Evals[3]}); !want.Equal(&final) {
			return nil, [2]fr.Element{}, errors.Errorf("layer %d: %w", i, ErrLayer)
		}
		tr.AppendElements("grandprod/evals", lp.Evals[:]...)
		t := tr.Challenge("grandprod/t")
		claims[0] = Line(lp.Evals[0], lp.Evals[1], t)
		claims[1] = Line(lp.Evals[2], lp.Evals[3], t)
		z = append(r, t)
	}

	return z, claims, nil
}
