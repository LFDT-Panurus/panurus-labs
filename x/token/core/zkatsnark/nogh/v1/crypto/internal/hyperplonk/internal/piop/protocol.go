// Copyright 2020-2026 Consensys Software Inc.
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

package piop

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/grandprod"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/permcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

// The interactive protocol, in the "commit, blindly interact, prove" form
// (package cbip; ePrint 2026/2880 §3; docs/hyperplonk/ZK-SECURITY.md, step 2).
//
// run is the single description of the protocol. Prover and verifier both
// execute it, each through its side: where the prover computes a message and
// masks it, the verifier reads the masked message and turns it into an affine
// map of the pad. Both therefore draw the same challenges and consume the
// same pad coordinates in the same order.
//
//	gate identity     zerocheck of the gate polynomial (degree 3, times eq)
//	wiring identity   β, γ; the two products Π(γ + s_id + β·w) and
//	                  Π(γ + s_σ + β·w) are equal (layered sumcheck, grandprod)
//	linearization     the products of masked values that the layers checked
//	                  become two linear constraints
//
// What the verifier ends up with: evaluation claims on the committed
// polynomials (values sent in clear) and linear constraints on the pad.

// ErrProofShape is returned for a proof whose parts have the wrong lengths.
var ErrProofShape = errors.New("hyperplonk: proof has the wrong shape")

// side is what differs between prover and verifier.
type side interface {
	// sumcheck runs k masked rounds. The prover folds its tables; the
	// verifier advances the claim. rounds is written by the prover and read
	// by the verifier.
	sumcheck(tr sumcheck.Challenger, tape *cbip.Tape, phase phase, k int, rounds *[][]fr.Element) ([]fr.Element, error)
	// send handles one masked message: the prover computes and masks it,
	// the verifier unmasks it into a map. id says which value it is.
	send(tape *cbip.Tape, id msg, slot *fr.Element)
	// reveal handles one value sent in clear.
	reveal(id msg, slot *fr.Element)
	// step lets each side update its state at fixed points of the protocol.
	step(tr sumcheck.Challenger, tape *cbip.Tape, id event, x fr.Element) error
}

type phase int

const (
	phaseGate phase = iota
	phaseLayer
)

type msg int

const (
	msgRoot1 msg = iota
	msgRoot2
	msgL1
	msgR1
	msgL2
	msgR2
	msgP1
	msgP2
	msgGateEval // + index 0..7
)

type event int

const (
	evGateStart   event = iota // x unused; zerocheck challenges drawn before
	evGateEnd                  // after the gate evaluations were revealed
	evWiringStart              // after β, γ
	evRoots                    // after both roots were sent
	evLayerStart               // x = λ
	evLayerValues              // after the six layer values were sent
	evLayerEnd                 // x = t
	evWiringEnd                // after w(q), s_σ(q) were revealed
)

func run(tr sumcheck.Challenger, tape *cbip.Tape, numVars int, proof *Proof, s side) error {
	d := numVars + 2
	if v, ok := s.(*verifierSide); ok {
		if len(proof.Gate) != numVars || len(proof.Layers) != d {
			return ErrProofShape
		}
		for i, l := range proof.Layers {
			if len(l.Rounds) != i {
				return ErrProofShape
			}
		}
		v.numVars, v.size = numVars, tape.Size()
		v.proof = proof
	} else {
		proof.Layers = make([]Layer, d)
	}

	// --- gate identity
	tau := make([]fr.Element, numVars)
	for i := range tau {
		tau[i] = tr.Challenge("gate/tau")
	}
	setPoint(s, tau)
	if err := s.step(tr, tape, evGateStart, fr.Element{}); err != nil {
		return err
	}
	r, err := s.sumcheck(tr, tape, phaseGate, numVars, &proof.Gate)
	if err != nil {
		return err
	}
	setPoint(s, r)
	for i := range proof.GateEvals {
		s.reveal(msgGateEval+msg(i), &proof.GateEvals[i])
	}
	tr.AppendElements("gate/evals", proof.GateEvals[:]...)
	if err := s.step(tr, tape, evGateEnd, fr.Element{}); err != nil {
		return err
	}

	// --- wiring identity
	beta := tr.Challenge("wiring/beta")
	gamma := tr.Challenge("wiring/gamma")
	setPoint(s, []fr.Element{beta, gamma})
	if err := s.step(tr, tape, evWiringStart, fr.Element{}); err != nil {
		return err
	}
	s.send(tape, msgRoot1, &proof.Roots[0])
	s.send(tape, msgRoot2, &proof.Roots[1])
	tr.AppendElements("wiring/roots", proof.Roots[:]...)
	if err := s.step(tr, tape, evRoots, fr.Element{}); err != nil {
		return err
	}
	for i := range d {
		lambda := tr.Challenge("wiring/lambda")
		if err := s.step(tr, tape, evLayerStart, lambda); err != nil {
			return err
		}
		l := &proof.Layers[i]
		r, err := s.sumcheck(tr, tape, phaseLayer, i, &l.Rounds)
		if err != nil {
			return err
		}
		setPoint(s, r)
		if p, ok := s.(*proverSide); ok {
			p.layerValues()
		}
		for k := range l.Vals {
			s.send(tape, msgL1+msg(k), &l.Vals[k])
		}
		tr.AppendElements("wiring/layer", l.Vals[:]...)
		if err := s.step(tr, tape, evLayerValues, lambda); err != nil {
			return err
		}
		t := tr.Challenge("wiring/t")
		if err := s.step(tr, tape, evLayerEnd, t); err != nil {
			return err
		}
	}
	s.reveal(msgRoot1, &proof.WAt)     // w(q)
	s.reveal(msgRoot2, &proof.SigmaAt) // s_σ(q)
	tr.AppendElements("wiring/evals", proof.WAt, proof.SigmaAt)
	if err := s.step(tr, tape, evWiringEnd, fr.Element{}); err != nil {
		return err
	}

	// --- linearization of the layer products
	switch x := s.(type) {
	case *proverSide:
		proof.Lin, err = cbip.ProveLinearization(tr, tape, x.mult[0], x.mult[1], x.mult[2])
	case *verifierSide:
		err = cbip.VerifyLinearization(tr, tape, &x.cs, proof.Lin)
	}
	if err != nil {
		return err
	}
	if tape.Err() != nil {
		return tape.Err()
	}
	if tape.Used() != tape.Size() {
		return errors.New("hyperplonk: pad size does not match the protocol")
	}

	return nil
}

func setPoint(s side, p []fr.Element) {
	switch x := s.(type) {
	case *proverSide:
		x.point = p
	case *verifierSide:
		x.point = p
	}
}

// ---------------------------------------------------------------------------
// prover

type proverSide struct {
	idx   *Index
	w, pi polynomial.MultiLin
	point []fr.Element // last challenge vector handed over by run

	tables []polynomial.MultiLin // tables of the sumcheck in progress
	g      sumcheck.Gate

	beta, gamma fr.Element
	trees       [2][]polynomial.MultiLin
	layer       int
	z           []fr.Element // point of the current layer claim
	vals        [6]fr.Element
	mult        [3][]fr.Element // factor values of the products: l, r, l·r

	cheat cheat // tests only
}

// cheat selects a deviation of the prover, for tests. Each one targets a
// single check of the verifier.
type cheat int

const (
	//lint:ignore U1000 the zero value, named for the tests
	honest cheat = iota
	// cheatSameTree: the first product tree is built from the second
	// table. Products are trivially equal; the first tree's leaves are not
	// γ + s_id + β·w.
	cheatSameTree1
	// the same with the roles exchanged
	cheatSameTree2
	// cheatRoot: the second product is reported equal to the first although
	// it is not; everything else is honest.
	cheatRoot
	// cheatRootAndProduct: as cheatRoot, and at the root layer the second
	// product l₂·r₂ is reported as the false root, so that the layer's
	// linear check holds and only the product itself is wrong.
	cheatRootAndProduct
)

func (p *proverSide) sumcheck(tr sumcheck.Challenger, tape *cbip.Tape, _ phase, k int, rounds *[][]fr.Element) ([]fr.Element, error) {
	var r []fr.Element
	*rounds, r = cbip.ProveRounds(tr, tape, p.tables, p.g, k)

	return r, tape.Err()
}

func (p *proverSide) send(tape *cbip.Tape, id msg, slot *fr.Element) {
	var v fr.Element
	switch id {
	case msgRoot1:
		v = p.trees[0][0][0]
	case msgRoot2:
		v = p.trees[1][0][0]
		if p.cheat == cheatRoot || p.cheat == cheatRootAndProduct {
			v = p.trees[0][0][0]
		}
	default:
		v = p.vals[id-msgL1]
	}
	*slot = tape.Mask(v)
}

func (p *proverSide) reveal(id msg, slot *fr.Element) {
	switch {
	case id >= msgGateEval:
		// after the gate sumcheck the folded tables hold the values at r:
		// tables are [eq-free order] q_L, q_R, q_M, q_O, q_C, PI, a, b, c, eq
		k := int(id - msgGateEval)
		if k >= 5 {
			k++ // skip PI, which the verifier computes itself
		}
		*slot = p.tables[k][0]
	case id == msgRoot1:
		*slot = p.w.Evaluate(p.z, nil)
	case id == msgRoot2:
		*slot = p.idx.Sigma.Evaluate(p.z, nil)
	}
}

func (p *proverSide) step(_ sumcheck.Challenger, _ *cbip.Tape, id event, x fr.Element) error {
	switch id {
	case evGateStart:
		// run stored τ in p.point before this event
		n := 1 << p.idx.NumVars
		eq := make(polynomial.MultiLin, n)
		eq[0].SetOne()
		eq.Eq(p.point)
		w := p.w
		p.tables = []polynomial.MultiLin{
			p.idx.QL.Clone(), p.idx.QR.Clone(), p.idx.QM.Clone(), p.idx.QO.Clone(), p.idx.QC.Clone(),
			p.pi.Clone(), w[:n].Clone(), w[n : 2*n].Clone(), w[2*n : 3*n].Clone(), eq,
		}
		p.g = gateTimesEq
	case evWiringStart:
		p.beta, p.gamma = p.point[0], p.point[1]
		num := make(polynomial.MultiLin, len(p.w))
		den := make(polynomial.MultiLin, len(p.w))
		var bw, id fr.Element
		for i := range p.w {
			bw.Mul(&p.beta, &p.w[i]).Add(&bw, &p.gamma)
			id.SetUint64(uint64(i))
			num[i].Add(&bw, &id)
			den[i].Add(&bw, &p.idx.Sigma[i])
		}
		switch p.cheat {
		case cheatSameTree1:
			num = den.Clone()
		case cheatSameTree2:
			den = num.Clone()
		}
		p.trees = [2][]polynomial.MultiLin{grandprod.Tree(num), grandprod.Tree(den)}
		p.layer, p.z = 0, nil
	case evLayerStart:
		i := p.layer
		eq := make(polynomial.MultiLin, 1<<i)
		eq[0].SetOne()
		if i > 0 {
			eq.Eq(p.z)
		}
		l1, r1 := grandprod.Halves(p.trees[0][i+1])
		l2, r2 := grandprod.Halves(p.trees[1][i+1])
		p.tables = []polynomial.MultiLin{eq, l1, r1, l2, r2}
		p.g = grandprod.Gate(x)
	case evLayerValues:
	case evLayerEnd:
		p.z = append(append([]fr.Element(nil), p.point...), x)
		p.layer++
	}

	return nil
}

// layerValues is called right after a layer's sumcheck: the folded tables
// then hold V(r,0), V(r,1) for both trees.
func (p *proverSide) layerValues() {
	l1, r1, l2, r2 := p.tables[1][0], p.tables[2][0], p.tables[3][0], p.tables[4][0]
	var p1, p2 fr.Element
	p1.Mul(&l1, &r1)
	p2.Mul(&l2, &r2)
	if p.cheat == cheatRootAndProduct && p.layer == 0 {
		p2 = p.trees[0][0][0]
	}
	p.vals = [6]fr.Element{l1, r1, l2, r2, p1, p2}
	p.mult[0] = append(p.mult[0], l1, l2)
	p.mult[1] = append(p.mult[1], r1, r2)
	p.mult[2] = append(p.mult[2], p1, p2)
}

// gateTimesEq is the gate polynomial times eq, on the values
// [q_L, q_R, q_M, q_O, q_C, PI, a, b, c, eq].
var gateTimesEq = sumcheck.Gate{
	Degree: gate.Degree + 1,
	Eval: func(v []fr.Element) fr.Element {
		r := gate.Eval(v[:9])
		r.Mul(&r, &v[9])

		return r
	},
}

// ---------------------------------------------------------------------------
// verifier

type verifierSide struct {
	public  []fr.Element
	numVars int
	size    int
	proof   *Proof
	point   []fr.Element

	claim  cbip.Affine // running claim of the sumcheck in progress
	cs     cbip.Constraints
	claims []Claim

	tau         []fr.Element
	beta, gamma fr.Element
	c           [2]cbip.Affine // claims on the two trees
	z           []fr.Element
	lambda      fr.Element
	vals        [6]cbip.Affine
	layer       int
}

func (v *verifierSide) sumcheck(tr sumcheck.Challenger, tape *cbip.Tape, ph phase, _ int, rounds *[][]fr.Element) ([]fr.Element, error) {
	degree := gateTimesEq.Degree
	if ph == phaseLayer {
		degree = 3
	}
	r, claim, err := cbip.VerifyRounds(tr, tape, v.claim, degree, *rounds)
	v.claim = claim

	return r, err
}

func (v *verifierSide) send(tape *cbip.Tape, id msg, slot *fr.Element) {
	m := tape.Unmask(*slot)
	switch id {
	case msgRoot1:
		v.c[0] = m
	case msgRoot2:
		v.c[1] = m
	default:
		v.vals[id-msgL1] = m
	}
}

func (v *verifierSide) reveal(msg, *fr.Element) {}

func (v *verifierSide) zero() cbip.Affine { return cbip.Constant(fr.Element{}, v.size) }

func (v *verifierSide) step(_ sumcheck.Challenger, _ *cbip.Tape, id event, x fr.Element) error {
	p := v.proof
	switch id {
	case evGateStart:
		v.tau = v.point
		v.claim = v.zero() // the zerocheck claims the sum 0
	case evGateEnd:
		// final claim = gate(values at r)·eq(r, τ); all values are in clear
		r := v.point
		vals := make([]fr.Element, 9)
		copy(vals[:5], p.GateEvals[:5])
		vals[5] = publicInputAt(v.public, r) // computed by the verifier, not claimed
		copy(vals[6:], p.GateEvals[5:])
		want := gate.Eval(vals)
		eq := fr.One()
		if len(r) > 0 {
			eq = polynomial.EvalEq(r, v.tau)
		}
		want.Mul(&want, &eq).Neg(&want)
		v.cs.Linear = append(v.cs.Linear, v.claim.AddConst(want))

		var zero, one fr.Element
		one.SetOne()
		column := func(b0, b1 fr.Element) []fr.Element { return append([]fr.Element{b0, b1}, r...) }
		v.claims = append(v.claims,
			Claim{Oracle: OracleQL, Point: r, Value: p.GateEvals[0]},
			Claim{Oracle: OracleQR, Point: r, Value: p.GateEvals[1]},
			Claim{Oracle: OracleQM, Point: r, Value: p.GateEvals[2]},
			Claim{Oracle: OracleQO, Point: r, Value: p.GateEvals[3]},
			Claim{Oracle: OracleQC, Point: r, Value: p.GateEvals[4]},
			Claim{Oracle: OracleW, Point: column(zero, zero), Value: p.GateEvals[5]}, // a(r)
			Claim{Oracle: OracleW, Point: column(zero, one), Value: p.GateEvals[6]},  // b(r)
			Claim{Oracle: OracleW, Point: column(one, zero), Value: p.GateEvals[7]},  // c(r)
		)
	case evWiringStart:
		v.beta, v.gamma = v.point[0], v.point[1]
		v.layer, v.z = 0, nil
	case evRoots:
		// the two products are equal
		v.cs.Linear = append(v.cs.Linear, v.c[0].Sub(v.c[1]))
	case evLayerStart:
		v.lambda = x
		v.claim = cbip.Combination(v.size, []fr.Element{fr.One(), x}, v.c[:])
	case evLayerValues:
		// the two products are what the prover says they are …
		v.cs.Mult = append(v.cs.Mult,
			[3]cbip.Affine{v.vals[0], v.vals[1], v.vals[4]},
			[3]cbip.Affine{v.vals[2], v.vals[3], v.vals[5]},
		)
		// … and eq(z, r)·(P₁ + λ·P₂) is the sumcheck's final claim
		eq := fr.One()
		if v.layer > 0 {
			eq = polynomial.EvalEq(v.z, v.point)
		}
		var eqLambda, minusOne fr.Element
		eqLambda.Mul(&eq, &v.lambda)
		minusOne.SetOne()
		minusOne.Neg(&minusOne)
		v.cs.Linear = append(v.cs.Linear, cbip.Combination(v.size,
			[]fr.Element{eq, eqLambda, minusOne},
			[]cbip.Affine{v.vals[4], v.vals[5], v.claim}))
	case evLayerEnd:
		// one claim per tree on the line through its two children
		var oneMinus fr.Element
		oneMinus.SetOne()
		oneMinus.Sub(&oneMinus, &x)
		v.c[0] = cbip.Combination(v.size, []fr.Element{oneMinus, x}, v.vals[0:2])
		v.c[1] = cbip.Combination(v.size, []fr.Element{oneMinus, x}, v.vals[2:4])
		v.z = append(append([]fr.Element(nil), v.point...), x)
		v.layer++
	case evWiringEnd:
		// the leaves are γ + s_id + β·w and γ + s_σ + β·w, at q = v.z
		var bw, want fr.Element
		bw.Mul(&v.beta, &p.WAt).Add(&bw, &v.gamma)
		id := permcheck.IdentityLabel(v.z)
		want.Add(&bw, &id).Neg(&want)
		v.cs.Linear = append(v.cs.Linear, v.c[0].AddConst(want))
		want.Add(&bw, &p.SigmaAt).Neg(&want)
		v.cs.Linear = append(v.cs.Linear, v.c[1].AddConst(want))
		v.claims = append(v.claims,
			Claim{Oracle: OracleW, Point: v.z, Value: p.WAt},
			Claim{Oracle: OracleSigma, Point: v.z, Value: p.SigmaAt},
		)
	}

	return nil
}
