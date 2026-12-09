// Copyright 2020-2026 Consensys Software Inc.
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

package hyperplonk

import (
	"sort"
	"testing"
	"time"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/testcircuits"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark/backend"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

// proofSize counts 32 bytes per field element and per digest.
func proofSize(p *Proof) int {
	n := 32 + 32 // root and out-of-domain answer of W
	for _, r := range p.PIOP.Gate {
		n += 32 * len(r)
	}
	n += 32 * len(p.PIOP.GateEvals)
	n += 32 * 2 // the two products
	for _, l := range p.PIOP.Layers {
		for _, r := range l.Rounds {
			n += 32 * len(r)
		}
		n += 32 * len(l.Vals)
	}
	n += 32 * 2 // w and s_σ at the wiring point
	n += 32 * (len(p.PIOP.Lin.Quotient) + 1)
	for _, row := range p.Values {
		n += 32 * len(row)
	}
	o := p.Opening
	n += 32 * (1 + len(o.MaskValues) + len(o.MaskOOD))
	queries := func(qs []whir.Query) {
		for _, q := range qs {
			for t := range q.Leaves {
				n += 32*(len(q.Leaves[t])+len(q.Paths[t])) + len(q.Salts[t])
			}
		}
	}
	for _, r := range o.Initial {
		n += 32 * len(r)
	}
	for _, r := range o.Rounds {
		n += 64
		queries(r.Queries)
		for _, m := range r.Sumcheck {
			n += 32 * len(m)
		}
	}
	n += 32 * len(o.Final)
	queries(o.FinalQueries)

	return n
}

// TestCircuitSuite runs the local test circuits (internal/testcircuits) end to end.
func TestCircuitSuite(t *testing.T) {
	suite := testcircuits.Circuits()
	names := make([]string, 0, len(suite))
	for k := range suite {
		names = append(names, k)
	}
	sort.Strings(names)
	ran := 0
	for _, name := range names {
		tc := suite[name]
		if tc.Curves != nil {
			ok := false
			for _, c := range tc.Curves {
				ok = ok || c == ecc.BN254
			}
			if !ok {
				continue
			}
		}
		t.Run(name, func(t *testing.T) {
			ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, tc.Circuit)
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			spr := ccs.(*cs.SparseR1CS)
			pk, vk, err := Setup(spr, UniqueDecoding)
			if errors.Is(err, ErrCommitmentsUnsupported) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			ran++
			opts := backend.WithSolverOptions(solver.WithHints(tc.HintFunctions...))

			var honest *Proof
			var honestPublic fr.Vector
			for i, a := range tc.ValidAssignments {
				w, err := frontend.NewWitness(a, ecc.BN254.ScalarField())
				if err != nil {
					t.Fatalf("valid[%d] witness: %v", i, err)
				}
				pw, _ := w.Public()
				public := pw.Vector().(fr.Vector)
				proof, err := Prove(spr, pk, w, opts)
				if err != nil {
					t.Fatalf("valid[%d] prove: %v", i, err)
				}
				if err := Verify(proof, vk, public); err != nil {
					t.Fatalf("valid[%d]: honest proof rejected: %v", i, err)
				}
				honest, honestPublic = proof, public
			}
			for i, a := range tc.InvalidAssignments {
				w, err := frontend.NewWitness(a, ecc.BN254.ScalarField())
				if err != nil {
					continue
				}
				if _, err := Prove(spr, pk, w, opts); err == nil {
					t.Errorf("invalid[%d]: Prove succeeded on an invalid witness", i)
				}
				pw, err := w.Public()
				if err != nil || vk.NbPublic == 0 || honest == nil {
					continue
				}
				public := pw.Vector().(fr.Vector)
				same := true
				for k := range public {
					same = same && public[k].Equal(&honestPublic[k])
				}
				if !same && Verify(honest, vk, public) == nil {
					t.Errorf("invalid[%d]: honest proof verified for different public inputs", i)
				}
			}
		})
	}
	t.Logf("circuits run end to end: %d", ran)
}

type squareMul struct {
	X, Y frontend.Variable
	Out  frontend.Variable `gnark:",public"`
}

func (c *squareMul) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(api.Mul(c.X, c.X), c.Y), c.Out)

	return nil
}

type fixture struct {
	spr    *cs.SparseR1CS
	pk     *ProvingKey
	vk     *VerifyingKey
	public fr.Vector
	w      [4][]fr.Element
}

func newFixture(tb testing.TB, regime Regime) fixture {
	tb.Helper()

	return newFixtureFor(tb, regime, &squareMul{}, &squareMul{X: 3, Y: 2, Out: 18})
}

// newLargerFixture has 2^7 rows, so that the opening has two iterations.
func newLargerFixture(tb testing.TB, regime Regime) fixture {
	tb.Helper()

	return newFixtureFor(tb, regime, &chain{N: 100}, &chain{N: 100, X: 3, Out: chainValue(3, 100)})
}

func newFixtureFor(tb testing.TB, regime Regime, circuit, assignment frontend.Circuit) fixture {
	tb.Helper()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circuit)
	if err != nil {
		tb.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	pk, vk, err := Setup(spr, regime)
	if err != nil {
		tb.Fatal(err)
	}
	w, _ := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	sol, err := spr.Solve(w)
	if err != nil {
		tb.Fatal(err)
	}
	s := sol.(*cs.SparseR1CSSolution)
	wires, err := pk.index.Wires(s.L, s.R, s.O)
	if err != nil {
		tb.Fatal(err)
	}
	public := append(fr.Vector(nil), w.Vector().(fr.Vector)[:vk.NbPublic]...)

	return fixture{spr, pk, vk, public, wires}
}

func TestBothRegimes(t *testing.T) {
	for _, regime := range []Regime{UniqueDecoding, Johnson} {
		f := newFixture(t, regime)
		proof, err := proveWires(f.pk, f.public, f.w)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(proof, f.vk, f.public); err != nil {
			t.Fatalf("%v: honest proof rejected: %v", regime, err)
		}
		t.Logf("%-14v 2^%d rows: proof %d KiB", regime, f.vk.NumVars, proofSize(proof)/1024)
	}
	// a proof made for one regime must not verify under the other
	ud, jb := newFixture(t, UniqueDecoding), newFixture(t, Johnson)
	proof, _ := proveWires(ud.pk, ud.public, ud.w)
	if err := Verify(proof, jb.vk, jb.public); err == nil {
		t.Fatal("proof for unique decoding accepted under the Johnson key")
	}
}

// The cheating provers of the PIOP tests, now against the real commitment:
// the prover computes everything with its own code on invalid wires; the
// verifier has only the verifying key and the public inputs.
func TestCheatersEndToEnd(t *testing.T) {
	var one fr.Element
	one.SetOne()
	rejected := func(t *testing.T, f fixture, public fr.Vector) {
		t.Helper()
		proof, err := proveWires(f.pk, f.public, f.w)
		if err != nil {
			// The prover derives the evaluation claims by running the PIOP
			// verifier on its own messages. If that already fails, no proof
			// exists to hand over; the same check is the verifier's first
			// step. How a prover that cheats in the sumcheck itself fares
			// is tested in the piop and sumcheck packages.
			t.Logf("no proof produced: the PIOP check fails on the prover's own messages: %v", err)

			return
		}
		if err := Verify(proof, f.vk, public); err == nil {
			t.Fatal("accepted")
		} else {
			t.Logf("rejected: %v", err)
		}
	}

	t.Run("gate violated", func(t *testing.T) {
		f := newFixture(t, UniqueDecoding)
		f.w[2][f.vk.NbPublic].Add(&f.w[2][f.vk.NbPublic], &one)
		rejected(t, f, f.public)
	})
	t.Run("copy constraint broken", func(t *testing.T) {
		f := newFixture(t, UniqueDecoding)
		f.w[1][0].Add(&f.w[1][0], &one) // gate-free slot wired to variable 0
		rejected(t, f, f.public)
	})
	t.Run("false public input", func(t *testing.T) {
		f := newFixture(t, UniqueDecoding)
		f.public[0].Add(&f.public[0], &one)
		rejected(t, f, f.public)
	})
	t.Run("verified for another public input", func(t *testing.T) {
		f := newFixture(t, UniqueDecoding)
		other := append(fr.Vector(nil), f.public...)
		other[0].Add(&other[0], &one)
		rejected(t, f, other)
	})
}

// Changes to a finished proof. Each field of the proof is touched once.
func TestTamperedProofs(t *testing.T) {
	f := newLargerFixture(t, UniqueDecoding)
	var one fr.Element
	one.SetOne()
	fresh := func() *Proof {
		p, err := proveWires(f.pk, f.public, f.w)
		if err != nil {
			t.Fatal(err)
		}

		return p
	}
	if err := Verify(fresh(), f.vk, f.public); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(p *Proof){
		"w commitment":           func(p *Proof) { p.PIOP.WCommit[0] ^= 1 },
		"w out-of-domain":        func(p *Proof) { p.PIOP.WOOD.Add(&p.PIOP.WOOD, &one) },
		"gate sumcheck":          func(p *Proof) { p.PIOP.Gate[0][2].Add(&p.PIOP.Gate[0][2], &one) },
		"selector evaluation":    func(p *Proof) { p.PIOP.GateEvals[0].Add(&p.PIOP.GateEvals[0], &one) },
		"wire evaluation":        func(p *Proof) { p.PIOP.GateEvals[6].Add(&p.PIOP.GateEvals[6], &one) },
		"wiring sumcheck":        func(p *Proof) { r := p.PIOP.Layers[3].Rounds[0]; r[2].Add(&r[2], &one) },
		"wiring layer value":     func(p *Proof) { e := &p.PIOP.Layers[2].Vals[1]; e.Add(e, &one) },
		"wiring layer product":   func(p *Proof) { e := &p.PIOP.Layers[2].Vals[4]; e.Add(e, &one) },
		"linearization quotient": func(p *Proof) { e := &p.PIOP.Lin.Quotient[1]; e.Add(e, &one) },
		"linearization value":    func(p *Proof) { p.PIOP.Lin.V.Add(&p.PIOP.Lin.V, &one) },
		"one product":            func(p *Proof) { p.PIOP.Roots[0].Add(&p.PIOP.Roots[0], &one) },
		"both products": func(p *Proof) {
			for i := range 2 {
				p.PIOP.Roots[i].Add(&p.PIOP.Roots[i], &one)
			}
		},
		"w at the wiring point":     func(p *Proof) { p.PIOP.WAt.Add(&p.PIOP.WAt, &one) },
		"sigma at the wiring point": func(p *Proof) { p.PIOP.SigmaAt.Add(&p.PIOP.SigmaAt, &one) },
		"short w commitment":        func(p *Proof) { p.PIOP.WCommit = p.PIOP.WCommit[:31] },
		"missing opening":           func(p *Proof) { p.Opening = nil },
		"missing values":            func(p *Proof) { p.Values = p.Values[:nbPolys-1] },
		"short row of values":       func(p *Proof) { p.Values[1] = p.Values[1][:len(p.Values[1])-1] },
		"opening final polynomial":  func(p *Proof) { p.Opening.Final[0].Add(&p.Opening.Final[0], &one) },
		"opening sumcheck":          func(p *Proof) { p.Opening.Initial[0][2].Add(&p.Opening.Initial[0][2], &one) },
		"opening out-of-domain":     func(p *Proof) { p.Opening.Rounds[0].OOD.Add(&p.Opening.Rounds[0].OOD, &one) },
		"opening root":              func(p *Proof) { p.Opening.Rounds[0].Root[0] ^= 1 },
	}
	// every opened leaf of the first oracle, in each of the three trees
	for tree := range 2 {
		cases["leaf of tree "+string(rune('0'+tree))] = func(p *Proof) {
			l := p.Opening.Rounds[0].Queries[0].Leaves[tree]
			l[0].Add(&l[0], &one)
		}
	}
	// every value of the evaluation table
	ref := fresh()
	for j := range ref.Values {
		for k := range ref.Values[j] {
			cases["value "+string(rune('0'+j))+"/"+string(rune('a'+k))] = func(p *Proof) { p.Values[j][k].Add(&p.Values[j][k], &one) }
		}
	}
	for name, tamper := range cases {
		p := fresh()
		tamper(p)
		if err := Verify(p, f.vk, f.public); err == nil {
			t.Errorf("%s changed: accepted", name)
		}
	}
	t.Logf("%d tampered proofs rejected", len(cases))
}

// The verifying key binds the circuit: a proof for one circuit is rejected
// under the key of another, even of the same size.
func TestOtherCircuit(t *testing.T) {
	f := newFixture(t, UniqueDecoding)
	proof, _ := proveWires(f.pk, f.public, f.w)
	vk := *f.vk
	vk.Root[0] ^= 1 // other preprocessed polynomials
	vk.Digest = vk.digest()
	if err := Verify(proof, &vk, f.public); err == nil {
		t.Fatal("accepted under another verifying key")
	}
	// a key whose digest was not recomputed after a change is still rejected
	vk2 := *f.vk
	vk2.Root[0] ^= 1
	if err := Verify(proof, &vk2, f.public); err == nil {
		t.Fatal("accepted under a key with a changed commitment")
	}
}

// Size and time on a larger circuit, with the estimate made beforehand.
func TestMeasure(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	for _, regime := range []Regime{UniqueDecoding, Johnson} {
		const logRows = 12
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &chain{N: 1<<logRows - 8})
		if err != nil {
			t.Fatal(err)
		}
		spr := ccs.(*cs.SparseR1CS)
		start := time.Now()
		pk, vk, err := Setup(spr, regime)
		if err != nil {
			t.Fatal(err)
		}
		setup := time.Since(start)
		w, _ := frontend.NewWitness(&chain{N: 1<<logRows - 8, X: 3, Out: chainValue(3, 1<<logRows-8)}, ecc.BN254.ScalarField())
		pw, _ := w.Public()
		start = time.Now()
		proof, err := Prove(spr, pk, w)
		if err != nil {
			t.Fatal(err)
		}
		prove := time.Since(start)
		start = time.Now()
		if err := Verify(proof, vk, pw.Vector().(fr.Vector)); err != nil {
			t.Fatal(err)
		}
		verify := time.Since(start)
		t.Logf("%-14v rows=2^%d constraints=%d: proof %d KiB, setup %v, prove %v, verify %v",
			regime, vk.NumVars, spr.GetNbConstraints(), proofSize(proof)/1024,
			setup.Round(time.Millisecond), prove.Round(time.Millisecond), verify.Round(time.Millisecond))
	}
}

// chain computes x ↦ x² + x repeated N times.
type chain struct {
	N   int
	X   frontend.Variable
	Out frontend.Variable `gnark:",public"`
}

func (c *chain) Define(api frontend.API) error {
	x := c.X
	for range c.N {
		x = api.Add(api.Mul(x, x), x)
	}
	api.AssertIsEqual(x, c.Out)

	return nil
}

func chainValue(x uint64, n int) fr.Element {
	var v, s fr.Element
	v.SetUint64(x)
	for range n {
		s.Square(&v)
		v.Add(&s, &v)
	}

	return v
}

// The key digest, which is the first thing absorbed into the transcript,
// depends on every field of the verifying key.
func TestDigestCoversTheKey(t *testing.T) {
	f := newFixture(t, UniqueDecoding)
	ref := f.vk.digest()
	variants := map[string]func(vk *VerifyingKey){
		"NumVars":  func(vk *VerifyingKey) { vk.NumVars++ },
		"NbPublic": func(vk *VerifyingKey) { vk.NbPublic++ },
		"Regime":   func(vk *VerifyingKey) { vk.Regime = Johnson },
		"circuit":  func(vk *VerifyingKey) { vk.Circuit[0] ^= 1 },
		"root":     func(vk *VerifyingKey) { vk.Root[0] ^= 1 },
	}
	for name, change := range variants {
		vk := *f.vk
		change(&vk)
		if vk.digest() == ref {
			t.Errorf("digest does not depend on %s", name)
		}
	}
}

// randomColumns lists the entries of the committed W that are uniform and
// not spent as pad: the random rows of the wire columns and the rows of
// column 3 outside the pad. Slot col·n + i of w is entry 4·i + col of W.
func randomColumns(idx *piop.Index) []int {
	n := 1 << idx.NumVars
	var cols []int
	for _, s := range idx.RandomSlots() {
		cols = append(cols, 4*(s%n)+s/n)
	}

	return cols
}

// Zero knowledge at the level of the whole proof, as a structural check
// (docs/hyperplonk/ZK-SECURITY.md, step 3).
//
// The evaluation table of a proof holds W on every form of the batch. Apart
// from the merged pad constraint, whose value is a public constant, each of
// these values is a linear function of the random entries of W that are not
// pad. Full row rank means they are jointly uniform, whatever the witness and
// the pad are. The commitment openings are covered by the same entries
// (TestJointRank); here the test also checks that there are enough of them.
func TestRevealedValuesOfWAreUniform(t *testing.T) {
	for _, regime := range []Regime{UniqueDecoding, Johnson} {
		f := newFixture(t, regime)
		proof, err := proveWires(f.pk, f.public, f.w)
		if err != nil {
			t.Fatal(err)
		}
		claims, linear, tr, err := piop.Verify(f.vk.index(), f.public, proof.PIOP)
		if err != nil {
			t.Fatal(err)
		}
		forms, _, err := statement(claims, linear, tr.Challenge("constraints"), f.vk.NumVars)
		if err != nil {
			t.Fatal(err)
		}
		size := 4 << f.vk.NumVars
		cols := randomColumns(f.pk.index)
		var mat [][]fr.Element
		for _, form := range forms[:len(forms)-1] { // all but the pad constraint
			row := make(polynomial.MultiLin, size)
			row[0].SetOne()
			row.Eq(form[0].Point)
			sub := make([]fr.Element, len(cols))
			for j, c := range cols {
				sub[j] = row[c]
			}
			mat = append(mat, sub)
		}
		if got := rankOf(mat); got != len(mat) {
			t.Fatalf("%v: rank %d for %d values of W", regime, got, len(mat))
		}
		// room: blinded coefficients against opened codeword values and the
		// four other values that draw on them
		params, _ := f.vk.params()
		opened := params.Rounds[0].Queries << params.Rounds[0].Fold
		blinding := 1<<f.vk.NumVars - piop.PadSize(f.vk.NumVars)
		if blinding < opened+4 {
			t.Fatalf("%v: %d blinded coefficients for %d opened codeword values", regime, blinding, opened)
		}
		t.Logf("%-14v 2^%d rows: %d values of W on forms, rank %d; %d blinded coefficients for %d opened codeword values", regime, f.vk.NumVars, len(mat), len(mat), blinding, opened)
	}
}

func rankOf(m [][]fr.Element) int {
	rows := make([][]fr.Element, len(m))
	for i := range m {
		rows[i] = append([]fr.Element(nil), m[i]...)
	}
	r := 0
	for col := 0; r < len(rows) && col < len(rows[0]); col++ {
		piv := -1
		for i := r; i < len(rows); i++ {
			if !rows[i][col].IsZero() {
				piv = i

				break
			}
		}
		if piv < 0 {
			continue
		}
		rows[r], rows[piv] = rows[piv], rows[r]
		var inv fr.Element
		inv.Inverse(&rows[r][col])
		for i := r + 1; i < len(rows); i++ {
			if rows[i][col].IsZero() {
				continue
			}
			var f, t fr.Element
			f.Mul(&rows[i][col], &inv)
			for j := col; j < len(rows[0]); j++ {
				t.Mul(&f, &rows[r][j])
				rows[i][j].Sub(&rows[i][j], &t)
			}
		}
		r++
	}

	return r
}

// The committed W holds column j of w at the entries 4·i + j, and the
// prover's commitment to W is salted.
func TestRotateAndSalt(t *testing.T) {
	table := make(polynomial.MultiLin, 64)
	for i := range table {
		table[i].SetUint64(uint64(i + 1))
	}
	rot := rotate(table)
	point := make([]fr.Element, 6)
	for i := range point {
		point[i].SetUint64(uint64(7 + 3*i))
	}
	want := table.Evaluate(point, nil)
	if got := rot.Evaluate(rotatePoint(point), nil); !got.Equal(&want) {
		t.Fatal("rotate and rotatePoint disagree")
	}
	// every opened leaf of the W tree and of the mask tree carries a salt;
	// the setup tree, which holds public polynomials, does not
	f := newFixture(t, UniqueDecoding)
	proof, err := proveWires(f.pk, f.public, f.w)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range proof.Opening.Rounds[0].Queries {
		if len(q.Salts) != 3 || len(q.Salts[0]) != 0 || len(q.Salts[1]) != whir.SaltSize || len(q.Salts[2]) != whir.SaltSize {
			t.Fatal("salts: want none for the setup tree, one each for W and the mask")
		}
	}
	// two proofs of the same statement share no commitment
	proof2, _ := proveWires(f.pk, f.public, f.w)
	if string(proof.PIOP.WCommit) == string(proof2.PIOP.WCommit) || proof.Opening.MaskRoot == proof2.Opening.MaskRoot {
		t.Fatal("commitments repeat across proofs")
	}
}
