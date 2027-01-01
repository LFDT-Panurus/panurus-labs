/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"bytes"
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
	"github.com/consensys/gnark/std/lookup/logderivlookup"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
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
	queries := func(qs []whir.Query, octo [][]whir.Digest) {
		for _, q := range qs {
			for t := range q.Leaves {
				pathLen := 0
				if t < len(q.Paths) {
					pathLen = len(q.Paths[t])
				}
				n += 32*(len(q.Leaves[t])+pathLen) + len(q.Salts[t])
			}
		}
		for _, co := range octo {
			n += 32 * len(co)
		}
	}
	for _, r := range o.Initial {
		n += 32 * len(r)
	}
	for _, r := range o.Rounds {
		n += 64
		queries(r.Queries, r.OctopusPaths)
		for _, m := range r.Sumcheck {
			n += 32 * len(m)
		}
	}
	n += 32 * len(o.Final)
	queries(o.FinalQueries, o.FinalOctopusPaths)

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
	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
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
	// a proof made for one regime must not verify under another
	ud, jb, cp := newFixture(t, UniqueDecoding), newFixture(t, Johnson), newFixture(t, Capacity)
	proof, _ := proveWires(ud.pk, ud.public, ud.w)
	if err := Verify(proof, jb.vk, jb.public); err == nil {
		t.Fatal("proof for unique decoding accepted under the Johnson key")
	}
	if err := Verify(proof, cp.vk, cp.public); err == nil {
		t.Fatal("proof for unique decoding accepted under the Capacity key")
	}
	capProof, _ := proveWires(cp.pk, cp.public, cp.w)
	if err := Verify(capProof, jb.vk, jb.public); err == nil {
		t.Fatal("proof for capacity accepted under the Johnson key")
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
		"NumVars":      func(vk *VerifyingKey) { vk.NumVars++ },
		"NbPublic":     func(vk *VerifyingKey) { vk.NbPublic++ },
		"Regime":       func(vk *VerifyingKey) { vk.Regime = Johnson },
		"MaxFinalVars": func(vk *VerifyingKey) { vk.MaxFinalVars = 6 },
		"circuit":      func(vk *VerifyingKey) { vk.Circuit[0] ^= 1 },
		"root":         func(vk *VerifyingKey) { vk.Root[0] ^= 1 },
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

type logDerivLookupCircuit struct {
	Idx frontend.Variable
	Val frontend.Variable `gnark:",public"`
}

func (c *logDerivLookupCircuit) Define(api frontend.API) error {
	tbl := logderivlookup.New(api)
	for i := range 16 {
		tbl.Insert(i*i + 3)
	}
	got := tbl.Lookup(c.Idx)[0]
	api.AssertIsEqual(got, c.Val)

	return nil
}

// multiCommitCircuit uses 5 independent api.Commit calls (the maximum supported,
// exercising multi-polynomial Qcp packing across 2 setup tables and 5 B trees).
type multiCommitCircuit struct {
	X   [5]frontend.Variable
	Out frontend.Variable `gnark:",public"`
}

func (c *multiCommitCircuit) Define(api frontend.API) error {
	committer, ok := api.(frontend.Committer)
	if !ok {
		return errors.New("api does not implement frontend.Committer")
	}
	sum := frontend.Variable(0)
	for i := range 5 {
		chal, err := committer.Commit(c.X[i])
		if err != nil {
			return err
		}
		// Bind c.X[i] with chal so the solver actually depends on the commitment.
		sum = api.Add(sum, api.Mul(c.X[i], chal))
		// Keep Out independent of the random Fiat-Shamir challenge by canceling it.
		sum = api.Sub(sum, api.Mul(c.X[i], chal))
		sum = api.Add(sum, c.X[i])
	}
	api.AssertIsEqual(sum, c.Out)

	return nil
}

type tooManyCommitsCircuit struct {
	X   [6]frontend.Variable
	Out frontend.Variable `gnark:",public"`
}

func (c *tooManyCommitsCircuit) Define(api frontend.API) error {
	committer, ok := api.(frontend.Committer)
	if !ok {
		return errors.New("api does not implement frontend.Committer")
	}
	sum := frontend.Variable(0)
	for i := range 6 {
		chal, err := committer.Commit(c.X[i])
		if err != nil {
			return err
		}
		sum = api.Add(sum, api.Mul(c.X[i], chal))
		sum = api.Sub(sum, api.Mul(c.X[i], chal))
		sum = api.Add(sum, c.X[i])
	}
	api.AssertIsEqual(sum, c.Out)

	return nil
}

func TestBSB22LogDerivLookup(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &logDerivLookupCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	w, err := frontend.NewWitness(&logDerivLookupCircuit{Idx: 9, Val: 84}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	for _, regime := range []Regime{UniqueDecoding, Johnson} {
		t.Run(regime.String(), func(t *testing.T) {
			pk, vk, err := Setup(spr, regime)
			if err != nil {
				t.Fatal(err)
			}
			if len(vk.CommitmentConstraintIndexes) == 0 {
				t.Fatal("expected non-empty CommitmentConstraintIndexes")
			}
			proof, err := Prove(spr, pk, w)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(proof, vk, public); err != nil {
				t.Fatalf("honest proof rejected: %v", err)
			}

			// Wrong witness rejected by Prove.
			badW, _ := frontend.NewWitness(&logDerivLookupCircuit{Idx: 9, Val: 85}, ecc.BN254.ScalarField())
			if _, err := Prove(spr, pk, badW); err == nil {
				t.Fatal("Prove succeeded on invalid witness")
			}

			// Different public input rejected by Verify.
			var one fr.Element
			one.SetOne()
			otherPub := append(fr.Vector(nil), public...)
			otherPub[0].Add(&otherPub[0], &one)
			if err := Verify(proof, vk, otherPub); err == nil {
				t.Fatal("accepted for different public input")
			}

			// Tampering with every BSB22 field must be rejected.
			tamperCases := map[string]func(p *Proof){
				"BCommits": func(p *Proof) { p.PIOP.BCommits[0][0] ^= 1 },
				"BOOD":     func(p *Proof) { p.PIOP.BOOD[0].Add(&p.PIOP.BOOD[0], &one) },
				"QcpEvals": func(p *Proof) { p.PIOP.QcpEvals[0].Add(&p.PIOP.QcpEvals[0], &one) },
				"BEvals":   func(p *Proof) { p.PIOP.BEvals[0].Add(&p.PIOP.BEvals[0], &one) },
				"B leaf": func(p *Proof) {
					p.Opening.Rounds[0].Queries[0].Leaves[1][0].Add(&p.Opening.Rounds[0].Queries[0].Leaves[1][0], &one)
				},
			}
			for name, tamper := range tamperCases {
				p, err := Prove(spr, pk, w)
				if err != nil {
					t.Fatal(err)
				}
				tamper(p)
				if err := Verify(p, vk, public); err == nil {
					t.Errorf("tampered %s accepted", name)
				}
			}
		})
	}
}

func TestBSB22MultiCommitments(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &multiCommitCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	pk, vk, err := Setup(spr, UniqueDecoding)
	if err != nil {
		t.Fatal(err)
	}
	if len(vk.CommitmentConstraintIndexes) != 5 {
		t.Fatalf("expected 5 commitments, got %d", len(vk.CommitmentConstraintIndexes))
	}
	w, err := frontend.NewWitness(&multiCommitCircuit{
		X:   [5]frontend.Variable{2, 3, 5, 7, 11},
		Out: 28,
	}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	proof, err := Prove(spr, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(proof, vk, pw.Vector().(fr.Vector)); err != nil {
		t.Fatalf("5-commitment proof rejected: %v", err)
	}

	// Exceeding MaxCommitments must fail Setup with ErrCommitmentsUnsupported.
	ccs6, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &tooManyCommitsCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Setup(ccs6.(*cs.SparseR1CS), UniqueDecoding); !errors.Is(err, ErrCommitmentsUnsupported) {
		t.Fatalf("6 commitments: got %v, want ErrCommitmentsUnsupported", err)
	}
}

func TestLuTPointBitOrder(t *testing.T) {
	for _, tc := range []struct{ mu, kT int }{
		{12, 10},
		{13, 10},
		{14, 11},
		{14, 12},
	} {
		n := 1 << tc.mu
		nT := 1 << tc.kT
		qC := make(polynomial.MultiLin, n)
		qLuSel := make(polynomial.MultiLin, n)
		qLuTID := make(polynomial.MultiLin, n)
		tID := make(polynomial.MultiLin, nT)
		tKey := make(polynomial.MultiLin, nT)
		tVal := make(polynomial.MultiLin, nT)
		for _, tbl := range []polynomial.MultiLin{qC, qLuSel, qLuTID, tID, tKey, tVal} {
			if err := rnd.Fill(tbl); err != nil {
				t.Fatal(err)
			}
		}

		packedC := make(polynomial.MultiLin, 4*n)
		for i := range n {
			packedC[4*i] = qC[i]
			packedC[4*i+1] = qLuSel[i]
			packedC[4*i+2] = qLuTID[i]
		}
		for j := range nT {
			packedC[4*j+3] = tID[j]
			packedC[4*(nT+j)+3] = tKey[j]
			packedC[4*(2*nT+j)+3] = tVal[j]
		}

		var zero, one fr.Element
		one.SetOne()
		qQ := make([]fr.Element, tc.mu)
		if err := rnd.Fill(qQ); err != nil {
			t.Fatal(err)
		}
		for cIdx, tcCol := range []struct {
			tbl    polynomial.MultiLin
			b0, b1 fr.Element
		}{
			{qC, zero, zero},
			{qLuSel, zero, one},
			{qLuTID, one, zero},
		} {
			pt := make([]fr.Element, tc.mu+2)
			copy(pt, qQ)
			pt[tc.mu] = tcCol.b0
			pt[tc.mu+1] = tcCol.b1
			want := tcCol.tbl.Evaluate(qQ, nil)
			got := packedC.Evaluate(pt, nil)
			if !got.Equal(&want) {
				t.Fatalf("mu=%d kT=%d col=%d: polyC(pt) = %s, want %s", tc.mu, tc.kT, cIdx, got.String(), want.String())
			}
		}

		qT := make([]fr.Element, tc.kT)
		if err := rnd.Fill(qT); err != nil {
			t.Fatal(err)
		}
		padBits := tc.mu - tc.kT
		for cIdx, tcTbl := range []struct {
			tbl    polynomial.MultiLin
			b0, b1 fr.Element
		}{
			{tID, zero, zero},
			{tKey, zero, one},
			{tVal, one, zero},
		} {
			pt := make([]fr.Element, tc.mu+2)
			pt[padBits-2] = tcTbl.b0
			pt[padBits-1] = tcTbl.b1
			copy(pt[padBits:tc.mu], qT)
			pt[tc.mu] = one
			pt[tc.mu+1] = one
			want := tcTbl.tbl.Evaluate(qT, nil)
			got := packedC.Evaluate(pt, nil)
			if !got.Equal(&want) {
				t.Fatalf("mu=%d kT=%d luT=%d: polyC(pt) = %s, want %s", tc.mu, tc.kT, cIdx, got.String(), want.String())
			}
		}
	}
}

type nativeLookupCircuit struct {
	K1, K2, K3 frontend.Variable
	Sum        frontend.Variable `gnark:",public"`
	KeySum     frontend.Variable `gnark:",public"`
	collector  *nativelookup.Collector
}

func (c *nativeLookupCircuit) Define(api frontend.API) error {
	nativelookup.AttachToAPI(api, c.collector)
	sq := c.collector.RegisterTable("squares", []uint64{0, 1, 4, 9, 16, 25, 36, 49, 64, 81, 100, 121, 144, 169, 196, 225})
	dbl := c.collector.RegisterTable("doubles", []uint64{0, 2, 4, 6, 8, 10, 12, 14})
	api.AssertIsEqual(api.Add(c.K1, c.K2, c.K3), c.KeySum)
	v1 := sq.Lookup(api, c.K1)
	v2 := sq.Lookup(api, c.K2)
	v3 := dbl.Lookup(api, c.K3)
	api.AssertIsEqual(api.Add(v1, v2, v3), c.Sum)

	return nil
}

type combinedBSB22AndLookupCircuit struct {
	K         frontend.Variable
	Out       frontend.Variable `gnark:",public"`
	collector *nativelookup.Collector
}

func (c *combinedBSB22AndLookupCircuit) Define(api frontend.API) error {
	nativelookup.AttachToAPI(api, c.collector)
	sq := c.collector.RegisterTable("squares", []uint64{0, 1, 4, 9})
	v := sq.Lookup(api, c.K)
	t := logderivlookup.New(api)
	for i := range 4 {
		t.Insert(i * i)
	}
	v2 := t.Lookup(c.K)[0]
	api.AssertIsEqual(api.Add(v, v2), c.Out)

	return nil
}

func compileNativeLookupCircuit(tb testing.TB) (*cs.SparseR1CS, *nativelookup.Spec) {
	tb.Helper()
	col := nativelookup.NewCollector()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &nativeLookupCircuit{collector: col})
	if err != nil {
		tb.Fatal(err)
	}
	spec, err := col.Spec()
	if err != nil {
		tb.Fatal(err)
	}

	return ccs.(*cs.SparseR1CS), spec
}

func TestNativeLookupEndToEnd(t *testing.T) {
	spr, spec := compileNativeLookupCircuit(t)
	// squares[5] + squares[5] + doubles[3] = 25 + 25 + 6 = 56, KeySum = 13.
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
		t.Run(regime.String(), func(t *testing.T) {
			pk, vk, err := SetupWithLookups(spr, spec, regime)
			if err != nil {
				t.Fatal(err)
			}
			if vk.LookupTableVars == 0 {
				t.Fatal("expected non-zero LookupTableVars")
			}

			proof, err := Prove(spr, pk, w)
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}
			if err := Verify(proof, vk, public); err != nil {
				t.Fatalf("honest native-lookup proof rejected: %v", err)
			}

			var one fr.Element
			one.SetOne()

			// Different public inputs must be rejected.
			otherPub := append(fr.Vector(nil), public...)
			otherPub[0].Add(&otherPub[0], &one)
			if err := Verify(proof, vk, otherPub); err == nil {
				t.Fatal("accepted for different public input")
			}

			// Tampered vk.LookupTableVars must be rejected.
			badVK := *vk
			badVK.LookupTableVars = 0
			badVK.Digest = badVK.digest()
			if err := Verify(proof, &badVK, public); err == nil {
				t.Fatal("accepted with zeroed vk.LookupTableVars")
			}

			// Solve honest wires to construct cheating provers.
			sol, err := spr.Solve(w, solver.OverrideHint(
				solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
				pk.index.LookupSolverHint(),
			))
			if err != nil {
				t.Fatal(err)
			}
			solution := sol.(*cs.SparseR1CSSolution)
			wires, err := pk.index.Wires(solution.L, solution.R, solution.O)
			if err != nil {
				t.Fatal(err)
			}

			// Forged out-of-table (key, val) in lookup row must be rejected.
			t.Run("forged out-of-table witness", func(t *testing.T) {
				badWires := wires
				for c := range 4 {
					badWires[c] = append([]fr.Element(nil), wires[c]...)
				}
				qRow := pk.index.LookupQueryOffset()
				badWires[1][qRow].Add(&badWires[1][qRow], &one)
				p, err := proveWires(pk, public, badWires)
				if err != nil {
					t.Fatal(err)
				}
				if err := Verify(p, vk, public); err == nil {
					t.Fatal("forged out-of-table lookup witness accepted")
				}
			})

			// Forged multiplicity M in column 3 must be rejected.
			t.Run("forged multiplicity", func(t *testing.T) {
				badWires := wires
				for c := range 4 {
					badWires[c] = append([]fr.Element(nil), wires[c]...)
				}
				mRow := piop.MultRow(pk.index.NumVars, pk.index.LookupTableVars, 0)
				badWires[3][mRow].Add(&badWires[3][mRow], &one)
				p, err := proveWires(pk, public, badWires)
				if err != nil {
					t.Fatal(err)
				}
				if err := Verify(p, vk, public); err == nil {
					t.Fatal("forged multiplicity accepted")
				}
			})

			// Tampering with every LookupProof field must be rejected.
			tamperCases := map[string]func(p *Proof){
				"Roots[0]":       func(p *Proof) { p.PIOP.Lookup.Roots[0].Add(&p.PIOP.Lookup.Roots[0], &one) },
				"Roots[4]":       func(p *Proof) { p.PIOP.Lookup.Roots[4].Add(&p.PIOP.Lookup.Roots[4], &one) },
				"QueryLayers[0]": func(p *Proof) { p.PIOP.Lookup.QueryLayers[0].Vals[0].Add(&p.PIOP.Lookup.QueryLayers[0].Vals[0], &one) },
				"TableLayers[0]": func(p *Proof) { p.PIOP.Lookup.TableLayers[0].Vals[4].Add(&p.PIOP.Lookup.TableLayers[0].Vals[4], &one) },
				"QueryEvals[2]":  func(p *Proof) { p.PIOP.Lookup.QueryEvals[2].Add(&p.PIOP.Lookup.QueryEvals[2], &one) },
				"TableEvals[2]":  func(p *Proof) { p.PIOP.Lookup.TableEvals[2].Add(&p.PIOP.Lookup.TableEvals[2], &one) },
				"MaskedM":        func(p *Proof) { p.PIOP.Lookup.MaskedM.Add(&p.PIOP.Lookup.MaskedM, &one) },
			}
			for tcName, tamper := range tamperCases {
				t.Run("tampered "+tcName, func(t *testing.T) {
					p, err := Prove(spr, pk, w)
					if err != nil {
						t.Fatal(err)
					}
					tamper(p)
					if err := Verify(p, vk, public); err == nil {
						t.Fatalf("tampered %s accepted", tcName)
					}
				})
			}
		})
	}

	// Mutual exclusion: combining BSB22 commitments and native lookups must fail.
	t.Run("reject BSB22 + native lookups", func(t *testing.T) {
		col := nativelookup.NewCollector()
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &combinedBSB22AndLookupCircuit{collector: col})
		if err != nil {
			t.Fatal(err)
		}
		combSpec, err := col.Spec()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := SetupWithLookups(ccs.(*cs.SparseR1CS), combSpec, UniqueDecoding); !errors.Is(err, ErrLookupsAndCommitmentsUnsupported) {
			t.Fatalf("BSB22+lookups: got %v, want ErrLookupsAndCommitmentsUnsupported", err)
		}
	})
}

func TestNativeLookupHVZKRank(t *testing.T) {
	spr, spec := compileNativeLookupCircuit(t)
	pk, vk, err := SetupWithLookups(spr, spec, Johnson)
	if err != nil {
		t.Fatal(err)
	}
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	proof, err := Prove(spr, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	params, err := vk.params()
	if err != nil {
		t.Fatal(err)
	}
	claims, linear, tr, err := piop.Verify(vk.index(), public, proof.PIOP)
	if err != nil {
		t.Fatal(err)
	}
	forms, _, err := statementWithScratch(nil, claims, linear, tr.Challenge("constraints"), vk.NumVars, 0, vk.LookupTableVars, vk.EffectiveLookupQueryVars(), vk.PairedGate)
	if err != nil {
		t.Fatal(err)
	}
	roots := make([]whir.Digest, 2)
	roots[0] = vk.Root
	copy(roots[1][:], proof.PIOP.WCommit)
	rev, err := whir.Reveal(tr, params, roots, []int{3, 1}, []bool{false, true}, forms, proof.Values, proof.Opening)
	if err != nil {
		t.Fatal(err)
	}

	m := params.NumVars
	size := 1 << m
	var points [][]fr.Element
	seen := map[int]bool{}
	for _, leaf := range rev.Leaves {
		if seen[leaf] {
			continue
		}
		seen[leaf] = true
		for _, x := range whir.LeafPoints(params, leaf) {
			points = append(points, whir.Pow(x, m))
		}
	}
	// Exclude the last two forms: blinded M(q_T)+t_{i_M} (determined by MaskedM
	// in the transcript) and merged padForm (public constant).
	for _, form := range forms[:len(forms)-2] {
		points = append(points, form[0].Point)
	}
	points = append(points, rev.MaskPoint)

	// Minimal random entries: column 3 outside pad & M, plus MinLookupRandomRows
	// (3) random rows per wire column a, b, c.
	n := 1 << vk.NumVars
	var cols []int
	for _, c := range randomColumns(pk.index) {
		if c%4 == 3 || c/4 >= n-piop.MinLookupRandomRows {
			cols = append(cols, c)
		}
	}
	mat := make([][]fr.Element, len(points))
	parallel(len(points), func(i int) {
		row := make(polynomial.MultiLin, size)
		row[0].SetOne()
		row.Eq(points[i])
		sub := make([]fr.Element, len(cols))
		for j, c := range cols {
			sub[j] = row[c]
		}
		mat[i] = sub
	})
	got := parallelRank(mat)
	t.Logf("Johnson native-lookup HVZK rank: %d / %d (using %d random entries)", got, len(points), len(cols))
	if got != len(points) {
		t.Fatalf("native-lookup HVZK rank %d < %d revealed values", got, len(points))
	}
}

func TestNativeLookupHVZKRank_LogInvRate1(t *testing.T) {
	spr, spec := compileNativeLookupCircuit(t)
	pk, vk, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, LogInvRate: 1})
	if err != nil {
		t.Fatal(err)
	}
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	proof, err := Prove(spr, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}

	// Verify blinding headroom at mu=16, k_T=14, logInvRate=1..3 for both regimes.
	for _, reg := range []Regime{UniqueDecoding, Johnson, Capacity} {
		for rate := MinLogInvRate; rate <= MaxLogInvRate; rate++ {
			p16, err := whir.NewParams(16+2, rate, folding, securityBits, reg)
			if err != nil {
				t.Fatalf("whir.NewParams(m=18, rate=%d, reg=%v): %v", rate, reg, err)
			}
			avail := (1 << 16) - 2*(1<<14)
			need := p16.Rounds[0].Queries<<p16.Rounds[0].Fold + blindingSlack
			if avail < need {
				t.Fatalf("insufficient blinding at mu=16 k_T=14 rate=%d reg=%v: avail=%d < need=%d", rate, reg, avail, need)
			}
		}
	}

	if raceDetectorEnabled || testing.Short() {
		return
	}

	params, err := vk.params()
	if err != nil {
		t.Fatal(err)
	}
	claims, linear, tr, err := piop.Verify(vk.index(), public, proof.PIOP)
	if err != nil {
		t.Fatal(err)
	}
	forms, _, err := statementWithScratch(nil, claims, linear, tr.Challenge("constraints"), vk.NumVars, 0, vk.LookupTableVars, vk.EffectiveLookupQueryVars(), vk.PairedGate)
	if err != nil {
		t.Fatal(err)
	}
	roots := make([]whir.Digest, 2)
	roots[0] = vk.Root
	copy(roots[1][:], proof.PIOP.WCommit)
	rev, err := whir.Reveal(tr, params, roots, []int{3, 1}, []bool{false, true}, forms, proof.Values, proof.Opening)
	if err != nil {
		t.Fatal(err)
	}

	m := params.NumVars
	size := 1 << m
	var points [][]fr.Element
	seen := map[int]bool{}
	for _, leaf := range rev.Leaves {
		if seen[leaf] {
			continue
		}
		seen[leaf] = true
		for _, x := range whir.LeafPoints(params, leaf) {
			points = append(points, whir.Pow(x, m))
		}
	}
	for _, form := range forms[:len(forms)-2] {
		points = append(points, form[0].Point)
	}
	points = append(points, rev.MaskPoint)

	n := 1 << vk.NumVars
	var cols []int
	for _, c := range randomColumns(pk.index) {
		if c%4 == 3 || c/4 >= n-piop.MinLookupRandomRows {
			cols = append(cols, c)
		}
	}
	mat := make([][]fr.Element, len(points))
	parallel(len(points), func(i int) {
		row := make(polynomial.MultiLin, size)
		row[0].SetOne()
		row.Eq(points[i])
		sub := make([]fr.Element, len(cols))
		for j, c := range cols {
			sub[j] = row[c]
		}
		mat[i] = sub
	})
	got := parallelRank(mat)
	t.Logf("Johnson native-lookup logInvRate=1 HVZK rank: %d / %d (using %d random entries, mu=%d, k_T=%d)",
		got, len(points), len(cols), vk.NumVars, vk.LookupTableVars)
	if got != len(points) {
		t.Fatalf("native-lookup logInvRate=1 HVZK rank %d < %d revealed values", got, len(points))
	}
}

func TestSetupWithOptions_LogInvRateRoundTrip(t *testing.T) {
	spr, spec := compileNativeLookupCircuit(t)
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	// Invalid rates must fail.
	for _, bad := range []int{-1, 4, 5} {
		if _, _, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, LogInvRate: bad}); !errors.Is(err, ErrInvalidLogInvRate) {
			t.Fatalf("rate=%d: got %v, want ErrInvalidLogInvRate", bad, err)
		}
	}

	for _, reg := range []Regime{UniqueDecoding, Johnson, Capacity} {
		for _, rate := range []int{1, 2, 3} {
			pk, vk, err := SetupWithOptions(spr, spec, SetupOptions{Regime: reg, LogInvRate: rate})
			if err != nil {
				t.Fatalf("reg=%v rate=%d setup: %v", reg, rate, err)
			}
			if vk.EffectiveLogInvRate() != rate {
				t.Fatalf("reg=%v rate=%d: got EffectiveLogInvRate=%d", reg, rate, vk.EffectiveLogInvRate())
			}

			// Serialize & deserialize VK and PK.
			var vkBuf, pkBuf bytes.Buffer
			if _, err := vk.WriteTo(&vkBuf); err != nil {
				t.Fatalf("reg=%v rate=%d vk WriteTo: %v", reg, rate, err)
			}
			if _, err := pk.WriteTo(&pkBuf); err != nil {
				t.Fatalf("reg=%v rate=%d pk WriteTo: %v", reg, rate, err)
			}
			// Verify wire version: v10 for sub-domain lookup queries, v7 for default rate=3, v8 for rate=1,2.
			wantVer := byte(versionV8)
			if vk.LookupTableVars > 0 && vk.LookupQueryVars > 0 && vk.LookupQueryVars < vk.NumVars {
				wantVer = versionV10
			} else if rate == DefaultLogInvRate {
				wantVer = versionV7
			}
			if vkBuf.Bytes()[4] != wantVer {
				t.Fatalf("reg=%v rate=%d: vk version=%d, want %d", reg, rate, vkBuf.Bytes()[4], wantVer)
			}
			if pkBuf.Bytes()[4] != wantVer {
				t.Fatalf("reg=%v rate=%d: pk version=%d, want %d", reg, rate, pkBuf.Bytes()[4], wantVer)
			}

			var vk2 VerifyingKey
			if _, err := vk2.ReadFrom(bytes.NewReader(vkBuf.Bytes())); err != nil {
				t.Fatalf("reg=%v rate=%d vk ReadFrom: %v", reg, rate, err)
			}
			if vk2.Digest != vk.Digest || vk2.EffectiveLogInvRate() != rate {
				t.Fatalf("reg=%v rate=%d vk round-trip mismatch", reg, rate)
			}
			var pk2 ProvingKey
			if _, err := pk2.ReadFrom(bytes.NewReader(pkBuf.Bytes())); err != nil {
				t.Fatalf("reg=%v rate=%d pk ReadFrom: %v", reg, rate, err)
			}

			proof, err := Prove(spr, &pk2, w)
			if err != nil {
				t.Fatalf("reg=%v rate=%d prove: %v", reg, rate, err)
			}
			if err := Verify(proof, &vk2, public); err != nil {
				t.Fatalf("reg=%v rate=%d verify: %v", reg, rate, err)
			}
		}
	}
}

func TestMaxFinalVarsValidation(t *testing.T) {
	spr, spec := compileNativeLookupCircuit(t)
	for _, invalid := range []int{-5, -1, whir.MaxFinalVars + 1, whir.MaxFinalVars + 10} {
		if _, _, err := SetupWithOptions(spr, spec, SetupOptions{Regime: UniqueDecoding, MaxFinalVars: invalid}); !errors.Is(err, ErrInvalidMaxFinalVars) {
			t.Fatalf("SetupWithOptions(MaxFinalVars=%d): got err=%v, want ErrInvalidMaxFinalVars", invalid, err)
		}
	}
}

func TestMaxFinalVarsEndToEnd(t *testing.T) {
	spr, spec := compileNativeLookupCircuit(t)
	w, err := frontend.NewWitness(&nativeLookupCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	// Invalid MaxFinalVars must fail SetupWithOptions.
	for _, bad := range []int{-1, whir.MaxFinalVars + 1, 99} {
		if _, _, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, MaxFinalVars: bad}); !errors.Is(err, ErrInvalidMaxFinalVars) {
			t.Fatalf("maxFinalVars=%d: got %v, want ErrInvalidMaxFinalVars", bad, err)
		}
	}

	// NativeLookups across all regimes with MaxFinalVars=6 + marshal round-trip + mismatch rejection.
	for _, reg := range []Regime{UniqueDecoding, Johnson, Capacity} {
		t.Run("NativeLookups/"+reg.String(), func(t *testing.T) {
			pk0, vk0, err := SetupWithOptions(spr, spec, SetupOptions{Regime: reg, MaxFinalVars: 0})
			if err != nil {
				t.Fatalf("setup mfv=0: %v", err)
			}
			pk6, vk6, err := SetupWithOptions(spr, spec, SetupOptions{Regime: reg, MaxFinalVars: 6})
			if err != nil {
				t.Fatalf("setup mfv=6: %v", err)
			}
			if vk0.MaxFinalVars != 0 || vk6.MaxFinalVars != 6 {
				t.Fatalf("unexpected MaxFinalVars: vk0=%d vk6=%d", vk0.MaxFinalVars, vk6.MaxFinalVars)
			}
			if vk0.Digest == vk6.Digest {
				t.Fatal("vk0 and vk6 digests must differ")
			}

			// Serialize/deserialize v9 VK and PK.
			var vkBuf, pkBuf bytes.Buffer
			if _, err := vk6.WriteTo(&vkBuf); err != nil {
				t.Fatalf("vk6 WriteTo: %v", err)
			}
			if vkBuf.Bytes()[4] != versionV9 {
				t.Fatalf("vk6 version=%d, want %d", vkBuf.Bytes()[4], versionV9)
			}
			if _, err := pk6.WriteTo(&pkBuf); err != nil {
				t.Fatalf("pk6 WriteTo: %v", err)
			}
			if pkBuf.Bytes()[4] != versionV9 {
				t.Fatalf("pk6 version=%d, want %d", pkBuf.Bytes()[4], versionV9)
			}

			var vk6Dec VerifyingKey
			if _, err := vk6Dec.ReadFrom(bytes.NewReader(vkBuf.Bytes())); err != nil {
				t.Fatalf("vk6 ReadFrom: %v", err)
			}
			if vk6Dec.Digest != vk6.Digest || vk6Dec.MaxFinalVars != 6 {
				t.Fatalf("vk6 round-trip mismatch: got MaxFinalVars=%d", vk6Dec.MaxFinalVars)
			}
			var pk6Dec ProvingKey
			if _, err := pk6Dec.ReadFrom(bytes.NewReader(pkBuf.Bytes())); err != nil {
				t.Fatalf("pk6 ReadFrom: %v", err)
			}

			proof0, err := Prove(spr, pk0, w)
			if err != nil {
				t.Fatalf("prove mfv=0: %v", err)
			}
			proof6, err := Prove(spr, &pk6Dec, w)
			if err != nil {
				t.Fatalf("prove mfv=6: %v", err)
			}
			if err := Verify(proof6, &vk6Dec, public); err != nil {
				t.Fatalf("verify mfv=6: %v", err)
			}

			// Proof marshal + DecodeForVerify round-trip.
			enc6 := encodeProof(t, proof6)
			var dec ProofDecoder
			vp, _, err := dec.DecodeForVerify(enc6)
			if err != nil {
				t.Fatalf("DecodeForVerify mfv=6: %v", err)
			}
			if err := Verify(vp, &vk6Dec, public); err != nil {
				t.Fatalf("Verify DecodeForVerify mfv=6: %v", err)
			}

			// Cross-verification with mismatched MaxFinalVars VK MUST fail.
			if err := Verify(proof6, vk0, public); err == nil {
				t.Fatal("proof with MaxFinalVars=6 accepted under MaxFinalVars=0 VK")
			}
			if err := Verify(proof0, &vk6Dec, public); err == nil {
				t.Fatal("proof with MaxFinalVars=0 accepted under MaxFinalVars=6 VK")
			}
		})
	}

	// Plain circuit across all regimes with MaxFinalVars=6.
	ccsSmall, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &chain{N: 100})
	if err != nil {
		t.Fatal(err)
	}
	sprSmall := ccsSmall.(*cs.SparseR1CS)
	wSmall, err := frontend.NewWitness(&chain{N: 100, X: 3, Out: chainValue(3, 100)}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pwSmall, _ := wSmall.Public()
	pubSmall := pwSmall.Vector().(fr.Vector)
	for _, reg := range []Regime{UniqueDecoding, Johnson, Capacity} {
		t.Run("Plain/"+reg.String(), func(t *testing.T) {
			pk0, vk0, err := SetupWithOptions(sprSmall, nil, SetupOptions{Regime: reg, MaxFinalVars: 0})
			if err != nil {
				t.Fatal(err)
			}
			pk6, vk6, err := SetupWithOptions(sprSmall, nil, SetupOptions{Regime: reg, MaxFinalVars: 6})
			if err != nil {
				t.Fatal(err)
			}
			proof0, err := Prove(sprSmall, pk0, wSmall)
			if err != nil {
				t.Fatal(err)
			}
			proof6, err := Prove(sprSmall, pk6, wSmall)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(proof6, vk6, pubSmall); err != nil {
				t.Fatalf("verify mfv=6: %v", err)
			}
			if err := Verify(proof6, vk0, pubSmall); err == nil {
				t.Fatal("proof6 accepted under vk0")
			}
			if err := Verify(proof0, vk6, pubSmall); err == nil {
				t.Fatal("proof0 accepted under vk6")
			}
		})
	}

	// Proof size drop verification at UniqueDecoding μ=16 (m=18): ~119 KiB drop.
	t.Run("UniqueDecoding_Mu16_ProofSizeDrop", func(t *testing.T) {
		if testing.Short() || raceDetectorEnabled {
			t.Skip("skipping μ=16 size measurement in short/race mode")
		}
		const nChain = (1 << 14) + 100 // ~33k constraints -> μ=16 (2^16 rows, m=18)
		ccs16, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &chain{N: nChain})
		if err != nil {
			t.Fatal(err)
		}
		spr16 := ccs16.(*cs.SparseR1CS)
		w16, err := frontend.NewWitness(&chain{N: nChain, X: 3, Out: chainValue(3, nChain)}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		pw16, _ := w16.Public()
		pub16 := pw16.Vector().(fr.Vector)

		pk0, vk0, err := SetupWithOptions(spr16, nil, SetupOptions{Regime: UniqueDecoding, MaxFinalVars: 0})
		if err != nil {
			t.Fatal(err)
		}
		pk6, vk6, err := SetupWithOptions(spr16, nil, SetupOptions{Regime: UniqueDecoding, MaxFinalVars: 6})
		if err != nil {
			t.Fatal(err)
		}
		if vk0.NumVars != 16 || vk6.NumVars != 16 {
			t.Fatalf("expected μ=16, got vk0=%d vk6=%d", vk0.NumVars, vk6.NumVars)
		}

		proof0, err := Prove(spr16, pk0, w16)
		if err != nil {
			t.Fatal(err)
		}
		proof6, err := Prove(spr16, pk6, w16)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(proof0, vk0, pub16); err != nil {
			t.Fatalf("verify proof0: %v", err)
		}
		if err := Verify(proof6, vk6, pub16); err != nil {
			t.Fatalf("verify proof6: %v", err)
		}

		sz0 := len(encodeProof(t, proof0))
		sz6 := len(encodeProof(t, proof6))
		drop := sz0 - sz6
		t.Logf("UniqueDecoding μ=16: mfv=0 proof=%d B (%.1f KiB), mfv=6 proof=%d B (%.1f KiB), drop=%d B (%.1f KiB)",
			sz0, float64(sz0)/1024, sz6, float64(sz6)/1024, drop, float64(drop)/1024)
		if drop < 65*1024 || drop > 140*1024 {
			t.Fatalf("expected ~80-120 KiB proof size drop, got %.1f KiB", float64(drop)/1024)
		}
	})
}

type pairedLookupTestCircuit struct {
	N         int
	Q         int
	Inputs    []frontend.Variable
	Out       frontend.Variable `gnark:",public"`
	collector *nativelookup.Collector
}

func (c *pairedLookupTestCircuit) Define(api frontend.API) error {
	nativelookup.AttachToAPI(api, c.collector)
	vals := make([]uint64, 2048)
	for i := range 2048 {
		vals[i] = uint64((i*7 + 3) & 0xFF)
	}
	tbl := c.collector.RegisterTable("test_t11_bn254", vals)

	acc := frontend.Variable(0)
	for i := range c.N {
		a := c.Inputs[i%len(c.Inputs)]
		b := c.Inputs[(i+1)%len(c.Inputs)]
		d := c.Inputs[(i+2)%len(c.Inputs)]
		s := api.Add(api.Mul(a, 2), api.Mul(b, 3), d)
		acc = api.Add(acc, s)
	}
	for i := range c.Q {
		k := c.Inputs[i%len(c.Inputs)]
		v := tbl.Lookup(api, k)
		acc = api.Add(acc, v)
	}
	api.AssertIsEqual(acc, c.Out)

	return nil
}

// TestPairedGateRoundTripAndTamperRejection exercises the full BN254 HyperPlonk
// lifecycle for a PairedGate (M2+M3) circuit: setup, prove, verify, versionV11
// VK/PK/Proof serialization round-trip, and rejection of tampered PairedGateEvals
// and tampered VK digest/root.
func TestPairedGateRoundTripAndTamperRejection(t *testing.T) {
	const (
		nIn = 16
		N   = 18000 // unpackedMu = 15 -> packed mu = 14 (uniformTail = 7168 >> WHIR blinding need)
		Q   = 200
	)
	col := nativelookup.NewCollector()
	circ := &pairedLookupTestCircuit{
		N:         N,
		Q:         Q,
		Inputs:    make([]frontend.Variable, nIn),
		collector: col,
	}
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circ)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := col.Spec()
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)

	pk, vk, err := SetupWithOptions(spr, spec, SetupOptions{Regime: Johnson, LogInvRate: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !vk.PairedGate || !pk.index.PairedGate {
		t.Fatalf("expected PairedGate=true, got vk=%v pk=%v (numVars=%d)", vk.PairedGate, pk.index.PairedGate, vk.NumVars)
	}
	if vk.NumVars != 14 {
		t.Fatalf("expected packed NumVars=14, got %d", vk.NumVars)
	}

	assign := &pairedLookupTestCircuit{
		N:      N,
		Q:      Q,
		Inputs: make([]frontend.Variable, nIn),
	}
	var acc fr.Element
	inVals := make([]fr.Element, nIn)
	for i := range nIn {
		inVals[i].SetUint64(uint64((i*11 + 5) & 0xFF))
		assign.Inputs[i] = inVals[i]
	}
	var c2, c3 fr.Element
	c2.SetUint64(2)
	c3.SetUint64(3)
	for i := range N {
		var t0, t1 fr.Element
		t0.Mul(&inVals[i%nIn], &c2)
		t1.Mul(&inVals[(i+1)%nIn], &c3)
		t0.Add(&t0, &t1)
		t0.Add(&t0, &inVals[(i+2)%nIn])
		acc.Add(&acc, &t0)
	}
	for i := range Q {
		k := inVals[i%nIn].Uint64()
		var v fr.Element
		v.SetUint64((k*7 + 3) & 0xFF)
		acc.Add(&acc, &v)
	}
	assign.Out = acc

	w, err := frontend.NewWitness(assign, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, err := w.Public()
	if err != nil {
		t.Fatal(err)
	}
	pub := pw.Vector().(fr.Vector)

	proof, err := Prove(spr, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(proof, vk, pub); err != nil {
		t.Fatalf("verify fresh proof: %v", err)
	}

	// Round-trip VK, PK, and Proof through versionV11 serialization.
	var vkBuf, pkBuf, proofBuf bytes.Buffer
	if _, err := vk.WriteTo(&vkBuf); err != nil {
		t.Fatalf("vk WriteTo: %v", err)
	}
	if _, err := pk.WriteTo(&pkBuf); err != nil {
		t.Fatalf("pk WriteTo: %v", err)
	}
	if _, err := proof.WriteTo(&proofBuf); err != nil {
		t.Fatalf("proof WriteTo: %v", err)
	}

	var vk2 VerifyingKey
	if _, err := vk2.ReadFrom(&vkBuf); err != nil {
		t.Fatalf("vk ReadFrom: %v", err)
	}
	var pk2 ProvingKey
	if _, err := pk2.ReadFrom(&pkBuf); err != nil {
		t.Fatalf("pk ReadFrom: %v", err)
	}
	var proof2 Proof
	if _, err := proof2.ReadFrom(&proofBuf); err != nil {
		t.Fatalf("proof ReadFrom: %v", err)
	}
	if !vk2.PairedGate || !pk2.index.PairedGate {
		t.Fatalf("PairedGate lost after round-trip: vk=%v pk=%v", vk2.PairedGate, pk2.index.PairedGate)
	}
	if err := Verify(&proof2, &vk2, pub); err != nil {
		t.Fatalf("verify round-tripped proof: %v", err)
	}
	proofFromPK2, err := Prove(spr, &pk2, w)
	if err != nil {
		t.Fatalf("prove with round-tripped pk: %v", err)
	}
	if err := Verify(proofFromPK2, &vk2, pub); err != nil {
		t.Fatalf("verify proof from round-tripped pk: %v", err)
	}

	// Tamper rejection: every one of the 8 PairedGateEvals must be checked.
	if proof2.PIOP.PairedGateEvals == nil {
		t.Fatal("expected non-nil PairedGateEvals")
	}
	for i := range 8 {
		bad := proof2
		evals := *proof2.PIOP.PairedGateEvals
		var one fr.Element
		one.SetOne()
		evals[i].Add(&evals[i], &one)
		bad.PIOP.PairedGateEvals = &evals
		if err := Verify(&bad, &vk2, pub); err == nil {
			t.Fatalf("tampered PairedGateEvals[%d] was accepted", i)
		}
	}

	// Tamper rejection: flipping VK.PairedGate or VK.Root must fail.
	badVK := vk2
	badVK.Root[0] ^= 0xFF
	if err := Verify(&proof2, &badVK, pub); err == nil {
		t.Fatal("tampered VK.Root was accepted")
	}
	badVK2 := vk2
	badVK2.PairedGate = false
	if err := Verify(&proof2, &badVK2, pub); err == nil {
		t.Fatal("tampered VK.PairedGate=false was accepted")
	}
}
