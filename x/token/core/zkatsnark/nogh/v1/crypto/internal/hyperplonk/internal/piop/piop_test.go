/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"bytes"
	"crypto/sha256"
	"math/bits"
	"sort"
	"testing"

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
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
)

// hashCommit commits to a table by hashing all of it. Binding follows from
// collision resistance; the "opening" is the whole table. Not succinct —
// a stand-in for WHIR that makes the PIOP testable end to end.
func hashCommit(t polynomial.MultiLin) Commitment {
	return Commitment{Bytes: hashTable(t), OOD: func(z fr.Element) fr.Element { return t.Evaluate(powers(z, len(t)), nil) }}
}

func hashTable(t polynomial.MultiLin) []byte {
	h := sha256.New()
	for i := range t {
		b := t[i].Bytes()
		h.Write(b[:])
	}

	return h.Sum(nil)
}

// powers returns (z, z², z⁴, …) with log₂(size) coordinates.
func powers(z fr.Element, size int) []fr.Element {
	var p []fr.Element
	for n := 1; n < size; n *= 2 {
		p = append(p, z)
		z.Square(&z)
	}

	return p
}

var (
	errCommitment = errors.New("opened table does not match the commitment")
	errOracle     = errors.New("evaluation claim is false for the committed polynomial")
	errConstraint = errors.New("a linear constraint does not hold for the committed pad")
)

// checkClaims is the opening check of the stand-in commitment.
func checkClaims(idx *Index, proof *Proof, t *Tables, claims []Claim, linear []cbip.Affine) error {
	if !bytes.Equal(hashTable(t.W), proof.WCommit) {
		return errCommitment
	}
	if len(t.B) != len(proof.BCommits) {
		return errCommitment
	}
	for d := range t.B {
		if !bytes.Equal(hashTable(t.B[d]), proof.BCommits[d]) {
			return errCommitment
		}
	}
	oracles := map[Oracle]polynomial.MultiLin{
		OracleQL: idx.QL, OracleQR: idx.QR, OracleQM: idx.QM, OracleQO: idx.QO, OracleQC: idx.QC,
		OracleSigma: idx.Sigma, OracleW: t.W,
	}
	for _, c := range claims {
		if c.Blinded {
			n := 1 << idx.NumVars
			nT := 1 << idx.LookupTableVars
			mult := make(polynomial.MultiLin, nT)
			for j := range nT {
				mult[j] = t.W[3*n+MultRow(idx.NumVars, idx.LookupTableVars, j)]
			}
			got := mult.Evaluate(c.Point, nil)
			padVal := t.W[3*n+PadRow(idx.NumVars, c.PadIdx)]
			got.Add(&got, &padVal)
			if !got.Equal(&c.Value) {
				return errOracle
			}

			continue
		}
		var tbl polynomial.MultiLin
		switch c.Oracle {
		case OracleQcp:
			tbl = idx.Qcp[c.OracleIdx]
		case OracleB:
			tbl = t.B[c.OracleIdx]
		case OracleLuQ:
			if c.OracleIdx == 0 {
				tbl = idx.QLuSel
			} else {
				tbl = idx.QLuTID
			}
		case OracleLuT:
			switch c.OracleIdx {
			case 0:
				tbl = idx.TableID
			case 1:
				tbl = idx.TableKey
			default:
				tbl = idx.TableVal
			}
		default:
			tbl = oracles[c.Oracle]
		}
		point := c.Point
		if c.OOD {
			point = powers(c.Z, len(tbl))
		}
		if got := tbl.Evaluate(point, nil); !got.Equal(&c.Value) {
			return errOracle
		}
	}
	// the pad is committed as part of w, in the fourth column
	slots := idx.PadSlots()
	pad := make([]fr.Element, len(slots))
	for j, s := range slots {
		pad[j] = t.W[s]
	}
	for _, l := range linear {
		if v := l.Eval(pad); !v.IsZero() {
			return errConstraint
		}
	}

	return nil
}

func verifyFull(idx *Index, public []fr.Element, proof *Proof, t *Tables) error {
	claims, linear, _, err := Verify(idx, public, proof)
	if err != nil {
		return err
	}

	return checkClaims(idx, proof, t, claims, linear)
}

// TestCircuitSuite runs the local test circuits (internal/testcircuits)
// through the PIOP.
func TestCircuitSuite(t *testing.T) {
	suite := testcircuits.Circuits()
	names := make([]string, 0, len(suite))
	for k := range suite {
		names = append(names, k)
	}
	sort.Strings(names)
	ran, skipped := 0, 0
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
			idx, err := NewIndex(spr, 0)
			if errors.Is(err, ErrCommitmentsUnsupported) {
				skipped++
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			ran++
			opts := backend.WithSolverOptions(solver.WithHints(tc.HintFunctions...))

			var honest *Proof
			var honestTables *Tables
			var honestPublic fr.Vector
			for i, a := range tc.ValidAssignments {
				w, err := frontend.NewWitness(a, ecc.BN254.ScalarField())
				if err != nil {
					t.Fatalf("valid[%d] witness: %v", i, err)
				}
				pw, _ := w.Public()
				public := pw.Vector().(fr.Vector)
				proof, tables, _, err := Prove(spr, idx, w, hashCommit, opts)
				if err != nil {
					t.Fatalf("valid[%d] prove: %v", i, err)
				}
				if err := verifyFull(idx, public, proof, tables); err != nil {
					t.Fatalf("valid[%d]: honest proof rejected: %v", i, err)
				}
				honest, honestTables, honestPublic = proof, tables, public
			}

			for i, a := range tc.InvalidAssignments {
				w, err := frontend.NewWitness(a, ecc.BN254.ScalarField())
				if err != nil {
					continue
				}
				if _, _, _, err := Prove(spr, idx, w, hashCommit, opts); err == nil {
					t.Errorf("invalid[%d]: Prove succeeded on an invalid witness", i)
				}
				// an honest proof must not verify for other public inputs
				pw, err := w.Public()
				if err != nil || idx.NbPublic == 0 || honest == nil {
					continue
				}
				public := pw.Vector().(fr.Vector)
				same := true
				for k := range public {
					same = same && public[k].Equal(&honestPublic[k])
				}
				if same {
					continue
				}
				if err := verifyFull(idx, public, honest, honestTables); err == nil {
					t.Errorf("invalid[%d]: honest proof verified for different public inputs", i)
				}
			}
		})
	}
	t.Logf("circuits run: %d, skipped (commitments): %d", ran, skipped)
}

// x²·y = out, out public.
type squareMul struct {
	X, Y frontend.Variable
	Out  frontend.Variable `gnark:",public"`
}

func (c *squareMul) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(api.Mul(c.X, c.X), c.Y), c.Out)

	return nil
}

type fixture struct {
	idx    *Index
	public []fr.Element
	w      [4][]fr.Element
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &squareMul{})
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	idx, err := NewIndex(spr, 0)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := frontend.NewWitness(&squareMul{X: 3, Y: 2, Out: 18}, ecc.BN254.ScalarField())
	sol, err := spr.Solve(w)
	if err != nil {
		t.Fatal(err)
	}
	s := sol.(*cs.SparseR1CSSolution)
	wires, err := idx.Wires(s.L, s.R, s.O)
	if err != nil {
		t.Fatal(err)
	}
	public := append([]fr.Element(nil), w.Vector().(fr.Vector)[:idx.NbPublic]...)

	return fixture{idx, public, wires}
}

func (f fixture) run(public []fr.Element) error {
	proof, tables, _, err := ProveWires(f.idx, f.public, f.w, hashCommit)
	if err != nil {
		return err
	}

	return verifyFull(f.idx, public, proof, tables)
}

// slot returns a pointer to slot i of a ‖ b ‖ c ‖ pad.
func (f fixture) slot(i int) *fr.Element {
	n := len(f.w[0])

	return &f.w[i/n][i%n]
}

// Cheating provers; each sub-test names the check that rejects.
func TestCheaters(t *testing.T) {
	var one fr.Element
	one.SetOne()

	t.Run("honest", func(t *testing.T) {
		f := newFixture(t)
		if err := f.run(f.public); err != nil {
			t.Fatal(err)
		}
	})

	// The value of one variable is changed in all its slots: every copy
	// constraint still holds, a gate does not.
	t.Run("gate violated, wiring intact: gate constraint", func(t *testing.T) {
		f := newFixture(t)
		n := len(f.w[0])
		// pick a slot of a real gate row (not a public-input or padding row)
		start := f.idx.NbPublic // column a of the first gate
		for i := start; ; {
			f.slot(i).Add(f.slot(i), &one)
			i = f.idx.perm[i]
			if i == start {
				break
			}
		}
		_ = n
		err := f.run(f.public)
		if !errors.Is(err, errConstraint) {
			t.Fatalf("got %v", err)
		}
	})

	// Slot b of public-input row 0 has selector 0 (no gate looks at it) but
	// is wired to variable 0. Changing it breaks only the wiring.
	t.Run("copy constraint broken, gates intact: products differ", func(t *testing.T) {
		f := newFixture(t)
		if f.idx.NbPublic == 0 || f.idx.perm[len(f.w[0])] == len(f.w[0]) {
			t.Fatal("test setup: expected a wired, gate-free slot")
		}
		f.w[1][0].Add(&f.w[1][0], &one)
		if err := f.run(f.public); !errors.Is(err, errConstraint) {
			t.Fatalf("got %v", err)
		}
	})

	// The next cheaters deviate inside the wiring argument with valid or
	// invalid wires; each leaves all constraints but one satisfied (see the
	// type cheat). The honest verifier code is unchanged.
	for name, c := range map[string]cheat{
		"first tree built from the wrong table: its leaf constraint":  cheatSameTree1,
		"second tree built from the wrong table: its leaf constraint": cheatSameTree2,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			testCheat = c
			defer func() { testCheat = honest }()
			if err := f.run(f.public); !errors.Is(err, errConstraint) {
				t.Fatalf("got %v", err)
			}
		})
	}
	for name, c := range map[string]cheat{
		"copy constraint broken, second product reported equal: layer constraint":               cheatRoot,
		"copy constraint broken, false product carried into the root layer: product constraint": cheatRootAndProduct,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.w[1][0].Add(&f.w[1][0], &one)
			testCheat = c
			defer func() { testCheat = honest }()
			if err := f.run(f.public); !errors.Is(err, errConstraint) {
				t.Fatalf("got %v", err)
			}
		})
	}

	t.Run("verified for another public input", func(t *testing.T) {
		f := newFixture(t)
		other := append([]fr.Element(nil), f.public...)
		other[0].Add(&other[0], &one)
		if err := f.run(other); err == nil {
			t.Fatal("accepted")
		}
	})

	// The prover claims a false public input and uses it consistently: the
	// transcript matches, the public-input row a₀ = pub₀ does not hold.
	t.Run("false public input used by the prover: gate constraint", func(t *testing.T) {
		f := newFixture(t)
		f.public[0].Add(&f.public[0], &one)
		if err := f.run(f.public); !errors.Is(err, errConstraint) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("wrong number of public inputs", func(t *testing.T) {
		f := newFixture(t)
		proof, _, _, err := ProveWires(f.idx, f.public, f.w, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := Verify(f.idx, nil, proof); !errors.Is(err, ErrPublicInputs) {
			t.Fatalf("got %v", err)
		}
	})

	for i := range 8 {
		t.Run("one gate evaluation changed: gate final check", func(t *testing.T) {
			f := newFixture(t)
			proof, tables, _, _ := ProveWires(f.idx, f.public, f.w, hashCommit)
			proof.GateEvals[i].Add(&proof.GateEvals[i], &one)
			err := verifyFull(f.idx, f.public, proof, tables)
			// q_R, q_O may be zero-weighted at the point only by chance; the
			// change must be caught by the final check or, if the term it
			// multiplies cancels, by the oracle.
			if !errors.Is(err, errConstraint) && !errors.Is(err, errOracle) {
				t.Fatalf("evaluation %d: got %v", i, err)
			}
		})
	}

	t.Run("out-of-domain answer for w changed: oracle", func(t *testing.T) {
		f := newFixture(t)
		proof, tables, _, _ := ProveWires(f.idx, f.public, f.w, hashCommit)
		proof.WOOD.Add(&proof.WOOD, &one)
		if err := verifyFull(f.idx, f.public, proof, tables); err == nil {
			t.Fatal("accepted")
		}
	})

	t.Run("other wire table opened than committed", func(t *testing.T) {
		f := newFixture(t)
		proof, tables, _, _ := ProveWires(f.idx, f.public, f.w, hashCommit)
		tables.W[1].Add(&tables.W[1], &one)
		if err := verifyFull(f.idx, f.public, proof, tables); !errors.Is(err, errCommitment) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("proof for another circuit", func(t *testing.T) {
		f := newFixture(t)
		proof, tables, _, _ := ProveWires(f.idx, f.public, f.w, hashCommit)
		other := *f.idx
		other.Digest[0] ^= 1
		if err := verifyFull(&other, f.public, proof, tables); err == nil {
			t.Fatal("accepted")
		}
	})
}

// PI(r) computed by the verifier is the multilinear extension of the public
// input table (S7).
func TestPublicInputAt(t *testing.T) {
	const mu = 4
	public := make([]fr.Element, 5)
	table := make(polynomial.MultiLin, 1<<mu)
	for i := range public {
		public[i].MustSetRandom()
		table[i] = public[i]
	}
	r := make([]fr.Element, mu)
	for i := range r {
		r[i].MustSetRandom()
	}
	got, want := publicInputAt(public, r), table.Evaluate(r, nil)
	if !got.Equal(&want) {
		t.Fatal("PI(r) is not the multilinear extension of the public input table")
	}
}

// The index reproduces the circuit: on a solved witness every row satisfies
// the gate identity and every slot the wiring identity.
func TestIndexMatchesSolver(t *testing.T) {
	f := newFixture(t)
	n := len(f.w[0])
	for i := range n {
		var pi fr.Element
		if i < f.idx.NbPublic {
			pi = f.public[i]
		}
		v := gate.Eval([]fr.Element{f.idx.QL[i], f.idx.QR[i], f.idx.QM[i], f.idx.QO[i], f.idx.QC[i], pi, f.w[0][i], f.w[1][i], f.w[2][i]})
		if !v.IsZero() {
			t.Fatalf("row %d does not satisfy the gate identity", i)
		}
	}
	for i := range 4 * n {
		if !f.slot(i).Equal(f.slot(f.idx.perm[i])) {
			t.Fatalf("slot %d does not satisfy the wiring identity", i)
		}
	}
}

// The first challenge must depend on the public inputs and on the circuit.
//
// Why a separate test: with unbound public inputs the other tests still pass,
// because PI(r) enters the final check. But the proof would be forgeable
// (weak Fiat–Shamir, ePrint 2023/691): the prover runs the gate zerocheck
// with an arbitrary table PI* in place of the public inputs, obtains r, and
// only then solves the single linear equation PI_pub(r) = PI*(r) for the
// public inputs it claims.
func TestStatementIsBound(t *testing.T) {
	f := newFixture(t)
	ref := start(f.idx, f.public).Challenge("c")

	other := append([]fr.Element(nil), f.public...)
	other[0].SetUint64(7)
	if c := start(f.idx, other).Challenge("c"); c.Equal(&ref) {
		t.Fatal("challenges do not depend on the public inputs")
	}
	idx := *f.idx
	idx.Digest[0] ^= 1
	if c := start(&idx, f.public).Challenge("c"); c.Equal(&ref) {
		t.Fatal("challenges do not depend on the circuit digest")
	}
}

// Step 1 of docs/hyperplonk/ZK-SECURITY.md: the values of w that a proof opens
// are linear functions of the random slots, with full rank. Then they are
// uniform and independent of the witness. Checked on the points of real
// proofs, for several circuits; the test also shows that without the random
// rows of a, b, c the rank is too small, so that it cannot pass vacuously.
func TestOpenedValuesAreUniform(t *testing.T) {
	for _, nb := range []int{1, 5, 30} {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &chainCircuit{N: nb})
		if err != nil {
			t.Fatal(err)
		}
		spr := ccs.(*cs.SparseR1CS)
		idx, err := NewIndex(spr, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 1 << idx.NumVars
		if n-idx.Used < MinRandomRows {
			t.Fatalf("only %d random rows", n-idx.Used)
		}
		var x, y fr.Element
		x.SetUint64(3)
		y = x
		for range nb {
			y.Square(&y)
		}
		w, _ := frontend.NewWitness(&chainCircuit{N: nb, X: x, Y: y}, ecc.BN254.ScalarField())
		pw, _ := w.Public()
		proof, tables, _, err := Prove(spr, idx, w, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		claims, _, _, err := Verify(idx, pw.Vector().(fr.Vector), proof)
		if err != nil {
			t.Fatal(err)
		}
		// one row per opened value of w: its coefficients on the table of w
		var rows [][]fr.Element
		for _, c := range claims {
			if c.Oracle != OracleW {
				continue
			}
			point := c.Point
			if c.OOD {
				point = powers(c.Z, len(tables.W))
			}
			row := make(polynomial.MultiLin, len(tables.W))
			row[0].SetOne()
			row.Eq(point)
			rows = append(rows, row)
		}
		restrict := func(slots []int) [][]fr.Element {
			out := make([][]fr.Element, len(rows))
			for i, row := range rows {
				for _, s := range slots {
					out[i] = append(out[i], row[s])
				}
			}

			return out
		}
		all := idx.RandomSlots()
		if got := rank(restrict(all)); got != len(rows) {
			t.Fatalf("%d constraints: %d opened values of w, rank %d on the %d random slots", nb, len(rows), got, len(all))
		}
		// the least configuration an index can have: MinRandomRows random
		// rows per column, plus the fourth column
		var least []int
		for col := range 3 {
			for i := n - MinRandomRows; i < n; i++ {
				least = append(least, col*n+i)
			}
		}
		for i := range n {
			least = append(least, 3*n+i)
		}
		if got := rank(restrict(least)); got != len(rows) {
			t.Fatalf("%d constraints: rank %d of %d with only %d random row(s)", nb, got, len(rows), MinRandomRows)
		}
		// control: the fourth column alone cannot hide a(r), b(r), c(r)
		var pad []int
		for i := range n {
			pad = append(pad, 3*n+i)
		}
		if got := rank(restrict(pad)); got >= len(rows) {
			t.Fatalf("control: rank %d from the fourth column alone", got)
		}
		t.Logf("%d constraints, 2^%d rows, %d random rows: %d opened values of w, rank %d", nb, idx.NumVars, n-idx.Used, len(rows), len(rows))
	}
}

type pairedLinearLookupCircuit struct {
	N         int
	Q         int
	Inputs    []frontend.Variable
	Out       frontend.Variable `gnark:",public"`
	collector *nativelookup.Collector
}

func (c *pairedLinearLookupCircuit) Define(api frontend.API) error {
	nativelookup.AttachToAPI(api, c.collector)
	vals := make([]uint64, 2048)
	for i := range 2048 {
		vals[i] = uint64((i*7 + 3) & 0xFF)
	}
	tbl := c.collector.RegisterTable("test_t11", vals)

	acc := frontend.Variable(0)
	// Linear chain of N additions over Inputs (creates linear constraints that
	// collapse / pack cleanly via M2+M3 paired rows).
	for i := range c.N {
		a := c.Inputs[i%len(c.Inputs)]
		b := c.Inputs[(i+1)%len(c.Inputs)]
		d := c.Inputs[(i+2)%len(c.Inputs)]
		s := api.Add(api.Mul(a, 2), api.Mul(b, 3), d)
		acc = api.Add(acc, s)
	}
	// Q native lookup queries.
	for i := range c.Q {
		k := c.Inputs[i%len(c.Inputs)]
		v := tbl.Lookup(api, k)
		acc = api.Add(acc, v)
	}
	api.AssertIsEqual(acc, c.Out)

	return nil
}

// TestOpenedValuesAreUniform_PairedGate checks that a PairedGate (M2+M3) index
// with native lookups has full rank on its random slots (both all random slots
// and the minimal MinPairedRandomRows + uniform col3 tail configuration),
// ensuring all opened evaluations of W (including the 3 rFlip evaluations) are
// jointly uniform and hide the witness.
func TestOpenedValuesAreUniform_PairedGate(t *testing.T) {
	const (
		nIn = 16
		N   = 9000 // ~9000+ linear SCS constraints -> unpackedMu = 14 -> packed mu = 13
		Q   = 200
	)
	col := nativelookup.NewCollector()
	circ := &pairedLinearLookupCircuit{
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
	idx, err := NewIndexWithLookups(spr, spec, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !idx.PairedGate {
		t.Fatalf("expected PairedGate=true, got false (numVars=%d, used=%d)", idx.NumVars, idx.Used)
	}
	n := 1 << idx.NumVars
	if n-idx.Used < MinPairedRandomRows {
		t.Fatalf("only %d random rows (< %d)", n-idx.Used, MinPairedRandomRows)
	}

	assign := &pairedLinearLookupCircuit{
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
	proof, tables, _, err := Prove(spr, idx, w, hashCommit)
	if err != nil {
		t.Fatal(err)
	}
	claims, _, _, err := Verify(idx, pw.Vector().(fr.Vector), proof)
	if err != nil {
		t.Fatal(err)
	}

	var rows [][]fr.Element
	nT := 1 << idx.LookupTableVars
	for _, c := range claims {
		if c.Oracle != OracleW {
			continue
		}
		// Skip the LogUp-GKR multiplicity sub-cube claim M(qT) (supported strictly
		// on MultRow, disjoint from witness random slots; hidden by WHIR masking).
		if !c.OOD && len(c.Point) == idx.LookupTableVars {
			continue
		}
		row := make(polynomial.MultiLin, len(tables.W))
		row[0].SetOne()
		if c.OOD {
			row.Eq(powers(c.Z, len(tables.W)))
		} else {
			row.Eq(c.Point)
		}
		rows = append(rows, row)
	}
	restrict := func(slots []int) [][]fr.Element {
		out := make([][]fr.Element, len(rows))
		for i, row := range rows {
			for _, s := range slots {
				out[i] = append(out[i], row[s])
			}
		}

		return out
	}

	all := idx.RandomSlots()
	if got := rank(restrict(all)); got != len(rows) {
		t.Fatalf("PairedGate: %d opened values of w, rank %d on %d random slots", len(rows), got, len(all))
	}

	// Minimal random configuration: MinPairedRandomRows in a, b, c + uniform col3 tail.
	var least []int
	for col := range 3 {
		for i := n - MinPairedRandomRows; i < n; i++ {
			least = append(least, col*n+i)
		}
	}
	for e := n/2 + nT; e < n; e++ {
		least = append(least, 3*n+int(bits.Reverse(uint(e))>>(bits.UintSize-idx.NumVars)))
	}
	if got := rank(restrict(least)); got != len(rows) {
		t.Fatalf("PairedGate minimal: rank %d of %d", got, len(rows))
	}
	t.Logf("PairedGate: 2^%d rows, %d random rows, %d opened values of w, full rank %d", idx.NumVars, n-idx.Used, len(rows), len(rows))
}

type chainCircuit struct {
	N int
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *chainCircuit) Define(api frontend.API) error {
	x := c.X
	for range c.N {
		x = api.Mul(x, x)
	}
	api.AssertIsEqual(x, c.Y)

	return nil
}

// rank of a matrix over the field (Gaussian elimination).
func rank(m [][]fr.Element) int {
	if len(m) == 0 || len(m[0]) == 0 {
		return 0
	}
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

// Wires copies the used rows and fills every random slot with a fresh random
// value: two calls agree on the used rows and differ on every random slot.
func TestWiresAreRandomized(t *testing.T) {
	f := newFixture(t)
	n := len(f.w[0])
	l, r, o := f.w[0][:f.idx.Used], f.w[1][:f.idx.Used], f.w[2][:f.idx.Used]
	w1, err := f.idx.Wires(l, r, o)
	if err != nil {
		t.Fatal(err)
	}
	w2, _ := f.idx.Wires(l, r, o)
	random := map[int]bool{}
	for _, s := range append(f.idx.RandomSlots(), f.idx.PadSlots()...) {
		random[s] = true
		if w1[s/n][s%n].Equal(&w2[s/n][s%n]) || w1[s/n][s%n].IsZero() {
			t.Fatalf("slot %d is not randomized", s)
		}
	}
	for s := range 4 * n {
		if !random[s] && !w1[s/n][s%n].Equal(f.slot(s)) {
			t.Fatalf("used slot %d changed", s)
		}
	}
	if len(random) != 3*(n-f.idx.Used)+n {
		t.Fatalf("%d random slots", len(random))
	}
}

// Stage S2: every message that depends on the witness and is not an opened
// value is masked by its own pad coordinate. Run the prover twice with the
// same wires except for the pad, under identical challenges: the difference
// of the masked messages must be exactly the difference of the pads,
// coordinate by coordinate and in tape order. With a uniform pad the
// messages are therefore uniform.
func TestMessagesAreOneTimePadded(t *testing.T) {
	f := newFixture(t)
	tau := PadSize(f.idx.NumVars)
	n := 1 << f.idx.NumVars
	challenges := make([]fr.Element, 4096)
	for i := range challenges {
		challenges[i].MustSetRandom()
	}
	run := func(pad []fr.Element) (*Proof, []fr.Element) {
		w := make(polynomial.MultiLin, 4*n)
		for c, col := range f.w {
			copy(w[c*n:], col)
		}
		proof := &Proof{}
		side := &proverSide{idx: f.idx, w: w, public: f.public}
		if err := run(&fixedChallenger{seq: challenges}, cbip.NewProverTape(pad), f.idx.NumVars, proof, side); err != nil {
			t.Fatal(err)
		}
		// the masked messages in tape order, except the linearization's,
		// which depend on the pad in a different way (tested in cbip)
		var m []fr.Element
		for _, r := range proof.Gate {
			m = append(m, r...)
		}
		m = append(m, proof.Roots[:]...)
		for _, l := range proof.Layers {
			for _, r := range l.Rounds {
				m = append(m, r...)
			}
			m = append(m, l.Vals[:]...)
		}

		return proof, m
	}
	pad1, pad2 := make([]fr.Element, tau), make([]fr.Element, tau)
	for i := range pad1 {
		pad1[i].MustSetRandom()
		pad2[i].MustSetRandom()
	}
	p1, m1 := run(pad1)
	p2, m2 := run(pad2)
	for i := range m1 {
		var dm, dp fr.Element
		dm.Sub(&m1[i], &m2[i])
		dp.Sub(&pad1[i], &pad2[i])
		if !dm.Equal(&dp) {
			t.Fatalf("masked message %d of %d is not (message) + pad[%d]", i, len(m1), i)
		}
	}
	// everything sent in clear is independent of the pad
	if p1.GateEvals != p2.GateEvals || p1.WAt != p2.WAt || p1.SigmaAt != p2.SigmaAt {
		t.Fatal("a value sent in clear depends on the pad")
	}
	t.Logf("2^%d rows: %d masked messages, pad of %d coordinates (the rest is used by the linearization)", f.idx.NumVars, len(m1), tau)
}

type fixedChallenger struct {
	seq []fr.Element
	i   int
}

func (f *fixedChallenger) AppendElements(string, ...fr.Element) {}
func (f *fixedChallenger) Challenge(string) fr.Element {
	f.i++

	return f.seq[f.i-1]
}

type lookupCircuit struct {
	Idx frontend.Variable
	Val frontend.Variable `gnark:",public"`
}

func (c *lookupCircuit) Define(api frontend.API) error {
	tbl := logderivlookup.New(api)
	for i := range 16 {
		tbl.Insert(i * i)
	}
	got := tbl.Lookup(c.Idx)[0]
	api.AssertIsEqual(got, c.Val)

	return nil
}

func TestBSB22CommitmentPIOP(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &lookupCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	idx, err := NewIndex(spr, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Qcp) == 0 || len(idx.CommitmentIndexes) == 0 {
		t.Fatal("expected at least one BSB22 commitment")
	}

	w, err := frontend.NewWitness(&lookupCircuit{Idx: 7, Val: 49}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	proof, tables, _, err := Prove(spr, idx, w, hashCommit)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyFull(idx, public, proof, tables); err != nil {
		t.Fatalf("honest BSB22 proof rejected: %v", err)
	}

	var one fr.Element
	one.SetOne()

	t.Run("tampered BCommits", func(t *testing.T) {
		p, tbl, _, err := Prove(spr, idx, w, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		p.BCommits[0][0] ^= 1
		if err := verifyFull(idx, public, p, tbl); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("tampered BOOD", func(t *testing.T) {
		p, tbl, _, err := Prove(spr, idx, w, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		p.BOOD[0].Add(&p.BOOD[0], &one)
		if err := verifyFull(idx, public, p, tbl); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("tampered QcpEvals", func(t *testing.T) {
		p, tbl, _, err := Prove(spr, idx, w, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		p.QcpEvals[0].Add(&p.QcpEvals[0], &one)
		if err := verifyFull(idx, public, p, tbl); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("tampered BEvals", func(t *testing.T) {
		p, tbl, _, err := Prove(spr, idx, w, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		p.BEvals[0].Add(&p.BEvals[0], &one)
		if err := verifyFull(idx, public, p, tbl); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("wrong witness", func(t *testing.T) {
		badW, _ := frontend.NewWitness(&lookupCircuit{Idx: 7, Val: 50}, ecc.BN254.ScalarField())
		if _, _, _, err := Prove(spr, idx, badW, hashCommit); err == nil {
			t.Fatal("Prove succeeded on invalid witness")
		}
	})
}

func TestMultPointBitOrder(t *testing.T) {
	for _, tc := range []struct{ mu, kT int }{
		{12, 10},
		{13, 11},
		{14, 11},
	} {
		n := 1 << tc.mu
		nT := 1 << tc.kT
		mult := make(polynomial.MultiLin, nT)
		if err := rnd.Fill(mult); err != nil {
			t.Fatal(err)
		}

		// Build rotated W (column-last: W[4*row + col]) with random background,
		// then write mult[j] at col 3, row MultRow(mu, kT, j).
		wRot := make(polynomial.MultiLin, 4*n)
		if err := rnd.Fill(wRot); err != nil {
			t.Fatal(err)
		}
		for j := range nT {
			row := MultRow(tc.mu, tc.kT, j)
			wRot[4*row+3] = mult[j]
		}

		// Verify PadRow and MultRow are completely disjoint.
		seen := make(map[int]bool, PadSizeWithLookups(tc.mu, tc.kT)+nT)
		for j := range PadSizeWithLookups(tc.mu, tc.kT) {
			seen[PadRow(tc.mu, j)] = true
		}
		for j := range nT {
			r := MultRow(tc.mu, tc.kT, j)
			if seen[r] {
				t.Fatalf("mu=%d kT=%d: MultRow(%d) collides with PadRow", tc.mu, tc.kT, j)
			}
		}

		// Verify W_rotated(MultPoint(mu, kT, qT)) == mult(qT) bit-for-bit.
		qT := make([]fr.Element, tc.kT)
		for range 5 {
			if err := rnd.Fill(qT); err != nil {
				t.Fatal(err)
			}
			want := mult.Evaluate(qT, nil)
			pt := MultPoint(tc.mu, tc.kT, qT)
			got := wRot.Evaluate(pt, nil)
			if !got.Equal(&want) {
				t.Fatalf("mu=%d kT=%d: W_rot(MultPoint) = %s, want %s", tc.mu, tc.kT, got.String(), want.String())
			}
		}
	}
}

type nativeLookupPIOPCircuit struct {
	K1, K2, K3 frontend.Variable
	Sum        frontend.Variable `gnark:",public"`
	KeySum     frontend.Variable `gnark:",public"`
	collector  *nativelookup.Collector
}

func (c *nativeLookupPIOPCircuit) Define(api frontend.API) error {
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

func TestNativeLookupPIOP(t *testing.T) {
	col := nativelookup.NewCollector()
	circ := &nativeLookupPIOPCircuit{collector: col}
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circ)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := col.Spec()
	if err != nil {
		t.Fatal(err)
	}
	spr := ccs.(*cs.SparseR1CS)
	idx, err := NewIndexWithLookups(spr, spec, 0)
	if err != nil {
		t.Fatal(err)
	}

	// K1 == K2 == 5 tests multiplicity > 1; K3 == 3 tests second table;
	// squares[5]+squares[5]+doubles[3] = 25 + 25 + 6 = 56, KeySum = 13.
	w, err := frontend.NewWitness(&nativeLookupPIOPCircuit{K1: 5, K2: 5, K3: 3, Sum: 56, KeySum: 13}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := w.Public()
	public := pw.Vector().(fr.Vector)

	proof, tables, _, err := Prove(spr, idx, w, hashCommit)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if err := verifyFull(idx, public, proof, tables); err != nil {
		t.Fatalf("honest native-lookup PIOP proof rejected: %v", err)
	}

	var one fr.Element
	one.SetOne()

	t.Run("forged multiplicity", func(t *testing.T) {
		n := 1 << idx.NumVars
		badW := make(polynomial.MultiLin, len(tables.W))
		copy(badW, tables.W)
		badW[3*n+MultRow(idx.NumVars, idx.LookupTableVars, 0)].Add(
			&badW[3*n+MultRow(idx.NumVars, idx.LookupTableVars, 0)], &one,
		)
		p, _, err := ProveWiresInPlace(idx, public, badW, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyFull(idx, public, p, &Tables{W: badW}); err == nil {
			t.Fatal("forged multiplicity accepted")
		}
	})

	t.Run("forged lookup row value", func(t *testing.T) {
		n := 1 << idx.NumVars
		badW := make(polynomial.MultiLin, len(tables.W))
		copy(badW, tables.W)
		scsUsed := idx.Used - idx.NbLookupQueries
		// Corrupt b[scsUsed] (Val of query 0) so it no longer matches the table.
		badW[n+scsUsed].Add(&badW[n+scsUsed], &one)
		p, _, err := ProveWiresInPlace(idx, public, badW, hashCommit)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyFull(idx, public, p, &Tables{W: badW}); err == nil {
			t.Fatal("forged lookup row value accepted")
		}
	})

	tamperCases := map[string]func(p *Proof){
		"Roots[0]":       func(p *Proof) { p.Lookup.Roots[0].Add(&p.Lookup.Roots[0], &one) },
		"Roots[4]":       func(p *Proof) { p.Lookup.Roots[4].Add(&p.Lookup.Roots[4], &one) },
		"QueryLayers[0]": func(p *Proof) { p.Lookup.QueryLayers[0].Vals[0].Add(&p.Lookup.QueryLayers[0].Vals[0], &one) },
		"TableLayers[0]": func(p *Proof) { p.Lookup.TableLayers[0].Vals[4].Add(&p.Lookup.TableLayers[0].Vals[4], &one) },
		"QueryEvals[2]":  func(p *Proof) { p.Lookup.QueryEvals[2].Add(&p.Lookup.QueryEvals[2], &one) },
		"TableEvals[2]":  func(p *Proof) { p.Lookup.TableEvals[2].Add(&p.Lookup.TableEvals[2], &one) },
		"MaskedM":        func(p *Proof) { p.Lookup.MaskedM.Add(&p.Lookup.MaskedM, &one) },
	}
	for name, tamper := range tamperCases {
		t.Run("tampered "+name, func(t *testing.T) {
			p, tbl, _, err := Prove(spr, idx, w, hashCommit)
			if err != nil {
				t.Fatal(err)
			}
			tamper(p)
			if err := verifyFull(idx, public, p, tbl); err == nil {
				t.Fatalf("tampered %s accepted", name)
			}
		})
	}
}

type noPubCircuit struct {
	X, Y frontend.Variable
}

func (c *noPubCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)

	return nil
}

// TestRound0FusionEquivalence verifies that Round-0 fused gate
// evaluation/folding produces bit-for-bit identical results to the unfused
// copy reference across sequential and parallel sizes, zero public
// inputs, BSB22 commitments, and native lookups, without mutating immutable
// index or wire tables.
func TestRound0FusionEquivalence(t *testing.T) {
	t.Run("gate out-of-place fold bit-for-bit", func(t *testing.T) {
		for _, half := range []int{8, 2048} {
			n := 2 * half
			const total = 10 // 8 base + 1 BSB22 pair
			srcs := make([]polynomial.MultiLin, total)
			refs := make([]polynomial.MultiLin, total)
			dsts := make([]polynomial.MultiLin, total)
			for i := range total {
				srcs[i] = make(polynomial.MultiLin, n)
				if err := rnd.Fill(srcs[i]); err != nil {
					t.Fatal(err)
				}
				// Inject repeated entries on public tables to exercise FoldPublic skip path.
				if i < 5 || i == 8 {
					for j := 0; j < half; j += 2 {
						srcs[i][j+half] = srcs[i][j]
					}
				}
				refs[i] = append(polynomial.MultiLin(nil), srcs[i]...)
				dsts[i] = make(polynomial.MultiLin, half)
			}
			rj, err := rnd.Element()
			if err != nil {
				t.Fatal(err)
			}
			foldGateSlicePar(refs, rj)
			foldGateOutOfPlacePar(dsts, srcs, rj)
			for i := range total {
				for j := range half {
					if !dsts[i][j].Equal(&refs[i][j]) {
						t.Fatalf("half=%d table=%d idx=%d mismatch", half, i, j)
					}
				}
			}
		}
	})

	t.Run("end-to-end large parallel circuit and immutability", func(t *testing.T) {
		const nb = 2500 // 2^12 = 4096 rows -> half = 2048 >= 1024 (parallel path)
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &chainCircuit{N: nb})
		if err != nil {
			t.Fatal(err)
		}
		spr := ccs.(*cs.SparseR1CS)
		idx, err := NewIndex(spr, 0)
		if err != nil {
			t.Fatal(err)
		}
		if idx.NumVars < 12 {
			t.Fatalf("expected NumVars >= 12 for parallel path, got %d", idx.NumVars)
		}
		var x, y fr.Element
		x.SetUint64(5)
		y = x
		for range nb {
			y.Square(&y)
		}
		w, err := frontend.NewWitness(&chainCircuit{N: nb, X: x, Y: y}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		pw, _ := w.Public()
		public := pw.Vector().(fr.Vector)

		beforeDigest := idx.ComputeDigest()
		proof, tables, _, err := Prove(spr, idx, w, hashCommit)
		if err != nil {
			t.Fatalf("Prove: %v", err)
		}
		if afterDigest := idx.ComputeDigest(); beforeDigest != afterDigest {
			t.Fatal("index selectors mutated by Prove")
		}
		if err := verifyFull(idx, public, proof, tables); err != nil {
			t.Fatalf("verifyFull: %v", err)
		}
	})

	t.Run("zero public inputs circuit", func(t *testing.T) {
		ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &noPubCircuit{})
		if err != nil {
			t.Fatal(err)
		}
		spr := ccs.(*cs.SparseR1CS)
		idx, err := NewIndex(spr, 0)
		if err != nil {
			t.Fatal(err)
		}
		if idx.NbPublic != 0 {
			t.Fatalf("expected 0 public inputs, got %d", idx.NbPublic)
		}
		w, err := frontend.NewWitness(&noPubCircuit{X: 7, Y: 49}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		beforeDigest := idx.ComputeDigest()
		proof, tables, _, err := Prove(spr, idx, w, hashCommit)
		if err != nil {
			t.Fatalf("Prove: %v", err)
		}
		if afterDigest := idx.ComputeDigest(); beforeDigest != afterDigest {
			t.Fatal("index selectors mutated by Prove")
		}
		if err := verifyFull(idx, nil, proof, tables); err != nil {
			t.Fatalf("verifyFull: %v", err)
		}
	})
}

type detReader struct {
	counter byte
}

func (d *detReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = d.counter
		d.counter++
	}

	return len(p), nil
}

// TestWiresIntoDeterministicStream verifies that the single-call rnd.Fill
// consolidation in WiresInto produces the exact same wire columns as four
// sequential per-column rnd.Fill calls when rnd.Reader is deterministic.
func TestWiresIntoDeterministicStream(t *testing.T) {
	f := newFixture(t)
	n := 1 << f.idx.NumVars
	l, r, o := f.w[0][:f.idx.Used], f.w[1][:f.idx.Used], f.w[2][:f.idx.Used]

	origReader := rnd.Reader
	defer func() { rnd.Reader = origReader }()

	// Reference: 4 separate rnd.Fill calls in column order.
	rnd.Reader = &detReader{}
	refSlab := make([]fr.Element, 4*n)
	for c, src := range [3][]fr.Element{l, r, o} {
		col := refSlab[c*n : (c+1)*n]
		copy(col[:f.idx.Used], src[:f.idx.Used])
		if err := rnd.Fill(col[f.idx.Used:]); err != nil {
			t.Fatal(err)
		}
	}
	if err := rnd.Fill(refSlab[3*n : 4*n]); err != nil {
		t.Fatal(err)
	}

	// Consolidated WiresInto with the exact same deterministic stream.
	rnd.Reader = &detReader{}
	gotSlab := make([]fr.Element, 4*n)
	gotW, err := f.idx.WiresInto(gotSlab, l, r, o)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 * n {
		if !gotSlab[i].Equal(&refSlab[i]) {
			t.Fatalf("slot %d (col %d row %d) mismatch under deterministic rnd.Reader", i, i/n, i%n)
		}
	}
	for c := range 4 {
		if len(gotW[c]) != n {
			t.Fatalf("col %d length %d != %d", c, len(gotW[c]), n)
		}
	}
}

type contradictionPairedCircuit struct {
	N         int
	Q         int
	Inputs    []frontend.Variable
	Out       frontend.Variable `gnark:",public"`
	collector *nativelookup.Collector
}

func (c *contradictionPairedCircuit) Define(api frontend.API) error {
	nativelookup.AttachToAPI(api, c.collector)
	vals := make([]uint64, 2048)
	for i := range 2048 {
		vals[i] = uint64((i*7 + 3) & 0xFF)
	}
	tbl := c.collector.RegisterTable("test_contra_t11", vals)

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
	// Inject parallel conflicting linear equations on an unpinned internal wire:
	//   v = Inputs[0] + 1  and  v = Inputs[0] + 2  (contradiction: 1 == 0).
	v := api.Add(c.Inputs[0], 1)
	api.AssertIsEqual(v, api.Add(c.Inputs[0], 2))
	api.AssertIsEqual(acc, c.Out)

	return nil
}

// TestPackerPreservesConstantContradiction verifies that the M2+M3 packer
// never silently drops an unsatisfiable constant equation derived directly
// or via Gaussian elimination of parallel linear equations.
func TestPackerPreservesConstantContradiction(t *testing.T) {
	col := nativelookup.NewCollector()
	circ := &contradictionPairedCircuit{
		N:         9000,
		Q:         200,
		Inputs:    make([]frontend.Variable, 16),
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
	idx, err := NewIndexWithLookups(spr, spec, 0)
	if err != nil {
		t.Fatal(err)
	}
	if idx.PairedGate {
		t.Fatal("expected packer to reject/fall back on unsatisfiable constant contradiction")
	}
}

func TestLookupQueryOffsetPairedFullDomain(t *testing.T) {
	idx := &Index{
		NumVars:         8,
		Used:            250,
		LookupTableVars: 4,
		LookupQueryVars: 8,
		NbLookupQueries: 100,
		PairedGate:      true,
	}
	if got := idx.LookupQueryOffset(); got != 0 {
		t.Fatalf("PairedGate full-domain LookupQueryOffset() = %d, want 0", got)
	}
}

func TestVerifyWithScratchRejectsPairedGateWithCommitments(t *testing.T) {
	idx := &Index{
		NumVars:           4,
		PairedGate:        true,
		CommitmentIndexes: []int{0},
	}
	var sc VerifierScratch
	_, _, _, err := VerifyWithScratch(&sc, idx, nil, &Proof{WCommit: make([]byte, 32), PairedGateEvals: new([8]fr.Element)})
	if !errors.Is(err, ErrLookupsAndCommitmentsUnsupported) {
		t.Fatalf("got %v, want ErrLookupsAndCommitmentsUnsupported", err)
	}
}
