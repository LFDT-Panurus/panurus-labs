/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package cbip

import (
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/transcript"
)

// g(a, b, c) = a·b·c + 2·a + b, degree 3.
var testGate = sumcheck.Gate{
	Degree: 3,
	Eval: func(v []fr.Element) fr.Element {
		var r, t fr.Element
		r.Mul(&v[0], &v[1]).Mul(&r, &v[2])
		t.Double(&v[0])
		r.Add(&r, &t).Add(&r, &v[1])

		return r
	},
}

func randomVec(n int) []fr.Element {
	v := make([]fr.Element, n)
	for i := range v {
		v[i].MustSetRandom()
	}

	return v
}

func randomTables(k, numVars int) []polynomial.MultiLin {
	out := make([]polynomial.MultiLin, k)
	for j := range out {
		out[j] = randomVec(1 << numVars)
	}

	return out
}

func clone(ts []polynomial.MultiLin) []polynomial.MultiLin {
	out := make([]polynomial.MultiLin, len(ts))
	for j := range ts {
		out[j] = ts[j].Clone()
	}

	return out
}

func sum(tables []polynomial.MultiLin, g sumcheck.Gate) fr.Element {
	var s fr.Element
	vals := make([]fr.Element, len(tables))
	for b := range tables[0] {
		for j := range tables {
			vals[j] = tables[j][b]
		}
		v := g.Eval(vals)
		s.Add(&s, &v)
	}

	return s
}

// fixed is a challenger that ignores what it absorbs: the challenges are a
// preset sequence. It lets a test compare two runs that differ only in the
// pad or in the witness.
type fixed struct {
	seq []fr.Element
	i   int
}

func (f *fixed) AppendElements(string, ...fr.Element) {}
func (f *fixed) Challenge(string) fr.Element {
	f.i++

	return f.seq[f.i-1]
}

const numVars = 4

// The verifier's map of the claim, evaluated at the true pad, is the claim
// of the unmasked protocol at every step, and the final one is the summand
// at the challenge point.
func TestMaskedRoundsAgreeWithSumcheck(t *testing.T) {
	tables := randomTables(3, numVars)
	pad := randomVec(numVars * testGate.Degree)
	claim := sum(tables, testGate)

	work := clone(tables)
	rounds, point := ProveRounds(transcript.New("test"), NewProverTape(pad), work, testGate, numVars)

	tape := NewVerifierTape(len(pad))
	vPoint, final, err := VerifyRounds(transcript.New("test"), tape, Constant(claim, len(pad)), testGate.Degree, rounds)
	if err != nil {
		t.Fatal(err)
	}
	for i := range point {
		if !point[i].Equal(&vPoint[i]) {
			t.Fatal("prover and verifier derive different challenges")
		}
	}
	if tape.Used() != len(pad) {
		t.Fatalf("verifier used %d pad coordinates of %d", tape.Used(), len(pad))
	}
	vals := make([]fr.Element, len(tables))
	for j := range tables {
		vals[j] = tables[j].Evaluate(point, nil)
	}
	want := testGate.Eval(vals)
	if got := final.Eval(pad); !got.Equal(&want) {
		t.Fatal("final claim map at the pad is not the summand at the point")
	}
	// with a wrong initial claim the final map is off by a non-zero amount
	var one fr.Element
	one.SetOne()
	tape = NewVerifierTape(len(pad))
	_, final, _ = VerifyRounds(transcript.New("test"), tape, Constant(claim, len(pad)).AddConst(one), testGate.Degree, rounds)
	if got := final.Eval(pad); got.Equal(&want) {
		t.Fatal("a wrong claim went unnoticed")
	}
}

// One-time pad: for fixed challenges, the masked messages are the unmasked
// messages plus the pad, coordinate by coordinate. With a uniform pad they
// are therefore uniform, whatever the tables are.
func TestMessagesAreOneTimePadded(t *testing.T) {
	tables := randomTables(3, numVars)
	challenges := randomVec(numVars)
	run := func(pad []fr.Element) []fr.Element {
		rounds, _ := ProveRounds(&fixed{seq: challenges}, NewProverTape(pad), clone(tables), testGate, numVars)
		var flat []fr.Element
		for _, r := range rounds {
			flat = append(flat, r...)
		}

		return flat
	}
	pad := randomVec(numVars * testGate.Degree)
	plain, masked := run(make([]fr.Element, len(pad))), run(pad)
	for i := range plain {
		var d fr.Element
		d.Sub(&masked[i], &plain[i])
		if !d.Equal(&pad[i]) {
			t.Fatalf("message %d is not (unmasked message) + pad[%d]", i, i)
		}
	}
	// and the unmasked messages are the sumcheck's s(1), …, s(d)
	evals := sumcheck.RoundEvals(tables, testGate)
	for j := 1; j <= testGate.Degree; j++ {
		if !plain[j-1].Equal(&evals[j]) {
			t.Fatal("unmasked message differs from the sumcheck round polynomial")
		}
	}
}

func TestTapeExhausted(t *testing.T) {
	tables := randomTables(3, numVars)
	pad := randomVec(numVars*testGate.Degree - 1)
	rounds, _ := ProveRounds(transcript.New("test"), NewProverTape(pad), clone(tables), testGate, numVars)
	tape := NewVerifierTape(len(pad))
	if _, _, err := VerifyRounds(transcript.New("test"), tape, Constant(fr.Element{}, len(pad)), testGate.Degree, rounds); !errors.Is(err, ErrTape) {
		t.Fatalf("got %v", err)
	}
}

// multInstance builds m multiplication constraints over a pad: constraint j
// is (t[3j] + 1)·(t[3j+1] + 2) = t[3j+2] + c_j with c_j chosen so that it
// holds.
func multInstance(m, size int) ([]fr.Element, *Constraints, [3][]fr.Element) {
	pad := randomVec(size)
	cs := &Constraints{}
	var vals [3][]fr.Element
	for j := range m {
		var one, two fr.Element
		one.SetOne()
		two.SetUint64(2)
		a := Constant(one, size)
		a.SetCoeff(3*j, one)
		b := Constant(two, size)
		b.SetCoeff(3*j+1, one)
		av, bv := a.Eval(pad), b.Eval(pad)
		var prod, cj fr.Element
		prod.Mul(&av, &bv)
		cj.Sub(&prod, &pad[3*j+2])
		c := Constant(cj, size)
		c.SetCoeff(3*j+2, one)
		cs.Mult = append(cs.Mult, [3]Affine{a, b, c})
		vals[0] = append(vals[0], av)
		vals[1] = append(vals[1], bv)
		vals[2] = append(vals[2], prod)
	}

	return pad, cs, vals
}

func TestLinearization(t *testing.T) {
	for _, m := range []int{1, 2, 7} {
		size := 3*m + PadForLinearization(m)
		pad, cs, vals := multInstance(m, size)
		ptape := NewProverTape(pad)
		ptape.next = 3 * m
		proof, err := ProveLinearization(transcript.New("test"), ptape, vals[0], vals[1], vals[2])
		if err != nil {
			t.Fatal(err)
		}
		vtape := NewVerifierTape(size)
		vtape.next = 3 * m
		if err := VerifyLinearization(transcript.New("test"), vtape, cs, proof); err != nil {
			t.Fatal(err)
		}
		if len(cs.Mult) != 0 || len(cs.Linear) != 2 || vtape.Used() != size {
			t.Fatalf("m=%d: %d mult, %d linear, pad used %d of %d", m, len(cs.Mult), len(cs.Linear), vtape.Used(), size)
		}
		for i, l := range cs.Linear {
			if v := l.Eval(pad); !v.IsZero() {
				t.Fatalf("m=%d: linear constraint %d does not hold for an honest prover", m, i)
			}
		}
	}
}

// One product is false. Whatever the prover does with the quotient, the two
// linear constraints cannot both hold except with small probability; here
// the prover follows the protocol with its false values.
func TestLinearizationCatchesAFalseProduct(t *testing.T) {
	const m = 5
	size := 3*m + PadForLinearization(m)
	pad, cs, vals := multInstance(m, size)
	var one fr.Element
	one.SetOne()
	// the committed pad no longer satisfies constraint 2
	pad[3*2+2].Add(&pad[3*2+2], &one)
	vals[2][2].Add(&vals[2][2], &one) // the prover uses the true (now inconsistent) third value

	ptape := NewProverTape(pad)
	ptape.next = 3 * m
	proof, _ := ProveLinearization(transcript.New("test"), ptape, vals[0], vals[1], vals[2])
	vtape := NewVerifierTape(size)
	vtape.next = 3 * m
	if err := VerifyLinearization(transcript.New("test"), vtape, cs, proof); err != nil {
		t.Fatal(err)
	}
	holds := true
	for _, l := range cs.Linear {
		v := l.Eval(pad)
		holds = holds && v.IsZero()
	}
	if holds {
		t.Fatal("both linear constraints hold although a product is false")
	}
}

// The value v sent in clear is uniform: for fixed challenges it is an affine
// function of the fresh pad coordinate t* with a non-zero coefficient.
func TestLinearizationValueIsMasked(t *testing.T) {
	const m = 4
	size := 3*m + PadForLinearization(m)
	pad, _, vals := multInstance(m, size)
	challenge := randomVec(1)
	v := func(tStar fr.Element) fr.Element {
		p := append([]fr.Element(nil), pad...)
		p[3*m] = tStar
		tape := NewProverTape(p)
		tape.next = 3 * m
		proof, err := ProveLinearization(&fixed{seq: challenge}, tape, vals[0], vals[1], vals[2])
		if err != nil {
			t.Fatal(err)
		}

		return proof.V
	}
	var zero, one, two fr.Element
	one.SetOne()
	two.SetUint64(2)
	v0, v1, v2 := v(zero), v(one), v(two)
	var slope, slope2 fr.Element
	slope.Sub(&v1, &v0)
	slope2.Sub(&v2, &v1)
	if slope.IsZero() || !slope.Equal(&slope2) {
		t.Fatal("v is not an affine function of t* with non-zero slope")
	}
}

// The prover of a false product chooses v freely. Here it picks the v that
// satisfies the quotient constraint (which is affine in v); the constraint
// "v = p₁(r)" must then fail.
func TestLinearizationValueCannotBeChosen(t *testing.T) {
	const m = 5
	size := 3*m + PadForLinearization(m)
	pad, cs0, vals := multInstance(m, size)
	var one fr.Element
	one.SetOne()
	pad[3*2+2].Add(&pad[3*2+2], &one)
	vals[2][2].Add(&vals[2][2], &one)

	ptape := NewProverTape(pad)
	ptape.next = 3 * m
	proof, _ := ProveLinearization(transcript.New("test"), ptape, vals[0], vals[1], vals[2])

	// constraint values at the pad as a function of v
	at := func(v fr.Element) [2]fr.Element {
		cs := &Constraints{Mult: cs0.Mult}
		p := proof
		p.V = v
		vtape := NewVerifierTape(size)
		vtape.next = 3 * m
		if err := VerifyLinearization(transcript.New("test"), vtape, cs, p); err != nil {
			t.Fatal(err)
		}

		return [2]fr.Element{cs.Linear[0].Eval(pad), cs.Linear[1].Eval(pad)}
	}
	var zero fr.Element
	c0, c1 := at(zero), at(one)
	// second constraint: c(v) = c0 + v·(c1 − c0); solve c(v) = 0
	var slope, v fr.Element
	slope.Sub(&c1[1], &c0[1])
	if slope.IsZero() {
		t.Skip("degenerate instance")
	}
	v.Div(&c0[1], &slope).Neg(&v)
	got := at(v)
	if !got[1].IsZero() {
		t.Fatal("test setup: the chosen v should satisfy the quotient constraint")
	}
	if got[0].IsZero() {
		t.Fatal("both constraints hold for a false product")
	}
}

func TestInterpolate(t *testing.T) {
	for _, first := range []int{0, 1, -3} {
		for _, m := range []int{0, 1, 2, 5, 64, 150, 300} {
			ys := randomVec(m)
			coeffs := interpolate(first, ys)
			if len(coeffs) != m {
				t.Fatalf("first=%d m=%d: got %d coeffs, want %d", first, m, len(coeffs), m)
			}
			for j := range m {
				var x fr.Element
				x.SetInt64(int64(first + j))
				got := evalPoly(coeffs, x)
				if !got.Equal(&ys[j]) {
					t.Fatalf("first=%d m=%d j=%d: eval=%v, want %v", first, m, j, got, ys[j])
				}
			}
		}
	}
}

func BenchmarkInterpolate(b *testing.B) {
	ys := randomVec(135)
	b.ResetTimer()
	for b.Loop() {
		_ = interpolate(1, ys)
	}
}
