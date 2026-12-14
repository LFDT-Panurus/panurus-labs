/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package piop is the HyperPlonk polynomial IOP (ePrint 2022/1355, §4,
// Figure 2) for gnark's SparseR1CS, without a polynomial commitment.
//
// The verifier here does not decide alone: it returns evaluation claims
// "polynomial P has value y at point z" that must be verified against
// commitments. Until the commitment scheme (WHIR) is attached, the tests use
// the tables themselves as the opening. The package is internal for that
// reason: Verify must not be mistaken for a complete verifier.
//
// Statement. n = 2^μ rows; row i has selectors q_L, q_R, q_M, q_O, q_C and
// wires a, b, c. With PI the table of public inputs (pub_i in row i < ℓ, zero
// elsewhere):
//
//	gate identity:   q_L·a + q_R·b + q_M·a·b + q_O·c + q_C + PI = 0 on every row
//	wiring identity: w(x) = w(σ(x)) for the table w = a ‖ b ‖ c ‖ 0 of 4n slots
//
// Layout choices and their basis (docs/hyperplonk/THEORY.md):
//
//   - One wire polynomial w in μ+2 variables whose first two variables select
//     the column, as in HyperPlonk Def. 4.1; a(X) = w(0,0,X), b(X) = w(0,1,X),
//     c(X) = w(1,0,X). The fourth column is fixed by σ; it holds the pad
//     and the blinding (PadRows).
//   - Public inputs enter the gate identity through PI, as in PlonK
//     (ePrint 2019/953, §7, step 3; there with the opposite sign) and gnark's constraint system: row i < ℓ is
//     −a_i + pub_i = 0. The verifier evaluates PI itself, so HyperPlonk's
//     separate public-input check (Figure 2, step 4) is not needed (S7).
//   - Rows beyond the public-input and constraint rows are random rows: their
//     selectors are zero and their slots are fixed points of σ, so neither
//     identity constrains them, and the prover fills them (and the whole
//     fourth column) with random values. Every opened value of w is then a
//     linear function of these values with, in general, full rank, hence
//     uniform (hiding multilinear extension: ePrint 2026/2880, Def. 12 and
//     footnote 2 of §4.1; docs/hyperplonk/ZK-SECURITY.md, step 1). At least
//     MinRandomRows such rows exist.
package piop

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	cs "github.com/consensys/gnark/constraint/bn254"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/permcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
)

// ErrCommitmentsUnsupported is returned for circuits that use api.Commit
// (BSB22 commitments); only plain gates are supported.
var ErrCommitmentsUnsupported = errors.New("hyperplonk: circuits with commitments (api.Commit) are not supported")

// Index is the preprocessed circuit.
type Index struct {
	NumVars            int                 // μ
	NbPublic           int                 // ℓ
	Used               int                 // public-input rows + constraint rows; the rows from Used on are random rows
	QL, QR, QM, QO, QC polynomial.MultiLin // 2^μ entries each
	Sigma              polynomial.MultiLin // s_σ, 2^(μ+2) entries
	Digest             [sha256.Size]byte   // binds everything above

	perm []int // σ on the 4n slots, kept for tests
}

// NewIndex preprocesses a circuit. The index has at least minRows rows (the
// commitment layer may need a minimum size for its blinding).
func NewIndex(spr *cs.SparseR1CS, minRows int) (*Index, error) {
	if len(spr.GetCommitments().CommitmentIndexes()) > 0 {
		return nil, ErrCommitmentsUnsupported
	}
	nbPublic := len(spr.Public)
	used := spr.GetNbConstraints() + nbPublic
	n := int(ecc.NextPowerOfTwo(uint64(max(used+MinRandomRows, minRows)))) //nolint:gosec // non-negative and bounded by the circuit size
	// the fourth column must hold the pad and leave MinHidingSlots free
	for n < PadSize(bits.TrailingZeros(uint(n)))+MinHidingSlots {
		n *= 2
	}
	idx := &Index{NumVars: bits.TrailingZeros(uint(n)), NbPublic: nbPublic, Used: used}
	idx.QL = make(polynomial.MultiLin, n)
	idx.QR = make(polynomial.MultiLin, n)
	idx.QM = make(polynomial.MultiLin, n)
	idx.QO = make(polynomial.MultiLin, n)
	idx.QC = make(polynomial.MultiLin, n)

	// public-input rows: −a_i + PI_i = 0
	for i := range nbPublic {
		idx.QL[i].SetOne()
		idx.QL[i].Neg(&idx.QL[i])
	}

	// slot → variable. Slots are a ‖ b ‖ c ‖ pad; −1 marks a slot that is
	// not wired (random rows). In a public-input row only a is meaningful;
	// the solver puts the value of variable 0 in b and c there.
	slotVar := make([]int, 3*n)
	for i := range slotVar {
		slotVar[i] = -1
	}
	for i := range nbPublic {
		slotVar[i], slotVar[n+i], slotVar[2*n+i] = i, 0, 0
	}
	j := nbPublic
	it := spr.GetSparseR1CIterator()
	for c := it.Next(); c != nil; c = it.Next() {
		idx.QL[j].Set(&spr.Coefficients[c.QL])
		idx.QR[j].Set(&spr.Coefficients[c.QR])
		idx.QM[j].Set(&spr.Coefficients[c.QM])
		idx.QO[j].Set(&spr.Coefficients[c.QO])
		idx.QC[j].Set(&spr.Coefficients[c.QC])
		slotVar[j] = int(c.XA)
		slotVar[n+j] = int(c.XB)
		slotVar[2*n+j] = int(c.XC)
		j++
	}

	// σ: the slots of one variable form one cycle; the pad column is fixed.
	nbVariables := max(spr.NbInternalVariables+len(spr.Public)+len(spr.Secret), 1)
	idx.perm = make([]int, 4*n)
	last := make([]int, nbVariables)
	for i := range last {
		last[i] = -1
	}
	for i := range idx.perm {
		idx.perm[i] = -1
	}
	for i, v := range slotVar {
		if v < 0 {
			continue
		}
		if last[v] != -1 {
			idx.perm[i] = last[v]
		}
		last[v] = i
	}
	for i, v := range slotVar {
		if v >= 0 && idx.perm[i] == -1 {
			idx.perm[i] = last[v] // close the cycle
		}
	}
	for i := range idx.perm {
		if idx.perm[i] == -1 {
			idx.perm[i] = i // random rows and the fourth column are fixed
		}
	}
	var err error
	if idx.Sigma, err = permcheck.SigmaTable(idx.perm); err != nil {
		return nil, err
	}

	idx.Digest = idx.ComputeDigest()

	return idx, nil
}

// MinRandomRows is the least number of random rows of an index. Each of the
// columns a, b, c is opened once on its own, at the gate point, and only a
// random row can hide that value, so one row is necessary. One is also
// sufficient: the other opened values of w draw on the fourth column, which
// is random in every row. TestOpenedValuesAreUniform checks the rank for
// exactly this least configuration on the points of real proofs.
const MinRandomRows = 1

// MinHidingSlots is the least number of slots of the fourth column left for
// hiding the opened values, beside the pad.
const MinHidingSlots = 8

// PadSize is τ, the number of pad coordinates the protocol consumes for a
// circuit with 2^numVars rows: one per masked field element.
//
//	gate sumcheck             4 per round, numVars rounds
//	the two products          2
//	layer i = 0..numVars+1    3 per round, i rounds; 4 child values; 2 products
//	linearization             1 + number of products (2 per layer)
func PadSize(numVars int) int {
	d := numVars + 2 // variables of w

	return 4*numVars + 2 + 3*d*(d-1)/2 + 6*d + 2*d + 1
}

// PadRow returns the row of the fourth column that holds pad coordinate j.
func PadRow(numVars, j int) int {
	return int(bits.Reverse64(uint64(j)) >> (64 - numVars)) //nolint:gosec // fewer than 64 bits remain
}

// PadRows lists the rows of the fourth column that hold the pad, in the
// order of the pad coordinates: row j of the list is the bit reversal of j.
//
// Reason (docs/hyperplonk/ZK-SECURITY.md, step 3a): the commitment encodes w
// with the first row variable as the lowest power, so the row with bits b has
// exponent e(b) = Σ b_k·2^(k−1), the bit reversal of its index. The pad then
// occupies the rows with e < PadSize and the remaining rows, with
// e ≥ PadSize, form a block of consecutive coefficients that stays uniform
// when the pad is known.
func PadRows(numVars int) []int {
	out := make([]int, PadSize(numVars))
	for j := range out {
		out[j] = PadRow(numVars, j)
	}

	return out
}

// PadSlots lists the positions of w = a ‖ b ‖ c ‖ column 3 that hold the pad.
func (idx *Index) PadSlots() []int {
	n := 1 << idx.NumVars
	out := PadRows(idx.NumVars)
	for i := range out {
		out[i] += 3 * n
	}

	return out
}

// RandomSlots lists the positions of w that hold random values other than
// the pad: the random rows of a, b, c and the rows of the fourth column that
// do not hold the pad. The pad itself is random too, but each of its
// coordinates is spent on masking one message.
func (idx *Index) RandomSlots() []int {
	n := 1 << idx.NumVars
	var out []int
	for col := range 3 {
		for i := idx.Used; i < n; i++ {
			out = append(out, col*n+i)
		}
	}
	isPad := make([]bool, n)
	for _, r := range PadRows(idx.NumVars) {
		isPad[r] = true
	}
	for i := range n {
		if !isPad[i] {
			out = append(out, 3*n+i)
		}
	}

	return out
}

// Wires builds the four wire columns from the solver's L, R, O vectors: the
// used rows are copied, all other slots are drawn at random.
func (idx *Index) Wires(l, r, o []fr.Element) ([4][]fr.Element, error) {
	n := 1 << idx.NumVars

	return idx.WiresInto(make([]fr.Element, 4*n), l, r, o)
}

// WiresInto fills slab (which must have length 4*(1<<idx.NumVars)) with the
// four wire columns and returns the four column views into slab.
func (idx *Index) WiresInto(slab, l, r, o []fr.Element) ([4][]fr.Element, error) {
	n := 1 << idx.NumVars
	var w [4][]fr.Element
	if len(l) < idx.Used || len(r) < idx.Used || len(o) < idx.Used {
		return w, errors.New("hyperplonk: solution shorter than the circuit")
	}
	if len(slab) != 4*n {
		return w, errors.Errorf("hyperplonk: wire slab must have %d entries", 4*n)
	}
	for c, src := range [3][]fr.Element{l, r, o} {
		col := slab[c*n : (c+1)*n : (c+1)*n]
		copy(col[:idx.Used], src[:idx.Used])
		if idx.Used < n {
			if err := rnd.Fill(col[idx.Used:]); err != nil {
				return [4][]fr.Element{}, err
			}
		}
		w[c] = col
	}
	w[3] = slab[3*n : 4*n : 4*n]
	if err := rnd.Fill(w[3]); err != nil {
		return [4][]fr.Element{}, err
	}

	return w, nil
}

// ComputeDigest hashes the sizes and all preprocessed tables.
func (idx *Index) ComputeDigest() [sha256.Size]byte {
	h := sha256.New()
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(idx.NumVars))  //nolint:gosec // non-negative and bounded by the circuit size
	binary.BigEndian.PutUint64(hdr[8:], uint64(idx.NbPublic)) //nolint:gosec // non-negative and bounded by the circuit size
	h.Write(hdr[:])
	for _, t := range []polynomial.MultiLin{idx.QL, idx.QR, idx.QM, idx.QO, idx.QC, idx.Sigma} {
		for i := range t {
			b := t[i].Bytes()
			h.Write(b[:])
		}
	}
	var d [sha256.Size]byte
	h.Sum(d[:0])

	return d
}

// publicInputAt returns PI(r) = Σ_{i<ℓ} pub_i · eq(i, r), where eq(i, r) is
// the product over the bits of i (first variable = top bit) of r_k or 1 − r_k.
func publicInputAt(public []fr.Element, r []fr.Element) fr.Element {
	var res, term, one, f fr.Element
	one.SetOne()
	mu := len(r)
	for i := range public {
		term.Set(&public[i])
		for k := range mu {
			if (i>>(mu-1-k))&1 == 1 {
				term.Mul(&term, &r[k])
			} else {
				f.Sub(&one, &r[k])
				term.Mul(&term, &f)
			}
		}
		res.Add(&res, &term)
	}

	return res
}
