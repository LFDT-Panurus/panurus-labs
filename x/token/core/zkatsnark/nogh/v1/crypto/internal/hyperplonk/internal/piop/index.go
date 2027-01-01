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
	"math"
	"math/big"
	"math/bits"
	"sync"
	"sync/atomic"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/permcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
)

// MaxCommitments is the maximum number of BSB22 commitments supported in a
// single circuit.
const MaxCommitments = 5

// ErrCommitmentsUnsupported is returned for circuits with unsupported
// commitment configurations (e.g., width != 1 or more than MaxCommitments).
var ErrCommitmentsUnsupported = errors.New("hyperplonk: unsupported commitment configuration")

// ErrLookupsAndCommitmentsUnsupported is returned when a circuit uses both
// BSB22 commitments and native LogUp-GKR lookups.
var ErrLookupsAndCommitmentsUnsupported = errors.New("hyperplonk: BSB22 commitments and native lookups cannot be combined")

// Index is the preprocessed circuit.
type Index struct {
	NumVars            int                   // μ
	NbPublic           int                   // ℓ
	Used               int                   // public-input rows + constraint rows + lookup query rows; rows from Used on are random rows
	QL, QR, QM, QO, QC polynomial.MultiLin   // 2^μ entries each
	Sigma              polynomial.MultiLin   // s_σ, 2^(μ+2) entries
	Qcp                []polynomial.MultiLin // D entries of 2^μ; Qcp[d][NbPublic+row] = 1 for committed rows
	CommitmentIndexes  []int                 // D entries; constraint index of commitment d
	Digest             [sha256.Size]byte     // binds everything above

	// Native LogUp-GKR lookup tables and query metadata (zero/nil when LookupTableVars == 0).
	LookupTableVars int                 // k_T: unified flat table has 2^k_T entries; 0 disables native lookups
	LookupQueryVars int                 // k_Q: query sub-domain has 2^k_Q rows (1 <= k_Q <= NumVars); 0 defaults to NumVars
	NbSCSRows       int                 // number of SCS + public rows [0, NbSCSRows); 0 falls back to Used - NbLookupQueries
	NbLookupQueries int                 // number of dedicated lookup query rows
	QLuSel          polynomial.MultiLin // 2^μ: 1 on lookup query rows, 0 elsewhere
	QLuTID          polynomial.MultiLin // 2^μ: TableID on lookup query rows, 0 elsewhere
	TableID         polynomial.MultiLin // 2^k_T: preprocessed flat table IDs
	TableKey        polynomial.MultiLin // 2^k_T: preprocessed flat table keys
	TableVal        polynomial.MultiLin // 2^k_T: preprocessed flat table values
	LookupSrc       [][2]uint32         // NbLookupQueries entries: packed (col<<30)|row for [Key, Val] (unpacked mode)

	// PairedGate (M2+M3) extended gate selectors and prover-only witness scatter plan
	// (populated iff PairedGate == true).
	PairedGate  bool                // true when M2 (x ⊕ 1) + M3 (d = col3) gate is active
	QLA         polynomial.MultiLin // 2^μ: coefficient on a(x ⊕ 1)
	QRB         polynomial.MultiLin // 2^μ: coefficient on b(x ⊕ 1)
	QOC         polynomial.MultiLin // 2^μ: coefficient on c(x ⊕ 1)
	QD          polynomial.MultiLin // 2^μ: coefficient on d(x) = col3(x)
	NbOrigWires int                 // number of original SparseR1CS wires before SynthOps
	SlotVar     []int32             // 4*n: variable ID (>= 0) or -1 (unwired/random)
	SynthOps    []SynthLinearOp     // topological synthetic linear accumulator wires
	LookupRows  []int32             // NbLookupQueries: row index of each lookup query in PairedGate mode

	// O(1) lookup helpers derived from (TableID, TableKey, TableVal) via InitLookupTables.
	tableOffsets []int    // 1-based by TableID
	tableLens    []int    // 1-based by TableID
	tableVals    []uint64 // flat uint64 values for fast validation and solver hint
	queryTIDs    []uint32 // NbLookupQueries entries: uint32 TableID per query row

	// Precomputed topological levels of SynthOps for parallel evaluation.
	synthLevels [][]int

	perm []int // σ on the 4n slots, kept for tests
}

// NewIndex preprocesses a circuit. The index has at least minRows rows (the
// commitment layer may need a minimum size for its blinding).
func NewIndex(spr *cs.SparseR1CS, minRows int) (*Index, error) {
	return NewIndexWithLookups(spr, nil, minRows)
}

// NewIndexWithLookups preprocesses a circuit with optional native LogUp-GKR
// lookup tables and queries from spec. When spec is nil or has no queries,
// the resulting Index is identical to NewIndex.
func NewIndexWithLookups(spr *cs.SparseR1CS, spec *nativelookup.Spec, minRows int) (*Index, error) {
	var comms constraint.PlonkCommitments
	if rawComms := spr.GetCommitments(); rawComms != nil && len(rawComms.CommitmentIndexes()) > 0 {
		pc, ok := rawComms.(constraint.PlonkCommitments)
		if !ok || len(pc) > MaxCommitments {
			return nil, ErrCommitmentsUnsupported
		}
		for _, c := range pc {
			if c.Width != 1 {
				return nil, ErrCommitmentsUnsupported
			}
		}
		comms = pc
	}
	if spec != nil {
		if err := spec.Validate(); err != nil {
			return nil, err
		}
	}
	hasLookups := spec != nil && len(spec.Queries) > 0
	if hasLookups && len(comms) > 0 {
		return nil, ErrLookupsAndCommitmentsUnsupported
	}

	nbPublic := len(spr.Public)
	scsUsed := spr.GetNbConstraints() + nbPublic
	nbQueries := 0
	if hasLookups {
		nbQueries = len(spec.Queries)
	}
	used := scsUsed + nbQueries

	var n, kT, kQ, qOff int
	if !hasLookups {
		n = int(ecc.NextPowerOfTwo(uint64(max(used+MinRandomRows, minRows)))) //nolint:gosec // non-negative and bounded by the circuit size
		// the fourth column must hold the pad and leave MinHidingSlots free
		for n < PadSize(bits.TrailingZeros(uint(n)))+MinHidingSlots {
			n *= 2
		}
	} else {
		n = int(ecc.NextPowerOfTwo(uint64(max(used+MinLookupRandomRows, minRows)))) //nolint:gosec // non-negative and bounded by the circuit size
		totalEntries := spec.TotalTableEntries()
		kT = max(
			//nolint:gosec // positive by Validate
			bits.TrailingZeros(uint(ecc.NextPowerOfTwo(uint64(totalEntries)))), 1)
		for {
			mu := bits.TrailingZeros(uint(n))
			kQ = chooseLookupQueryVars(mu, scsUsed, nbQueries)
			padNeed := PadSizeWithLookupsAndQuery(mu, kT, kQ)
			if 1<<kT < padNeed {
				kT++

				continue
			}
			if n < 2*(1<<kT)+MinHidingSlots || kT > mu-2 {
				n *= 2

				continue
			}

			break
		}
		if kQ < bits.TrailingZeros(uint(n)) {
			qOff = n - (1 << kQ)
			used = qOff + nbQueries
		} else {
			qOff = scsUsed
		}

		// Try M2+M3 paired-row packing to shrink NumVars by 1 (e.g., μ = 16 -> 15),
		// never shrinking below the caller's minRows contract.
		unpackedMu := bits.TrailingZeros(uint(n))
		if unpackedMu >= 14 && (1<<(unpackedMu-1)) >= minRows {
			if packedIdx, ok, perr := tryPackPairedIndex(spr, spec, unpackedMu-1, kT); perr != nil {
				return nil, perr
			} else if ok {
				return packedIdx, nil
			}
		}
	}

	idx := &Index{
		NumVars:         bits.TrailingZeros(uint(n)),
		NbPublic:        nbPublic,
		Used:            used,
		LookupTableVars: kT,
		LookupQueryVars: kQ,
		NbSCSRows:       scsUsed,
		NbLookupQueries: nbQueries,
	}
	idx.QL = make(polynomial.MultiLin, n)
	idx.QR = make(polynomial.MultiLin, n)
	idx.QM = make(polynomial.MultiLin, n)
	idx.QO = make(polynomial.MultiLin, n)
	idx.QC = make(polynomial.MultiLin, n)
	if len(comms) > 0 {
		idx.Qcp = make([]polynomial.MultiLin, len(comms))
		idx.CommitmentIndexes = make([]int, len(comms))
		for d, c := range comms {
			if c.CommitmentIndex < 0 || nbPublic+c.CommitmentIndex >= used || nbPublic+c.CommitmentIndex >= n {
				return nil, errors.Errorf("hyperplonk: commitment %d index %d out of range", d, c.CommitmentIndex)
			}
			idx.CommitmentIndexes[d] = c.CommitmentIndex
			qcp := make(polynomial.MultiLin, n)
			for _, row := range c.Committed {
				if row < 0 || nbPublic+row >= used || nbPublic+row >= n {
					return nil, errors.Errorf("hyperplonk: commitment %d row %d out of range", d, row)
				}
				qcp[nbPublic+row].SetOne()
			}
			idx.Qcp[d] = qcp
		}
	}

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
	nbVariables := max(spr.NbInternalVariables+len(spr.Public)+len(spr.Secret), 1)
	var wireSrc []uint32
	if hasLookups {
		wireSrc = make([]uint32, nbVariables)
		for i := range wireSrc {
			wireSrc[i] = math.MaxUint32
		}
	}
	for i := range nbPublic {
		slotVar[i], slotVar[n+i], slotVar[2*n+i] = i, 0, 0
		if hasLookups && i < len(wireSrc) && wireSrc[i] == math.MaxUint32 {
			wireSrc[i] = uint32(i)
		}
	}
	j := nbPublic
	it := spr.GetSparseR1CIterator()
	for c := it.Next(); c != nil; c = it.Next() {
		idx.QL[j].Set(&spr.Coefficients[c.QL])
		idx.QR[j].Set(&spr.Coefficients[c.QR])
		idx.QM[j].Set(&spr.Coefficients[c.QM])
		idx.QO[j].Set(&spr.Coefficients[c.QO])
		idx.QC[j].Set(&spr.Coefficients[c.QC])
		xa, xb, xc := int(c.XA), int(c.XB), int(c.XC)
		slotVar[j] = xa
		slotVar[n+j] = xb
		slotVar[2*n+j] = xc
		if hasLookups {
			if xa >= 0 && xa < len(wireSrc) && wireSrc[xa] == math.MaxUint32 {
				wireSrc[xa] = uint32(j) //nolint:gosec // j < n < 2^30
			}
			if xb >= 0 && xb < len(wireSrc) && wireSrc[xb] == math.MaxUint32 {
				wireSrc[xb] = (1 << 30) | uint32(j) //nolint:gosec // j < n < 2^30
			}
			if xc >= 0 && xc < len(wireSrc) && wireSrc[xc] == math.MaxUint32 {
				wireSrc[xc] = (2 << 30) | uint32(j) //nolint:gosec // j < n < 2^30
			}
		}
		j++
	}

	if hasLookups {
		idx.QLuSel = make(polynomial.MultiLin, n)
		idx.QLuTID = make(polynomial.MultiLin, n)
		idx.LookupSrc = make([][2]uint32, nbQueries)
		for i, q := range spec.Queries {
			if q.KeyVID >= nbVariables || wireSrc[q.KeyVID] == math.MaxUint32 {
				return nil, errors.Errorf("hyperplonk: lookup query %d KeyVID %d does not appear in any SCS constraint or public input", i, q.KeyVID)
			}
			if q.ValVID >= nbVariables || wireSrc[q.ValVID] == math.MaxUint32 {
				return nil, errors.Errorf("hyperplonk: lookup query %d ValVID %d does not appear in any SCS constraint or public input", i, q.ValVID)
			}
			row := qOff + i
			idx.QLuSel[row].SetOne()
			idx.QLuTID[row].SetUint64(uint64(q.TableID))
			slotVar[row] = q.KeyVID
			slotVar[n+row] = q.ValVID
			idx.LookupSrc[i] = [2]uint32{wireSrc[q.KeyVID], wireSrc[q.ValVID]}
		}

		nT := 1 << kT
		idx.TableID = make(polynomial.MultiLin, nT)
		idx.TableKey = make(polynomial.MultiLin, nT)
		idx.TableVal = make(polynomial.MultiLin, nT)
		pos := 0
		for _, tbl := range spec.Tables {
			for k, val := range tbl.Entries {
				idx.TableID[pos].SetUint64(uint64(tbl.ID))
				idx.TableKey[pos].SetUint64(uint64(k))
				idx.TableVal[pos].SetUint64(val)
				pos++
			}
		}
		// Pad unused table slots with copies of valid entry 0 so every leaf
		// denominator gamma + t_j is non-zero with overwhelming probability;
		// padded slots always receive multiplicity M[j] = 0.
		for ; pos < nT; pos++ {
			idx.TableID[pos] = idx.TableID[0]
			idx.TableKey[pos] = idx.TableKey[0]
			idx.TableVal[pos] = idx.TableVal[0]
		}
		if err := idx.InitLookupTables(); err != nil {
			return nil, err
		}
	}

	// σ: the slots of one variable form one cycle; the pad column is fixed.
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

// MinLookupRandomRows is the least number of random rows of an index with
// native LogUp-GKR lookups enabled. Columns a and b are opened at the gate
// point, the lookup query point, and (via WHIR batching) the lookup table
// point (whose top μ-k_T bits are 1, covering the final 2^k_T rows), so three
// random rows are needed for full-rank HVZK.
const MinLookupRandomRows = 3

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

// chooseLookupQueryVars selects the smallest kQ in [1, mu] such that the
// suffix sub-domain [2^mu - 2^kQ, 2^mu) holds all nbQueries plus at least
// MinLookupRandomRows random rows without overlapping [0, scsUsed).
// Activated for mu >= 14 where shrinking the LogUp-GKR query tree yields
// meaningful prover/proof savings while keeping small circuits on v7/v8/v9.
func chooseLookupQueryVars(mu, scsUsed, nbQueries int) int {
	if mu < 14 {
		return mu
	}
	n := 1 << mu
	for kQ := 1; kQ < mu; kQ++ {
		sz := 1 << kQ
		if sz >= nbQueries+MinLookupRandomRows && scsUsed <= n-sz {
			return kQ
		}
	}

	return mu
}

// EffectiveLookupQueryVars returns the LogUp-GKR query tree depth k_Q in
// [1, NumVars] when LookupTableVars > 0 (or 0 when native lookups are disabled).
func (idx *Index) EffectiveLookupQueryVars() int {
	if idx.LookupTableVars <= 0 {
		return 0
	}
	if idx.LookupQueryVars > 0 && idx.LookupQueryVars < idx.NumVars {
		return idx.LookupQueryVars
	}

	return idx.NumVars
}

// SCSUsed returns the number of public + SCS constraint rows [0, SCSUsed).
func (idx *Index) SCSUsed() int {
	if idx.NbSCSRows > 0 {
		return idx.NbSCSRows
	}

	return idx.Used - idx.NbLookupQueries
}

// LookupQueryOffset returns the starting row index of the NbLookupQueries
// dedicated lookup query rows.
func (idx *Index) LookupQueryOffset() int {
	if idx.LookupTableVars <= 0 {
		return 0
	}
	kQ := idx.EffectiveLookupQueryVars()
	if kQ < idx.NumVars {
		return (1 << idx.NumVars) - (1 << kQ)
	}
	if idx.PairedGate {
		return 0
	}

	return idx.Used - idx.NbLookupQueries
}

// PadSizeWithLookups returns the exact number of CBIP pad coordinates consumed
// by run for a circuit with 2^numVars rows and a native lookup table of
// 2^tableVars entries (assuming full-domain query tree k_Q = numVars).
// When tableVars <= 0, it equals PadSize(numVars).
func PadSizeWithLookups(numVars, tableVars int) int {
	return PadSizeWithLookupsAndQuery(numVars, tableVars, numVars)
}

// PadSizeWithLookupsAndQuery returns the exact number of CBIP pad coordinates
// consumed by run for a circuit with 2^numVars rows, a native lookup table of
// 2^tableVars entries, and a query sub-domain of 2^queryVars rows.
func PadSizeWithLookupsAndQuery(numVars, tableVars, queryVars int) int {
	base := PadSize(numVars)
	if tableVars <= 0 {
		return base
	}
	if queryVars <= 0 || queryVars > numVars {
		queryVars = numVars
	}
	// Additional LogUp-GKR pad coordinates:
	//   5 roots (P_Q0, Q_Q0, P_T0, Q_T0, RootProd)
	//   query tree:  3*queryVars*(queryVars-1)/2 (sumcheck) + 7*queryVars (layer vals)
	//   table tree:  3*tableVars*(tableVars-1)/2 (sumcheck) + 7*tableVars (layer vals)
	//   table leaf:  1 (masked multiplicity M(q_T))
	//   linearization: 2 (root products) + 3*queryVars + 3*tableVars extra products
	return base + 8 +
		3*queryVars*(queryVars-1)/2 + 10*queryVars +
		3*tableVars*(tableVars-1)/2 + 10*tableVars
}

// PadRow returns the row of the fourth column that holds pad coordinate j.
func PadRow(numVars, j int) int {
	return int(bits.Reverse64(uint64(j)) >> (64 - numVars)) //nolint:gosec // fewer than 64 bits remain
}

// MultRow returns the row of the fourth column that holds multiplicity entry
// M[j] for j in [0, 2^tableVars). Under bit-reversed RS encoding of W, this
// maps M[0..2^tableVars-1] to codeword coefficients 3*n + 2^tableVars ..
// 3*n + 2*2^tableVars - 1, disjoint from the pad [3*n, 3*n + PadSize) and
// leaving [3*n + 2*2^tableVars, 4*n) as a contiguous uniform random block.
func MultRow(numVars, tableVars, j int) int {
	return PadRow(numVars, (1<<tableVars)+j)
}

// MultPoint returns the (numVars+2)-coordinate evaluation point on rotated W
// (column-last layout) whose value equals M(qT) for the length-2^tableVars
// multiplicity table M stored at MultRow(numVars, tableVars, j).
func MultPoint(numVars, tableVars int, qT []fr.Element) []fr.Element {
	pt := make([]fr.Element, numVars+2)
	FillMultPoint(pt, numVars, tableVars, qT)

	return pt
}

// FillMultPoint writes MultPoint(numVars, tableVars, qT) into dst (which must
// have length at least numVars+2).
func FillMultPoint(dst []fr.Element, numVars, tableVars int, qT []fr.Element) {
	clear(dst[:numVars+2])
	for a := range tableVars {
		dst[a] = qT[tableVars-1-a]
	}
	dst[tableVars].SetOne()
	dst[numVars].SetOne()
	dst[numVars+1].SetOne()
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
	return PadRowsWithLookups(numVars, 0)
}

// PadRowsWithLookups lists the rows of the fourth column that hold the pad for
// a circuit with 2^numVars rows and optional native lookup table of 2^tableVars
// entries.
func PadRowsWithLookups(numVars, tableVars int) []int {
	out := make([]int, PadSizeWithLookups(numVars, tableVars))
	for j := range out {
		out[j] = PadRow(numVars, j)
	}

	return out
}

// PadRowsWithLookupsAndQuery lists the rows of the fourth column that hold
// the CBIP pad for a circuit with 2^numVars rows, 2^tableVars table entries,
// and a 2^queryVars query sub-domain.
func PadRowsWithLookupsAndQuery(numVars, tableVars, queryVars int) []int {
	out := make([]int, PadSizeWithLookupsAndQuery(numVars, tableVars, queryVars))
	for j := range out {
		out[j] = PadRow(numVars, j)
	}

	return out
}

// PadSlots lists the positions of w = a ‖ b ‖ c ‖ column 3 that hold the pad.
func (idx *Index) PadSlots() []int {
	n := 1 << idx.NumVars
	out := PadRowsWithLookupsAndQuery(idx.NumVars, idx.LookupTableVars, idx.EffectiveLookupQueryVars())
	for i := range out {
		out[i] += 3 * n
	}

	return out
}

// RandomSlots lists the positions of w that hold random values other than
// the pad (and multiplicity entries when native lookups are enabled): the
// unwired/random rows of a, b, c and the remaining rows of the fourth column.
func (idx *Index) RandomSlots() []int {
	n := 1 << idx.NumVars
	occupied := make([]bool, n)
	for _, r := range PadRowsWithLookupsAndQuery(idx.NumVars, idx.LookupTableVars, idx.EffectiveLookupQueryVars()) {
		occupied[r] = true
	}
	if idx.LookupTableVars > 0 {
		nT := 1 << idx.LookupTableVars
		for j := range nT {
			occupied[MultRow(idx.NumVars, idx.LookupTableVars, j)] = true
		}
	}
	if idx.PairedGate {
		var out []int
		for col := range 3 {
			for i := range n {
				if idx.SlotVar[col*n+i] < 0 {
					out = append(out, col*n+i)
				}
			}
		}
		for i := range n {
			if !occupied[i] && idx.SlotVar[3*n+i] < 0 {
				out = append(out, 3*n+i)
			}
		}

		return out
	}
	scsUsed := idx.SCSUsed()
	qOff := idx.LookupQueryOffset()
	var out []int
	for col := range 3 {
		if idx.LookupTableVars > 0 && qOff > scsUsed {
			for i := scsUsed; i < qOff; i++ {
				out = append(out, col*n+i)
			}
		}
		for i := idx.Used; i < n; i++ {
			out = append(out, col*n+i)
		}
	}
	for i := range n {
		if !occupied[i] {
			out = append(out, 3*n+i)
		}
	}

	return out
}

// InitLookupTables validates the flat preprocessed lookup tables (TableID,
// TableKey, TableVal) and QLuSel/QLuTID and builds O(1) lookup metadata for
// WiresInto and LookupSolverHint.
func (idx *Index) InitLookupTables() error {
	if idx.LookupTableVars == 0 {
		return nil
	}
	n := 1 << idx.NumVars
	nT := 1 << idx.LookupTableVars
	if len(idx.QLuSel) != n || len(idx.QLuTID) != n {
		return errors.New("hyperplonk: lookup selector tables have wrong length")
	}
	if len(idx.TableID) != nT || len(idx.TableKey) != nT || len(idx.TableVal) != nT {
		return errors.New("hyperplonk: lookup flat tables have wrong length")
	}
	if idx.PairedGate {
		if len(idx.LookupRows) != idx.NbLookupQueries {
			return errors.New("hyperplonk: paired lookup row count mismatch")
		}
	} else if len(idx.LookupSrc) != idx.NbLookupQueries {
		return errors.New("hyperplonk: lookup source count mismatch")
	}

	tableOffsets := []int{0} // 1-based
	tableLens := []int{0}    // 1-based
	tableVals := make([]uint64, nT)
	curTID := uint64(0)
	inPadding := false
	for j := range nT {
		if !idx.TableID[j].IsUint64() || !idx.TableKey[j].IsUint64() || !idx.TableVal[j].IsUint64() {
			return errors.Errorf("hyperplonk: lookup table entry %d is not a uint64", j)
		}
		tid := idx.TableID[j].Uint64()
		key := idx.TableKey[j].Uint64()
		val := idx.TableVal[j].Uint64()
		tableVals[j] = val
		if inPadding {
			if !idx.TableID[j].Equal(&idx.TableID[0]) ||
				!idx.TableKey[j].Equal(&idx.TableKey[0]) ||
				!idx.TableVal[j].Equal(&idx.TableVal[0]) {
				return errors.Errorf("hyperplonk: lookup table padding entry %d does not match entry 0", j)
			}

			continue
		}
		if j == 0 {
			if tid != 1 || key != 0 {
				return errors.Errorf("hyperplonk: lookup table entry 0 must have (tid=1, key=0), got (%d, %d)", tid, key)
			}
			curTID = 1
			tableOffsets = append(tableOffsets, 0)
			tableLens = append(tableLens, 1)

			continue
		}
		if tid == curTID && key == uint64(tableLens[curTID]) { //nolint:gosec // positive length
			tableLens[curTID]++
		} else if tid == curTID+1 && key == 0 {
			curTID = tid
			tableOffsets = append(tableOffsets, j)
			tableLens = append(tableLens, 1)
		} else if idx.TableID[j].Equal(&idx.TableID[0]) &&
			idx.TableKey[j].Equal(&idx.TableKey[0]) &&
			idx.TableVal[j].Equal(&idx.TableVal[0]) {
			inPadding = true
		} else {
			return errors.Errorf("hyperplonk: malformed lookup table entry %d: (tid=%d, key=%d)", j, tid, key)
		}
	}

	queryTIDs := make([]uint32, idx.NbLookupQueries)
	if idx.PairedGate {
		qOff := idx.LookupQueryOffset()
		isLuRow := make([]bool, n)
		for i, r32 := range idx.LookupRows {
			row := int(r32)
			if row < qOff || row >= n {
				return errors.Errorf("hyperplonk: paired lookup row %d out of range [%d, %d)", row, qOff, n)
			}
			if isLuRow[row] {
				return errors.Errorf("hyperplonk: duplicate paired lookup row %d", row)
			}
			isLuRow[row] = true
			if !idx.QLuSel[row].IsOne() {
				return errors.Errorf("hyperplonk: lookup query row %d does not have QLuSel == 1", row)
			}
			if !idx.QLuTID[row].IsUint64() {
				return errors.Errorf("hyperplonk: lookup query row %d has invalid QLuTID", row)
			}
			tid := idx.QLuTID[row].Uint64()
			if tid == 0 || tid >= uint64(len(tableOffsets)) {
				return errors.Errorf("hyperplonk: lookup query row %d references unknown table ID %d", row, tid)
			}
			queryTIDs[i] = uint32(tid) //nolint:gosec // bounded by len(tableOffsets) <= nT
		}
		for row := range n {
			if !isLuRow[row] && !idx.QLuSel[row].IsZero() {
				return errors.Errorf("hyperplonk: non-lookup row %d has non-zero QLuSel", row)
			}
		}
	} else {
		qOff := idx.LookupQueryOffset()
		for row := range qOff {
			if !idx.QLuSel[row].IsZero() {
				return errors.Errorf("hyperplonk: non-lookup row %d has non-zero QLuSel", row)
			}
		}
		for row := qOff + idx.NbLookupQueries; row < len(idx.QLuSel); row++ {
			if !idx.QLuSel[row].IsZero() {
				return errors.Errorf("hyperplonk: padding row %d has non-zero QLuSel", row)
			}
		}
		for i := range idx.NbLookupQueries {
			row := qOff + i
			if !idx.QLuSel[row].IsOne() {
				return errors.Errorf("hyperplonk: lookup query row %d does not have QLuSel == 1", row)
			}
			if !idx.QLuTID[row].IsUint64() {
				return errors.Errorf("hyperplonk: lookup query row %d has invalid QLuTID", row)
			}
			tid := idx.QLuTID[row].Uint64()
			if tid == 0 || tid >= uint64(len(tableOffsets)) {
				return errors.Errorf("hyperplonk: lookup query row %d references unknown table ID %d", row, tid)
			}
			queryTIDs[i] = uint32(tid) //nolint:gosec // bounded by len(tableOffsets) <= nT
		}
	}

	idx.tableOffsets = tableOffsets
	idx.tableLens = tableLens
	idx.tableVals = tableVals
	idx.queryTIDs = queryTIDs

	return nil
}

// LookupValue resolves a native lookup query (tid, key) directly in uint64
// without big.Int conversion.
func (idx *Index) LookupValue(tid, key uint64) (uint64, error) {
	if tid == 0 || tid >= uint64(len(idx.tableOffsets)) {
		return 0, errors.Errorf("nativelookup: invalid table ID %d", tid)
	}
	t := int(tid)                        //nolint:gosec // bounded by len(tableOffsets)
	if key >= uint64(idx.tableLens[t]) { //nolint:gosec // non-negative length
		return 0, errors.Errorf("nativelookup: key %d out of range for table %d (len=%d)", key, t, idx.tableLens[t])
	}

	return idx.tableVals[idx.tableOffsets[t]+int(key)], nil //nolint:gosec // bounded by tableLens[t]
}

// LookupValueFr returns the preprocessed Montgomery-form field element for
// (tid, key), avoiding a runtime fr.Element.SetUint64 conversion in hot witness
// solving paths.
func (idx *Index) LookupValueFr(tid, key uint64) (fr.Element, error) {
	if tid == 0 || tid >= uint64(len(idx.tableOffsets)) {
		return fr.Element{}, errors.Errorf("nativelookup: invalid table ID %d", tid)
	}
	t := int(tid)                        //nolint:gosec // bounded by len(tableOffsets)
	if key >= uint64(idx.tableLens[t]) { //nolint:gosec // non-negative length
		return fr.Element{}, errors.Errorf("nativelookup: key %d out of range for table %d (len=%d)", key, t, idx.tableLens[t])
	}

	return idx.TableVal[idx.tableOffsets[t]+int(key)], nil //nolint:gosec // bounded by tableLens[t]
}

// LookupSolverHint returns a gnark solver.Hint backed by the preprocessed
// lookup tables in idx, suitable for overriding
// nativelookup.NativeLookupHintPlaceholder during witness solving.
func (idx *Index) LookupSolverHint() solver.Hint {
	return func(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
		if len(inputs) != 2 {
			return errors.Errorf("nativelookup: expected 2 hint inputs [tableID, key], got %d", len(inputs))
		}
		if len(results) != 1 {
			return errors.Errorf("nativelookup: expected 1 hint output, got %d", len(results))
		}
		if !inputs[0].IsUint64() || inputs[0].Uint64() == 0 || inputs[0].Uint64() >= uint64(len(idx.tableOffsets)) {
			return errors.Errorf("nativelookup: invalid table ID %s", inputs[0].String())
		}
		tid := int(inputs[0].Uint64()) //nolint:gosec // bounded by len(tableOffsets)
		if !inputs[1].IsUint64() {
			return errors.Errorf("nativelookup: lookup key %s is not a valid uint64", inputs[1].String())
		}
		key := inputs[1].Uint64()
		if key >= uint64(idx.tableLens[tid]) { //nolint:gosec // non-negative length
			return errors.Errorf("nativelookup: key %d out of range for table %d (len=%d)", key, tid, idx.tableLens[tid])
		}
		results[0].SetUint64(idx.tableVals[idx.tableOffsets[tid]+int(key)]) //nolint:gosec // bounded by tableLens[tid]

		return nil
	}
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
	return idx.WiresIntoRotated(slab, nil, l, r, o)
}

// WiresIntoRotated fills slab (column-first, for the PIOP) and, when rotSlab
// is non-nil, simultaneously populates rotSlab (row-interleaved:
// rotSlab[4*i+j] = col_j[i], for WHIR) while the wire elements are hot in
// cache, eliminating a separate rotate pass.
func (idx *Index) WiresIntoRotated(slab, rotSlab, l, r, o []fr.Element) ([4][]fr.Element, error) {
	return idx.wiresIntoRotated(slab, rotSlab, l, r, o, false)
}

// WiresIntoRotatedConsume behaves like WiresIntoRotated and additionally zeros
// l[:scsUsed], r[:scsUsed], and o[:scsUsed] while they are hot in L1D cache so
// the caller can skip a separate wipe pass over the solver scratch slices.
func (idx *Index) WiresIntoRotatedConsume(slab, rotSlab, l, r, o []fr.Element) ([4][]fr.Element, error) {
	return idx.wiresIntoRotated(slab, rotSlab, l, r, o, true)
}

var (
	multHistMu   sync.Mutex
	multHistFree [][]uint32
)

func getMultHist(n int) []uint32 {
	multHistMu.Lock()
	for i := len(multHistFree) - 1; i >= 0; i-- {
		if cap(multHistFree[i]) >= n {
			s := multHistFree[i]
			last := len(multHistFree) - 1
			multHistFree[i] = multHistFree[last]
			multHistFree[last] = nil
			multHistFree = multHistFree[:last]
			multHistMu.Unlock()

			return s[:n]
		}
	}
	multHistMu.Unlock()

	return make([]uint32, n)
}

func putMultHist(s []uint32) {
	clear(s)
	multHistMu.Lock()
	if len(multHistFree) < 32 {
		multHistFree = append(multHistFree, s)
	}
	multHistMu.Unlock()
}

func (idx *Index) wiresIntoRotated(slab, rotSlab, l, r, o []fr.Element, consumeLRO bool) ([4][]fr.Element, error) {
	n := 1 << idx.NumVars
	scsUsed := idx.SCSUsed()
	qOff := idx.LookupQueryOffset()
	var w [4][]fr.Element
	if len(l) < scsUsed || len(r) < scsUsed || len(o) < scsUsed {
		return w, errors.New("hyperplonk: solution shorter than the circuit")
	}
	if len(slab) != 4*n {
		return w, errors.Errorf("hyperplonk: wire slab must have %d entries", 4*n)
	}
	if rotSlab != nil && len(rotSlab) != 4*n {
		return w, errors.Errorf("hyperplonk: rotated wire slab must have %d entries", 4*n)
	}
	// Fill all 3*(n-scsUsed) + n random slots in a single rnd.Fill call at
	// slab[3*scsUsed : 4*n], preserving exact stream order
	// (col0[scsUsed:], col1[scsUsed:], col2[scsUsed:], col3[:]) with zero
	// extra allocations: col2[scsUsed:] and col3[:] land directly in place.
	if err := rnd.Fill(slab[3*scsUsed : 4*n]); err != nil {
		return [4][]fr.Element{}, err
	}
	rem := n - scsUsed
	if scsUsed > 0 && rem > 0 {
		copy(slab[scsUsed:n], slab[3*scsUsed:3*scsUsed+rem])
		copy(slab[n+scsUsed:2*n], slab[n+2*scsUsed:2*n+scsUsed])
	}
	w[0] = slab[0:n:n]
	w[1] = slab[n : 2*n : 2*n]
	w[2] = slab[2*n : 3*n : 3*n]
	w[3] = slab[3*n : 4*n : 4*n]
	if rotSlab == nil {
		copy(w[0][:scsUsed], l[:scsUsed])
		copy(w[1][:scsUsed], r[:scsUsed])
		copy(w[2][:scsUsed], o[:scsUsed])
		if consumeLRO {
			frvec.Clear(l[:scsUsed])
			frvec.Clear(r[:scsUsed])
			frvec.Clear(o[:scsUsed])
		}
	} else {
		w0, w1, w2, w3 := w[0], w[1], w[2], w[3]
		fillRange := func(start, end int) {
			uEnd := min(end, scsUsed)
			if consumeLRO {
				var zero fr.Element
				for i := start; i < uEnd; i++ {
					a, b, c, d := l[i], r[i], o[i], w3[i]
					l[i], r[i], o[i] = zero, zero, zero
					w0[i], w1[i], w2[i] = a, b, c
					base := 4 * i
					rotSlab[base], rotSlab[base+1], rotSlab[base+2], rotSlab[base+3] = a, b, c, d
				}
			} else {
				for i := start; i < uEnd; i++ {
					a, b, c, d := l[i], r[i], o[i], w3[i]
					w0[i], w1[i], w2[i] = a, b, c
					base := 4 * i
					rotSlab[base], rotSlab[base+1], rotSlab[base+2], rotSlab[base+3] = a, b, c, d
				}
			}
			for i := max(start, scsUsed); i < end; i++ {
				base := 4 * i
				rotSlab[base], rotSlab[base+1], rotSlab[base+2], rotSlab[base+3] = w0[i], w1[i], w2[i], w3[i]
			}
		}
		if n < 2*1024 || par.Workers() <= 1 {
			fillRange(0, n)
		} else {
			par.Range(n, 1024, fillRange)
		}
	}

	if idx.LookupTableVars > 0 {
		nT := 1 << idx.LookupTableVars
		nbQ := idx.NbLookupQueries
		workers := par.Workers()
		if nbQ >= 2048 && workers > 1 {
			numShards := min(workers, nbQ/1024)
			hists := getMultHist(numShards * nT)
			defer putMultHist(hists)
			var errMu sync.Mutex
			var firstErr error
			var hasErr atomic.Bool
			shardSize := (nbQ + numShards - 1) / numShards
			par.Range(numShards, 1, func(s0, s1 int) {
				for s := s0; s < s1; s++ {
					qStart := s * shardSize
					qEnd := min(nbQ, qStart+shardSize)
					hist := hists[s*nT : (s+1)*nT]
					for i := qStart; i < qEnd; i++ {
						if hasErr.Load() {
							return
						}
						row := qOff + i
						keySrc, valSrc := idx.LookupSrc[i][0], idx.LookupSrc[i][1]
						keyCol, keyRow := int(keySrc>>30), int(keySrc&0x3fffffff)
						valCol, valRow := int(valSrc>>30), int(valSrc&0x3fffffff)
						keyFr := w[keyCol][keyRow]
						valFr := w[valCol][valRow]
						w[0][row] = keyFr
						w[1][row] = valFr
						if rotSlab != nil {
							rotSlab[4*row] = keyFr
							rotSlab[4*row+1] = valFr
						}
						tid := int(idx.queryTIDs[i])
						kb := keyFr.Bits()
						if (kb[1] | kb[2] | kb[3]) != 0 {
							errMu.Lock()
							if firstErr == nil {
								firstErr = errors.Errorf("hyperplonk: lookup query %d key %s is not a uint64", i, keyFr.String())
								hasErr.Store(true)
							}
							errMu.Unlock()

							return
						}
						key := kb[0]
						if key >= uint64(idx.tableLens[tid]) { //nolint:gosec // non-negative length
							errMu.Lock()
							if firstErr == nil {
								firstErr = errors.Errorf("hyperplonk: lookup query %d key %d out of range for table %d (len=%d)", i, key, tid, idx.tableLens[tid])
								hasErr.Store(true)
							}
							errMu.Unlock()

							return
						}
						entryIdx := idx.tableOffsets[tid] + int(key) //nolint:gosec // bounded by tableLens[tid]
						if !valFr.Equal(&idx.TableVal[entryIdx]) {
							errMu.Lock()
							if firstErr == nil {
								firstErr = errors.Errorf("hyperplonk: lookup query %d value mismatch for table %d key %d", i, tid, key)
								hasErr.Store(true)
							}
							errMu.Unlock()

							return
						}
						hist[entryIdx]++
					}
				}
			})
			if firstErr != nil {
				return [4][]fr.Element{}, firstErr
			}
			par.Range(nT, 1024, func(start, end int) {
				for j := start; j < end; j++ {
					var m uint64
					for s := range numShards {
						m += uint64(hists[s*nT+j])
					}
					mr := MultRow(idx.NumVars, idx.LookupTableVars, j)
					var v fr.Element
					if m < uint64(len(smallMontFr)) {
						v = smallMontFr[m]
					} else {
						v.SetUint64(m)
					}
					w[3][mr] = v
					if rotSlab != nil {
						rotSlab[4*mr+3] = v
					}
				}
			})
		} else {
			mult := getMultHist(nT)
			defer putMultHist(mult)
			for i := range nbQ {
				row := qOff + i
				keySrc, valSrc := idx.LookupSrc[i][0], idx.LookupSrc[i][1]
				keyCol, keyRow := int(keySrc>>30), int(keySrc&0x3fffffff)
				valCol, valRow := int(valSrc>>30), int(valSrc&0x3fffffff)
				keyFr := w[keyCol][keyRow]
				valFr := w[valCol][valRow]
				w[0][row] = keyFr
				w[1][row] = valFr
				if rotSlab != nil {
					rotSlab[4*row] = keyFr
					rotSlab[4*row+1] = valFr
				}
				tid := int(idx.queryTIDs[i])
				kb := keyFr.Bits()
				if (kb[1] | kb[2] | kb[3]) != 0 {
					return [4][]fr.Element{}, errors.Errorf("hyperplonk: lookup query %d key %s is not a uint64", i, keyFr.String())
				}
				key := kb[0]
				if key >= uint64(idx.tableLens[tid]) { //nolint:gosec // non-negative length
					return [4][]fr.Element{}, errors.Errorf("hyperplonk: lookup query %d key %d out of range for table %d (len=%d)", i, key, tid, idx.tableLens[tid])
				}
				entryIdx := idx.tableOffsets[tid] + int(key) //nolint:gosec // bounded by tableLens[tid]
				if !valFr.Equal(&idx.TableVal[entryIdx]) {
					return [4][]fr.Element{}, errors.Errorf("hyperplonk: lookup query %d value mismatch for table %d key %d", i, tid, key)
				}
				mult[entryIdx]++
			}
			for j := range mult {
				mr := MultRow(idx.NumVars, idx.LookupTableVars, j)
				m := uint64(mult[j])
				var v fr.Element
				if m < uint64(len(smallMontFr)) {
					v = smallMontFr[m]
				} else {
					v.SetUint64(m)
				}
				w[3][mr] = v
				if rotSlab != nil {
					rotSlab[4*mr+3] = v
				}
			}
		}
	}

	return w, nil
}

var smallMontFr [256]fr.Element

func init() {
	for i := range smallMontFr {
		smallMontFr[i].SetUint64(uint64(i))
	}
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
	if len(idx.Qcp) > 0 {
		h.Write([]byte("gnark/hyperplonk/bn254/index/bsb22/v1"))
		var u64 [8]byte
		binary.BigEndian.PutUint64(u64[:], uint64(len(idx.Qcp)))
		h.Write(u64[:])
		for _, ci := range idx.CommitmentIndexes {
			binary.BigEndian.PutUint64(u64[:], uint64(ci)) //nolint:gosec // non-negative and bounded by circuit size
			h.Write(u64[:])
		}
		for _, t := range idx.Qcp {
			for i := range t {
				b := t[i].Bytes()
				h.Write(b[:])
			}
		}
	}
	if idx.LookupTableVars > 0 {
		h.Write([]byte("gnark/hyperplonk/bn254/index/logup/v1"))
		var u64 [8]byte
		binary.BigEndian.PutUint64(u64[:], uint64(idx.LookupTableVars))
		h.Write(u64[:])
		binary.BigEndian.PutUint64(u64[:], uint64(idx.Used)) //nolint:gosec // non-negative and bounded by circuit size
		h.Write(u64[:])
		binary.BigEndian.PutUint64(u64[:], uint64(idx.NbLookupQueries)) //nolint:gosec // non-negative and bounded by circuit size
		h.Write(u64[:])
		for _, src := range idx.LookupSrc {
			binary.BigEndian.PutUint32(u64[:4], src[0])
			binary.BigEndian.PutUint32(u64[4:], src[1])
			h.Write(u64[:])
		}
		for _, t := range []polynomial.MultiLin{idx.QLuSel, idx.QLuTID, idx.TableID, idx.TableKey, idx.TableVal} {
			for i := range t {
				b := t[i].Bytes()
				h.Write(b[:])
			}
		}
		if idx.LookupQueryVars > 0 && idx.LookupQueryVars < idx.NumVars {
			h.Write([]byte("gnark/hyperplonk/bn254/index/logup-qvars/v1"))
			binary.BigEndian.PutUint64(u64[:], uint64(idx.LookupQueryVars))
			h.Write(u64[:])
		}
	}
	if idx.PairedGate {
		h.Write([]byte("gnark/hyperplonk/bn254/index/paired/v1"))
		for _, t := range []polynomial.MultiLin{idx.QLA, idx.QRB, idx.QOC, idx.QD} {
			for i := range t {
				b := t[i].Bytes()
				h.Write(b[:])
			}
		}
	}
	var d [sha256.Size]byte
	h.Sum(d[:0])

	return d
}

// eqAtIndex returns eq(idx, r), where eq(idx, r) is the product over the bits
// of idx (first variable = top bit) of r_k or 1 − r_k.
func eqAtIndex(idx int, r []fr.Element) fr.Element {
	var term, one, f fr.Element
	one.SetOne()
	term.SetOne()
	mu := len(r)
	for k := range mu {
		if (idx>>(mu-1-k))&1 == 1 {
			term.Mul(&term, &r[k])
		} else {
			f.Sub(&one, &r[k])
			term.Mul(&term, &f)
		}
	}

	return term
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

// publicInputAtExt returns PI_ext(r) = PI(r) + Σ_d chal[d] · eq(nbPublic + commIndexes[d], r).
func publicInputAtExt(public []fr.Element, nbPublic int, commIndexes []int, chals []fr.Element, r []fr.Element) fr.Element {
	res := publicInputAt(public, r)
	var term fr.Element
	for d, ci := range commIndexes {
		eq := eqAtIndex(nbPublic+ci, r)
		term.Mul(&chals[d], &eq)
		res.Add(&res, &term)
	}

	return res
}
