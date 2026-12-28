/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package piop implements the Goldilocks F_{p^4} HyperPlonk Polynomial IOP:
// base-field witness & preprocessed selector tables with F_{p^4} challenges,
// degree-3 gate zerocheck, grand-product GKR wiring check, optional sub-domain
// Native LogUp-GKR lookup check, and 4x-scaled CBIP HVZK masking.
package piop

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/bits"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/scs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
)

// MaxLogSize bounds the circuit size to 2^22 rows.
const MaxLogSize = 22

// ErrTooLarge is returned when a circuit exceeds MaxLogSize.
var ErrTooLarge = errors.New("goldilocks/piop: circuit too large")

// ErrPublicInputs is returned when public inputs have the wrong length.
var ErrPublicInputs = errors.New("goldilocks/piop: invalid public inputs")

// Index holds the preprocessed Goldilocks selector, permutation, and optional
// Native LogUp-GKR lookup tables for a 2^NumVars-row circuit.
type Index struct {
	NumVars  int // μ: 2^μ rows
	NbPublic int
	Used     int // NbPublic + len(spr.Constraints)

	QL, QR, QM, QO, QC []fr.Element // each length 2^μ
	Sigma              []fr.Element // length 4*2^μ (column-major: col*n + row)

	// Optional M2+M3 PairedGate selectors (nil when PairedGate == false).
	PairedGate        bool
	QLA, QRB, QOC, QD []fr.Element
	SynthOps          []SynthLinearOp
	TotalWires        int

	// Optional Native LogUp-GKR sub-domain parameters (0 when unused).
	LookupQueryVars int // k_Q: 2^{k_Q} query sub-domain at rows [n-nQ, n)
	LookupTableVars int // k_T: 2^{k_T} table sub-domain; Mult at col 3 rows [n-nT, n)
	LookupSpec      *nativelookup.Spec

	// Preprocessed lookup base-field polynomials (nil when LookupTableVars == 0;
	// each length 2^μ with active entries in [0, 2^{k_Q}) or [0, 2^{k_T})).
	QTbl, QActive    []fr.Element
	LTbl, LKey, LVal []fr.Element

	// tableOffset[tableID-1] = starting index of tableID in [0, 2^{k_T}).
	tableOffset []int

	// Wire slot map: SlotVar[col*n + row] = variable ID in SparseR1CS, or -1 if unused.
	SlotVar []int32

	Digest [sha256.Size]byte
}

// HasLookups reports whether idx includes Native LogUp-GKR lookup tables.
func (idx *Index) HasLookups() bool {
	return idx != nil && idx.LookupTableVars > 0
}

// NewIndex preprocesses spr into a 2^μ-row HyperPlonk Index without lookups.
func NewIndex(spr *scs.SparseR1CS, minRows int) (*Index, error) {
	return NewIndexWithLookup(spr, nil, minRows)
}

// NewIndexWithLookup preprocesses spr (and optional Native LogUp-GKR spec)
// into a 2^μ-row HyperPlonk Index with at least minRows rows and full
// 4x-scaled HVZK random-row margin.
func NewIndexWithLookup(spr *scs.SparseR1CS, spec *nativelookup.Spec, minRows int) (*Index, error) {
	return NewIndexWithLookupAndBlinding(spr, spec, minRows, 0)
}

// NewIndexWithLookupAndBlinding preprocesses spr (and optional Native LogUp-GKR
// spec) into a 2^μ-row HyperPlonk Index reserving at least minCol3Blinding
// contiguous uniform random column-3 rows for Round-0 WHIR leaf blinding.
func NewIndexWithLookupAndBlinding(spr *scs.SparseR1CS, spec *nativelookup.Spec, minRows, minCol3Blinding int) (*Index, error) {
	if spr == nil {
		return nil, errors.New("goldilocks/piop: nil SparseR1CS")
	}
	nbPub := spr.NbPublic
	used := nbPub + len(spr.Constraints)

	var kQ, kT, nQ, nT int
	hasLookups := spec != nil && len(spec.Queries) > 0
	colRandRows := whir.MinRandomRows
	if hasLookups {
		if err := spec.Validate(); err != nil {
			return nil, errors.Wrap(err, "goldilocks/piop: invalid native lookup spec")
		}
		colRandRows = whir.MinLookupRandomRows
		// Reserve at least MinLookupRandomRows padding slots at the top of the query
		// sub-domain so HVZK randomization of [n-MinLookupRandomRows, n) never touches
		// any active lookup query.
		needQ := len(spec.Queries) + colRandRows
		kQ = max(1, bits.Len(uint(needQ-1)))
		nQ = 1 << kQ
		numT := spec.TotalTableEntries()
		kT = max(1, bits.Len(uint(numT-1)))
		nT = 1 << kT
	}

	col3Blinding := max(colRandRows, minCol3Blinding)
	need := max(used+colRandRows+nQ, max(minRows, 8))
	mu := bits.Len(uint(need - 1))
	for {
		if mu > MaxLogSize {
			return nil, ErrTooLarge
		}
		n := 1 << mu
		if !hasLookups {
			if n >= whir.PadSize(mu)+col3Blinding {
				break
			}
		} else {
			padCoords := whir.PadSizeWithLookups(mu, kT, kQ)
			if kQ <= mu && kT < mu &&
				used+colRandRows+nQ <= n &&
				padCoords+col3Blinding+nT <= n {
				break
			}
		}
		mu++
	}
	// When Native Lookups are active, attempt M2+M3 PairedGate packing into a
	// strictly smaller power-of-two domain tryMu < mu (halving or quartering
	// the entire RS/Merkle/PIOP domain with zero security reduction).
	if hasLookups {
		minPackedMu := max(kT+1, max(bits.Len(uint(max(minRows, 8)-1)), 4))
		for tryMu := minPackedMu; tryMu < mu; tryMu++ {
			packed, ok, err := tryPackPairedIndex(spr, spec, tryMu, kT, minCol3Blinding)
			if err != nil {
				return nil, err
			}
			if ok {
				return packed, nil
			}
		}
	}
	n := 1 << mu

	ql := make([]fr.Element, n)
	qr := make([]fr.Element, n)
	qm := make([]fr.Element, n)
	qo := make([]fr.Element, n)
	qc := make([]fr.Element, n)
	slotVar := make([]int32, 4*n)
	for i := range slotVar {
		slotVar[i] = -1
	}

	var one fr.Element
	one.SetOne()

	// Rows [0, nbPub): public input identity gates: 1*w_a - public[i] == 0.
	for i := range nbPub {
		ql[i] = one
		slotVar[i] = int32(i)
	}

	// Rows [nbPub, used): SparseR1C gates.
	for i := range spr.Constraints {
		row := nbPub + i
		g := &spr.Constraints[i]
		ql[row] = g.QL
		qr[row] = g.QR
		qm[row] = g.QM
		qo[row] = g.QO
		qc[row] = g.QC
		if g.XA >= 0 {
			slotVar[row] = int32(g.XA) //nolint:gosec // bounded
		}
		if g.XB >= 0 {
			slotVar[n+row] = int32(g.XB) //nolint:gosec // bounded
		}
		if g.XC >= 0 {
			slotVar[2*n+row] = int32(g.XC) //nolint:gosec // bounded
		}
	}

	var (
		qTbl, qActive    []fr.Element
		lTbl, lKey, lVal []fr.Element
		tableOffset      []int
	)
	if hasLookups {
		qTbl = make([]fr.Element, n)
		qActive = make([]fr.Element, n)
		lTbl = make([]fr.Element, n)
		lKey = make([]fr.Element, n)
		lVal = make([]fr.Element, n)

		// Place active lookup queries in rows [n-nQ, n-nQ+len(Queries)) with
		// KeyVID in col 0 (a) and ValVID in col 1 (b); gate selectors stay 0.
		qStart := n - nQ
		for i, q := range spec.Queries {
			row := qStart + i
			slotVar[row] = int32(q.KeyVID)   //nolint:gosec // bounded
			slotVar[n+row] = int32(q.ValVID) //nolint:gosec // bounded
			qTbl[i].SetUint64(uint64(q.TableID))
			qActive[i] = one
		}

		// Populate static table entries in [0, numT).
		tableOffset = make([]int, len(spec.Tables))
		pos := 0
		for tIdx, tbl := range spec.Tables {
			tableOffset[tIdx] = pos
			for k, v := range tbl.Entries {
				lTbl[pos].SetUint64(uint64(tbl.ID))
				lKey[pos].SetUint64(uint64(k))
				lVal[pos].SetUint64(v)
				pos++
			}
		}
	}

	// Build copy-constraint permutation Sigma over 4*n positions (column-major).
	sigma := make([]fr.Element, 4*n)
	for i := range 4 * n {
		sigma[i].SetUint64(uint64(i))
	}
	nbWires := spr.NbWires()
	firstPos := make([]int, nbWires)
	prevPos := make([]int, nbWires)
	for i := range firstPos {
		firstPos[i] = -1
		prevPos[i] = -1
	}
	for pos := range 3 * n {
		vid := int(slotVar[pos])
		if vid < 0 {
			continue
		}
		if firstPos[vid] < 0 {
			firstPos[vid] = pos
			prevPos[vid] = pos
		} else {
			sigma[prevPos[vid]].SetUint64(uint64(pos))
			prevPos[vid] = pos
		}
	}
	for vid := range nbWires {
		if firstPos[vid] >= 0 {
			sigma[prevPos[vid]].SetUint64(uint64(firstPos[vid]))
		}
	}

	idx := &Index{
		NumVars:         mu,
		NbPublic:        nbPub,
		Used:            used,
		QL:              ql,
		QR:              qr,
		QM:              qm,
		QO:              qo,
		QC:              qc,
		Sigma:           sigma,
		LookupQueryVars: kQ,
		LookupTableVars: kT,
		LookupSpec:      spec,
		QTbl:            qTbl,
		QActive:         qActive,
		LTbl:            lTbl,
		LKey:            lKey,
		LVal:            lVal,
		tableOffset:     tableOffset,
		SlotVar:         slotVar,
	}
	idx.Digest = idx.computeDigest()

	return idx, nil
}

func (idx *Index) computeDigest() [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("goldilocks-hyperplonk-index/v1"))
	var u64 [8]byte
	pairedInt := 0
	if idx.PairedGate {
		pairedInt = 1
	}
	for _, v := range []int{idx.NumVars, idx.NbPublic, idx.Used, idx.LookupQueryVars, idx.LookupTableVars, pairedInt} {
		binary.BigEndian.PutUint64(u64[:], uint64(v)) //nolint:gosec // non-negative
		h.Write(u64[:])
	}
	polys := [][]fr.Element{idx.QL, idx.QR, idx.QM, idx.QO, idx.QC, idx.Sigma}
	if idx.PairedGate {
		polys = append(polys, idx.QLA, idx.QRB, idx.QOC, idx.QD)
	}
	if idx.HasLookups() {
		polys = append(polys, idx.QTbl, idx.QActive, idx.LTbl, idx.LKey, idx.LVal)
	}
	for _, tbl := range polys {
		for i := range tbl {
			b := tbl[i].Bytes()
			h.Write(b[:])
		}
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))

	return out
}

// PadRowFor returns the column-3 row for base-field pad coordinate j.
// Under column-major LSB-first RS encoding (pos = col*n + row), contiguous
// pad rows [0, padSize) leave [padSize, n-nT) as a contiguous block of
// independent uniform high-degree coefficients X^{3n+e} that statistically
// blind all Round-0 WHIR coset leaf openings.
func PadRowFor(mu int, hasLookups bool, j int) int {
	_, _ = mu, hasLookups

	return j
}

// minColRandomRows returns the number of unwired HVZK random rows required at
// the end of columns a, b, c for the active PIOP mode:
//   - Plain: 4 (1 E4 opening = 4 F_p linear equations per column)
//   - Lookup: 12 (2 E4 openings of a, b = 8 F_p linear equations)
//   - PairedGate: 24 (3 E4 openings of a, b = 12 F_p linear equations)
func (idx *Index) minColRandomRows() int {
	if idx.PairedGate {
		return whir.MinPairedRandomRows
	}
	if idx.HasLookups() {
		return whir.MinLookupRandomRows
	}

	return whir.MinRandomRows
}

// WiresFromValues fills column-major wCol (len 4n: a||b||c||col3) from solved
// SparseR1CS wire values, randomizing the final minColRandomRows of columns
// a, b, c and all non-Mult, non-d-slot rows of column 3 for full HVZK.
// Returns the E4 CBIP pad slice extracted from column 3.
func (idx *Index) WiresFromValues(wCol, values []fr.Element) ([]e4.E4, error) {
	n := 1 << idx.NumVars
	if len(wCol) != 4*n {
		return nil, errors.New("goldilocks/piop: invalid wire buffer length")
	}
	allValues := values
	if len(idx.SynthOps) > 0 {
		full := make([]fr.Element, idx.TotalWires)
		defer clear(full)
		copy(full, values)
		var acc, prod fr.Element
		for i := range idx.SynthOps {
			op := &idx.SynthOps[i]
			acc.SetZero()
			for k, src := range op.Srcs {
				prod.Mul(&op.Coefs[k], &full[src])
				acc.Add(&acc, &prod)
			}
			full[op.Dst] = acc
		}
		allValues = full
	}
	clear(wCol)
	for pos := range 3 * n {
		vid := int(idx.SlotVar[pos])
		if vid >= 0 {
			wCol[pos] = allValues[vid]
		}
	}

	colRandRows := idx.minColRandomRows()
	// Draw all HVZK base-field randomness in a single CSPRNG read.
	nRand := 3*colRandRows + n
	raw := make([]byte, nRand*8)
	defer clear(raw)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, errors.Wrap(err, "goldilocks/piop: crypto/rand failed")
	}
	var fallback [8]byte
	defer clear(fallback[:])
	rPos := 0
	nextBase := func() (fr.Element, error) {
		u := binary.LittleEndian.Uint64(raw[rPos*8 : (rPos+1)*8])
		rPos++
		for u >= goldilocksModulus {
			if _, err := io.ReadFull(rand.Reader, fallback[:]); err != nil {
				return fr.Element{}, errors.Wrap(err, "goldilocks/piop: crypto/rand failed")
			}
			u = binary.LittleEndian.Uint64(fallback[:])
		}
		var e fr.Element
		e.SetUint64(u)

		return e, nil
	}

	// Randomize final colRandRows of columns 0, 1, 2 for HVZK.
	for col := range 3 {
		base := col * n
		for row := n - colRandRows; row < n; row++ {
			r, err := nextBase()
			if err != nil {
				return nil, err
			}
			wCol[base+row] = r
		}
	}

	// Fill column 3 with uniform random base-field elements for CBIP pad + blinding.
	col3 := wCol[3*n : 4*n]
	for row := range n {
		r, err := nextBase()
		if err != nil {
			return nil, err
		}
		col3[row] = r
	}
	// Populate any PairedGate col-3 (d) slots (strictly disjoint from pad,
	// HVZK blinding, and Mult by construction in tryPackPairedIndexWithKQ).
	if idx.PairedGate {
		for row := range n {
			if vid := int(idx.SlotVar[3*n+row]); vid >= 0 {
				col3[row] = allValues[vid]
			}
		}
	}

	// If Native LogUp-GKR lookups are enabled, populate Mult[0..nT-1] in col 3
	// at rows [n-nT, n).
	hasLookups := idx.HasLookups()
	if hasLookups {
		nT := 1 << idx.LookupTableVars
		mStart := n - nT
		counts := make([]uint64, nT)
		for _, q := range idx.LookupSpec.Queries {
			key := values[q.KeyVID].Uint64()
			tIdx := int(q.TableID - 1)
			tbl := &idx.LookupSpec.Tables[tIdx]
			if key >= uint64(len(tbl.Entries)) {
				return nil, errors.Errorf("goldilocks/piop: lookup key %d out of range for table %d (len %d)", key, q.TableID, len(tbl.Entries))
			}
			counts[idx.tableOffset[tIdx]+int(key)]++ //nolint:gosec // bounds checked above
		}
		for j := range nT {
			col3[mStart+j].SetUint64(counts[j])
		}
		clear(counts)
	}

	// Extract E4 CBIP pad messages from column 3.
	nbMsgs := whir.BasePadSize(idx.NumVars)
	if hasLookups {
		nbMsgs = whir.PadSizeWithLookups(idx.NumVars, idx.LookupTableVars, idx.LookupQueryVars) / e4.Degree
	}
	pad := make([]e4.E4, nbMsgs)
	for k := range nbMsgs {
		var coords [e4.Degree]fr.Element
		for c := range e4.Degree {
			coords[c] = col3[PadRowFor(idx.NumVars, hasLookups, 4*k+c)]
		}
		pad[k].SetCoords(coords)
	}

	return pad, nil
}

const goldilocksModulus uint64 = 0xffffffff00000001
