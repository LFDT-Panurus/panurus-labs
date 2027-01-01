// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package inner

import (
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// PublicEvalClaim defers verification of the public-part evaluation V_0(r_j, r_y_public) == Claimed
// to run natively outside C_0^out (ePrint 2026/3591 §4.2 C1).
type PublicEvalClaim struct {
	RJ       []SymElem
	RYPublic []SymElem
	Claimed  SymElem
}

// CheckNative verifies the deferred PublicEvalClaim natively using 8x256 byte-lookup tables,
// matching crates/verifier/src/reduction.rs::PublicEvalClaim::check_native.
func (c *PublicEvalClaim) CheckNative(ch Channel, publicWords []uint64) error {
	rJ := make([]field.B128, len(c.RJ))
	for i, e := range c.RJ {
		v, err := ch.PublicValue(e)
		if err != nil {
			return err
		}
		rJ[i] = v
	}
	rY := make([]field.B128, len(c.RYPublic))
	for i, e := range c.RYPublic {
		v, err := ch.PublicValue(e)
		if err != nil {
			return err
		}
		rY[i] = v
	}
	claimed, err := ch.PublicValue(c.Claimed)
	if err != nil {
		return err
	}

	rJTensor := fri.EqIndPartialEval(rJ) // len 64
	rYTensor := fri.EqIndPartialEval(rY)
	if len(publicWords) > len(rYTensor) {
		return errors.Errorf("binius64/inner: publicWords len %d exceeds rYTensor len %d", len(publicWords), len(rYTensor))
	}

	// Build 8 x 256 byte lookup tables T_k[c] = sum_{t=0..8} bit_t(c) * rJTensor[8*k+t].
	var tables [8][256]field.B128
	for k := range 8 {
		tables[k][0] = field.Zero
		for bit := range 8 {
			stride := 1 << uint(bit)
			w := rJTensor[8*k+bit]
			for j := range stride {
				tables[k][j+stride] = tables[k][j].Add(w)
			}
		}
	}

	acc := field.Zero
	for i, word := range publicWords {
		if word == 0 {
			continue
		}
		wordEval := tables[0][byte(word)].
			Add(tables[1][byte(word>>8)]).
			Add(tables[2][byte(word>>16)]).
			Add(tables[3][byte(word>>24)]).
			Add(tables[4][byte(word>>32)]).
			Add(tables[5][byte(word>>40)]).
			Add(tables[6][byte(word>>48)]).
			Add(tables[7][byte(word>>56)])
		acc = acc.Add(rYTensor[i].Mul(wordEval))
	}
	if acc != claimed {
		return errors.New("binius64/inner: native public-part evaluation V_0 mismatch")
	}
	return nil
}

// WiringInfo holds the sparse GF(2) indicator vectors for the shift reduction wiring MLE,
// matching crates/verifier/src/protocols/shift/wiring.rs.
type WiringInfo struct {
	PublicIndices   []uint64 // sorted unique indices (repeated terms cancelled mod 2)
	HiddenIndices   []uint64
	LogPublicWords  int
	LogSegmentWords int
	LogConstraintPt int
}

func shiftIndex(s cs.Shift) uint64 {
	return uint64(s.Variant)*64 + uint64(s.Amount)
}

func cancelMod2(indices []uint64) []uint64 {
	if len(indices) == 0 {
		return nil
	}
	slices.Sort(indices)
	out := indices[:0]
	for i := 0; i < len(indices); {
		j := i + 1
		for j < len(indices) && indices[j] == indices[i] {
			j++
		}
		if (j-i)&1 == 1 {
			out = append(out, indices[i])
		}
		i = j
	}
	return out
}

// BuildWiringInfo constructs WiringInfo for an IMUL=0, BMUL=0 ConstraintSystem (InoutSegment::Public).
func BuildWiringInfo(sys *cs.ConstraintSystem) *WiringInfo {
	logPub := sys.LogPublicWords()
	logSeg := sys.LogSegmentWords()
	logC := sys.LogAndConstraints()
	if z := sys.LogZeroConstraints(); z > logC {
		logC = z
	}
	const logTermBits = 4 + 9 + 9 // 22: column(4) | inner(9) | outer(9)

	var pubIdx, hidIdx []uint64
	addOp := func(col uint64, cIdx uint64, op cs.Operand) {
		for _, term := range op {
			termBits := col | (shiftIndex(term.Inner) << 4) | (shiftIndex(term.Outer) << 13)
			seg := term.ValueIndex.Segment()
			idx := uint64(term.ValueIndex.Index())
			if seg == cs.SegmentConstant || seg == cs.SegmentInOut {
				wordIdx := idx
				if seg == cs.SegmentInOut {
					wordIdx += uint64(len(sys.Constants))
				}
				addr := termBits | (wordIdx << logTermBits) | (cIdx << uint(logTermBits+logPub))
				pubIdx = append(pubIdx, addr)
			} else if seg == cs.SegmentPrivate {
				addr := termBits | (idx << logTermBits) | (cIdx << uint(logTermBits+logSeg))
				hidIdx = append(hidIdx, addr)
			}
		}
	}

	for i, z := range sys.ZeroConstraints {
		addOp(0, uint64(i), z.Val)
	}
	for i, a := range sys.AndConstraints {
		addOp(1, uint64(i), a.A)
		addOp(2, uint64(i), a.B)
		addOp(3, uint64(i), a.C)
	}

	return &WiringInfo{
		PublicIndices:   cancelMod2(pubIdx),
		HiddenIndices:   cancelMod2(hidIdx),
		LogPublicWords:  logPub,
		LogSegmentWords: logSeg,
		LogConstraintPt: logC,
	}
}

// evalSparseEq evaluates sum_{idx in indices} eq(point, idx) using a 3-way factored split-table
// (low / mid / high) so each unique (hi, mid) group performs only 1 B128 multiply instead of
// O(nVars) per-bit multiplies.
func evalSparseEq(indices []uint64, point []field.B128) field.B128 {
	if len(indices) == 0 {
		return field.Zero
	}
	nVars := len(point)
	if nVars == 0 {
		return field.One
	}
	if nVars <= 16 {
		tbl := fri.EqIndPartialEval(point)
		var acc field.B128
		for _, idx := range indices {
			acc = acc.Add(tbl[idx])
		}
		return acc
	}
	if nVars <= 32 {
		lowBits := nVars / 2
		lowTable := fri.EqIndPartialEval(point[:lowBits])
		hiTable := fri.EqIndPartialEval(point[lowBits:])
		lowMask := (uint64(1) << uint(lowBits)) - 1
		var acc field.B128
		for i := 0; i < len(indices); {
			hi := indices[i] >> uint(lowBits)
			var sub field.B128
			for i < len(indices) && (indices[i]>>uint(lowBits)) == hi {
				sub = sub.Add(lowTable[indices[i]&lowMask])
				i++
			}
			if !sub.IsZero() {
				acc = acc.Add(sub.Mul(hiTable[hi]))
			}
		}
		return acc
	}

	// 3-way split for nVars in 33..48 (typical Binius64+1 ActionCircuit is 44..46 vars):
	// Split evenly: b0 = nVars/3, b1 = (nVars - b0)/2, b2 = nVars - b0 - b1 (each <= 16 bits).
	b0 := nVars / 3
	b1 := (nVars - b0) / 2
	t0 := fri.EqIndPartialEval(point[:b0])
	t1 := fri.EqIndPartialEval(point[b0 : b0+b1])
	t2 := fri.EqIndPartialEval(point[b0+b1:])
	m0 := (uint64(1) << uint(b0)) - 1
	m1 := (uint64(1) << uint(b1)) - 1
	shift1 := uint(b0)
	shift2 := uint(b0 + b1)

	var acc field.B128
	for i := 0; i < len(indices); {
		k2 := indices[i] >> shift2
		var acc1 field.B128
		for i < len(indices) && (indices[i]>>shift2) == k2 {
			k1 := (indices[i] >> shift1) & m1
			prefix := indices[i] >> shift1
			var acc0 field.B128
			for i < len(indices) && (indices[i]>>shift1) == prefix {
				acc0 = acc0.Add(t0[indices[i]&m0])
				i++
			}
			if !acc0.IsZero() {
				acc1 = acc1.Add(acc0.Mul(t1[k1]))
			}
		}
		if !acc1.IsZero() {
			acc = acc.Add(acc1.Mul(t2[k2]))
		}
	}
	return acc
}

// WiringEvalClaim defers verification of the shift wiring MLE to run natively outside C_0^out.
type WiringEvalClaim struct {
	Wiring       *WiringInfo
	RSegment     SymElem
	OpBatchChals []SymElem
	RSInner      []SymElem
	RVInner      []SymElem
	RSOuter      []SymElem
	RVOuter      []SymElem
	RY           []SymElem
	RX           []SymElem
	Claimed      SymElem
}

// CheckNative verifies the deferred WiringEvalClaim natively, matching
// crates/verifier/src/protocols/shift/wiring.rs.
func (c *WiringEvalClaim) CheckNative(ch Channel) error {
	resolve := func(xs []SymElem) ([]field.B128, error) {
		out := make([]field.B128, len(xs))
		for i, x := range xs {
			v, err := ch.PublicValue(x)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	}
	rSeg, err := ch.PublicValue(c.RSegment)
	if err != nil {
		return err
	}
	opBatch, err := resolve(c.OpBatchChals)
	if err != nil {
		return err
	}
	rSI, err := resolve(c.RSInner)
	if err != nil {
		return err
	}
	rVI, err := resolve(c.RVInner)
	if err != nil {
		return err
	}
	rSO, err := resolve(c.RSOuter)
	if err != nil {
		return err
	}
	rVO, err := resolve(c.RVOuter)
	if err != nil {
		return err
	}
	rY, err := resolve(c.RY)
	if err != nil {
		return err
	}
	rX, err := resolve(c.RX)
	if err != nil {
		return err
	}
	claimed, err := ch.PublicValue(c.Claimed)
	if err != nil {
		return err
	}

	// Point layout low-to-high: opBatch(4) | rSInner(6) | rVInner(3) | rSOuter(6) | rVOuter(3) | rY | rX.
	termPt := make([]field.B128, 0, 22)
	termPt = append(termPt, opBatch...)
	termPt = append(termPt, rSI...)
	termPt = append(termPt, rVI...)
	termPt = append(termPt, rSO...)
	termPt = append(termPt, rVO...)

	pubPt := make([]field.B128, 0, 22+c.Wiring.LogPublicWords+len(rX))
	pubPt = append(pubPt, termPt...)
	pubPt = append(pubPt, rY[:c.Wiring.LogPublicWords]...)
	pubPt = append(pubPt, rX...)

	hidPt := make([]field.B128, 0, 22+len(rY)+len(rX))
	hidPt = append(hidPt, termPt...)
	hidPt = append(hidPt, rY...)
	hidPt = append(hidPt, rX...)

	pubVal := evalSparseEq(c.Wiring.PublicIndices, pubPt)
	for _, y := range rY[c.Wiring.LogPublicWords:] {
		pubVal = pubVal.Mul(field.One.Add(y))
	}
	hidVal := evalSparseEq(c.Wiring.HiddenIndices, hidPt)

	// extrapolate_line(pubVal, hidVal, rSeg) = pubVal + rSeg*(hidVal + pubVal).
	got := pubVal.Add(rSeg.Mul(hidVal.Add(pubVal)))
	if got != claimed {
		return errors.New("binius64/inner: native shift wiring MLE evaluation mismatch")
	}
	return nil
}
