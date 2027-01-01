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

	// Semantic factored evaluation:
	// Point layout low-to-high: opBatch(4) | rSInner(6) | rVInner(3) | rSOuter(6) | rVOuter(3) | rY | rX.
	// Because col is always in {0,1,2,3} (bits 2..3 are 0), we factor into 4 small shared tables:
	//   tColInner (2048 entries: col(2b) | inner(9b), pre-scaled by (1+opBatch[2])*(1+opBatch[3]))
	//   tOuter    (512 entries: outer(9b))
	//   tRY       (2^len(rY) entries; tRY[0:2^LogPublicWords] already includes prod_{k>=LogPublicWords}(1+rY[k]))
	//   tRX       (2^len(rX) entries)
	// This reduces table compute & memory by ~21x vs. generic 3-way splits of 47-var tensors.
	colInnerPt := make([]field.B128, 0, 11)
	colInnerPt = append(colInnerPt, opBatch[0], opBatch[1])
	colInnerPt = append(colInnerPt, rSI...)
	colInnerPt = append(colInnerPt, rVI...)
	tColInner := fri.EqIndPartialEval(colInnerPt) // 2048 entries
	colHiScale := field.One.Add(opBatch[2]).Mul(field.One.Add(opBatch[3]))
	for i := range tColInner {
		tColInner[i] = tColInner[i].Mul(colHiScale)
	}

	outerPt := make([]field.B128, 0, 9)
	outerPt = append(outerPt, rSO...)
	outerPt = append(outerPt, rVO...)
	tOuter := fri.EqIndPartialEval(outerPt) // 512 entries

	tRY := fri.EqIndPartialEval(rY)
	tRX := fri.EqIndPartialEval(rX)

	pubVal := evalWiringFactored(c.Wiring.PublicIndices, c.Wiring.LogPublicWords, tColInner, tOuter, tRY, tRX)
	hidVal := evalWiringFactored(c.Wiring.HiddenIndices, c.Wiring.LogSegmentWords, tColInner, tOuter, tRY, tRX)

	// extrapolate_line(pubVal, hidVal, rSeg) = pubVal + rSeg*(hidVal + pubVal).
	got := pubVal.Add(rSeg.Mul(hidVal.Add(pubVal)))
	if got != claimed {
		return errors.New("binius64/inner: native shift wiring MLE evaluation mismatch")
	}
	return nil
}

// evalWiringFactored evaluates sum_{idx in indices} eq(point, idx) where indices are sorted
// ascending with bit layout: col(0..1) | 0(2..3) | inner(4..12) | outer(13..21) | y(22..22+logY-1) | x(22+logY..).
func evalWiringFactored(indices []uint64, logY int, tColInner, tOuter, tRY, tRX []field.B128) field.B128 {
	if len(indices) == 0 {
		return field.Zero
	}
	shiftX := uint(22 + logY)
	yMask := (uint64(1) << uint(logY)) - 1
	var acc field.B128
	for i := 0; i < len(indices); {
		x := indices[i] >> shiftX
		var accY field.B128
		for i < len(indices) && (indices[i]>>shiftX) == x {
			xy := indices[i] >> 22
			y := xy & yMask
			var accOut field.B128
			for i < len(indices) && (indices[i]>>22) == xy {
				xyOut := indices[i] >> 13
				outIdx := xyOut & 0x1FF
				var accCI field.B128
				for i < len(indices) && (indices[i]>>13) == xyOut {
					idx := indices[i]
					// col is bits 0..1 (bits 2..3 are 0), inner is bits 4..12 -> pack into 11-bit key.
					ciKey := (idx & 0x3) | ((idx >> 2) & 0x7FC)
					accCI = accCI.Add(tColInner[ciKey])
					i++
				}
				if !accCI.IsZero() {
					accOut = accOut.Add(accCI.Mul(tOuter[outIdx]))
				}
			}
			if !accOut.IsZero() {
				accY = accY.Add(accOut.Mul(tRY[y]))
			}
		}
		if !accY.IsZero() {
			acc = acc.Add(accY.Mul(tRX[x]))
		}
	}
	return acc
}
