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

// wiringTermGroup represents a contiguous run of y-indices sharing one (x, termID).
type wiringTermGroup struct {
	termID uint32
	yEnd   uint32
}

// wiringXGroup represents a contiguous run of (termID, y-run) groups sharing one constraint x.
type wiringXGroup struct {
	x      uint32
	grpEnd uint32
}

// wiringPlan is an immutable Setup-time grouped representation of sparse wiring indices
// sorted by (x, termID, y), minimizing B128 multiplications during verification.
type wiringPlan struct {
	xGroups []wiringXGroup
	groups  []wiringTermGroup
	ys      []uint32
}

// WiringInfo holds the sparse GF(2) indicator vectors for the shift reduction wiring MLE,
// matching crates/verifier/src/protocols/shift/wiring.rs.
type WiringInfo struct {
	PublicIndices   []uint64 // sorted unique indices (repeated terms cancelled mod 2)
	HiddenIndices   []uint64
	UniqueTerms     []uint32 // sorted unique 22-bit termBits (col | inner<<4 | outer<<13)
	publicPlan      wiringPlan
	hiddenPlan      wiringPlan
	LogPublicWords  int
	LogSegmentWords int
	LogConstraintPt int
}

func buildWiringPlan(indices []uint64, logY int, termToID map[uint32]uint32) wiringPlan {
	if len(indices) == 0 {
		return wiringPlan{}
	}
	type triple struct {
		x      uint32
		termID uint32
		y      uint32
	}
	shiftX := uint(22 + logY)
	yMask := (uint64(1) << uint(logY)) - 1
	triples := make([]triple, len(indices))
	for i, idx := range indices {
		termBits := uint32(idx & ((1 << 22) - 1))
		triples[i] = triple{
			x:      uint32(idx >> shiftX),
			termID: termToID[termBits],
			y:      uint32((idx >> 22) & yMask),
		}
	}
	slices.SortFunc(triples, func(a, b triple) int {
		if a.x != b.x {
			if a.x < b.x {
				return -1
			}
			return 1
		}
		if a.termID != b.termID {
			if a.termID < b.termID {
				return -1
			}
			return 1
		}
		if a.y < b.y {
			return -1
		}
		if a.y > b.y {
			return 1
		}
		return 0
	})

	ys := make([]uint32, 0, len(triples))
	var groups []wiringTermGroup
	var xGroups []wiringXGroup
	for i := 0; i < len(triples); {
		x := triples[i].x
		for i < len(triples) && triples[i].x == x {
			tid := triples[i].termID
			for i < len(triples) && triples[i].x == x && triples[i].termID == tid {
				ys = append(ys, triples[i].y)
				i++
			}
			groups = append(groups, wiringTermGroup{termID: tid, yEnd: uint32(len(ys))})
		}
		xGroups = append(xGroups, wiringXGroup{x: x, grpEnd: uint32(len(groups))})
	}
	return wiringPlan{xGroups: xGroups, groups: groups, ys: ys}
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

	pub := cancelMod2(pubIdx)
	hid := cancelMod2(hidIdx)

	// Collect all unique 22-bit termBits across public and hidden indices once at Setup time.
	termSet := make(map[uint32]struct{}, 128)
	for _, idx := range pub {
		termSet[uint32(idx&((1<<22)-1))] = struct{}{}
	}
	for _, idx := range hid {
		termSet[uint32(idx&((1<<22)-1))] = struct{}{}
	}
	uniqueTerms := make([]uint32, 0, len(termSet))
	for tb := range termSet {
		uniqueTerms = append(uniqueTerms, tb)
	}
	slices.Sort(uniqueTerms)
	termToID := make(map[uint32]uint32, len(uniqueTerms))
	for id, tb := range uniqueTerms {
		termToID[tb] = uint32(id)
	}

	return &WiringInfo{
		PublicIndices:   pub,
		HiddenIndices:   hid,
		UniqueTerms:     uniqueTerms,
		publicPlan:      buildWiringPlan(pub, logPub, termToID),
		hiddenPlan:      buildWiringPlan(hid, logSeg, termToID),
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
	tColInner := fri.EqIndPartialEvalPooled(colInnerPt) // 2048 entries
	defer field.PutB128Buf(tColInner)
	colHiScale := field.One.Add(opBatch[2]).Mul(field.One.Add(opBatch[3]))
	for i := range tColInner {
		tColInner[i] = tColInner[i].Mul(colHiScale)
	}

	outerPt := make([]field.B128, 0, 9)
	outerPt = append(outerPt, rSO...)
	outerPt = append(outerPt, rVO...)
	tOuter := fri.EqIndPartialEvalPooled(outerPt) // 512 entries
	defer field.PutB128Buf(tOuter)

	tRY := fri.EqIndPartialEvalPooled(rY)
	defer field.PutB128Buf(tRY)
	tRX := fri.EqIndPartialEvalPooled(rX)
	defer field.PutB128Buf(tRX)

	// Precompute tTerm[u] = tColInner[ci(u)] * tOuter[out(u)] for only the unique termBits
	// actually present in the constraint system (~50-150 entries vs. tens of thousands of terms).
	tTerm := make([]field.B128, len(c.Wiring.UniqueTerms))
	for u, tb := range c.Wiring.UniqueTerms {
		ciKey := (tb & 0x3) | ((tb >> 2) & 0x7FC)
		outIdx := (tb >> 13) & 0x1FF
		tTerm[u] = tColInner[ciKey].Mul(tOuter[outIdx])
	}

	pubVal := evalWiringPlan(&c.Wiring.publicPlan, tTerm, tRY, tRX)
	hidVal := evalWiringPlan(&c.Wiring.hiddenPlan, tTerm, tRY, tRX)

	// extrapolate_line(pubVal, hidVal, rSeg) = pubVal + rSeg*(hidVal + pubVal).
	got := pubVal.Add(rSeg.Mul(hidVal.Add(pubVal)))
	if got != claimed {
		return errors.New("binius64/inner: native shift wiring MLE evaluation mismatch")
	}
	return nil
}

// accumulateWiringPlanHY computes dst[y] ^= sum_{(x, termID) touching y} rXTensor[x] * tTerm[termID]
// using the Setup-time pre-grouped (x, termID, y) plan (1 mul per unique (x, termID)).
func accumulateWiringPlanHY(dst []field.B128, plan *wiringPlan, tTerm, rXTensor []field.B128) {
	gStart := uint32(0)
	yStart := uint32(0)
	for _, xg := range plan.xGroups {
		rx := rXTensor[xg.x]
		for g := gStart; g < xg.grpEnd; g++ {
			grp := plan.groups[g]
			w := rx.Mul(tTerm[grp.termID])
			for yIdx := yStart; yIdx < grp.yEnd; yIdx++ {
				y := plan.ys[yIdx]
				dst[y] = dst[y].Add(w)
			}
			yStart = grp.yEnd
		}
		gStart = xg.grpEnd
	}
}

// evalWiringPlan evaluates sum_{x, termID, y} tRX[x] * tTerm[termID] * tRY[y] using the
// Setup-time pre-grouped (x, termID, y) plan (1 mul per unique (x, termID), 1 mul per unique x).
func evalWiringPlan(plan *wiringPlan, tTerm, tRY, tRX []field.B128) field.B128 {
	var acc field.B128
	gStart := uint32(0)
	yStart := uint32(0)
	for _, xg := range plan.xGroups {
		var accX field.B128
		for g := gStart; g < xg.grpEnd; g++ {
			grp := plan.groups[g]
			var accY field.B128
			for yIdx := yStart; yIdx < grp.yEnd; yIdx++ {
				accY = accY.Add(tRY[plan.ys[yIdx]])
			}
			yStart = grp.yEnd
			if !accY.IsZero() {
				accX = accX.Add(accY.Mul(tTerm[grp.termID]))
			}
		}
		gStart = xg.grpEnd
		if !accX.IsZero() {
			acc = acc.Add(accX.Mul(tRX[xg.x]))
		}
	}
	return acc
}
