// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package inner

import (
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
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
		wordEval := tables[0][word&0xff].
			Add(tables[1][(word>>8)&0xff]).
			Add(tables[2][(word>>16)&0xff]).
			Add(tables[3][(word>>24)&0xff]).
			Add(tables[4][(word>>32)&0xff]).
			Add(tables[5][(word>>40)&0xff]).
			Add(tables[6][(word>>48)&0xff]).
			Add(tables[7][word>>56])
		acc = acc.Add(rYTensor[i].Mul(wordEval))
	}
	if acc != claimed {
		return errors.New("binius64/inner: native public-part evaluation V_0 mismatch")
	}

	return nil
}

// wiringXRun represents a contiguous run of y-indices sharing one (termID, x).
type wiringXRun struct {
	x    uint32
	yEnd uint32
}

// wiringTermSection represents a contiguous run of (x, y-run) entries sharing one termID.
type wiringTermSection struct {
	termID uint32
	xEnd   uint32
}

// wiringPlan is an immutable Setup-time grouped representation of sparse wiring indices
// sorted by (termID, x, y), enabling 4-wide AVX-512 VPCLMULQDQ batching in both
// evalWiringPlan (verifier) and accumulateWiringPlanHY (prover).
type wiringPlan struct {
	terms []wiringTermSection
	xRuns []wiringXRun
	ys    []uint32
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

	// Shift sparsity metadata (from all raw constraint terms, before mod-2 cancellation).
	AllOuterZero bool
	ActiveInMask [8]uint64
	ActiveInKeys []uint16
	InKeyToDense [512]int16 // -1 if inactive, else index into ActiveInKeys
}

func buildWiringPlan(indices []uint64, logY int, termToID map[uint32]uint32) wiringPlan {
	if len(indices) == 0 {
		return wiringPlan{}
	}
	type triple struct {
		termID uint32
		x      uint32
		y      uint32
	}
	shiftX := uint(22 + logY)
	yMask := (uint64(1) << uint(logY)) - 1
	triples := make([]triple, len(indices))
	for i, idx := range indices {
		termBits := uint32(idx & ((1 << 22) - 1))
		triples[i] = triple{
			termID: termToID[termBits],
			x:      uint32(idx >> shiftX),       //nolint:gosec // fits in uint32 (logX <= 32)
			y:      uint32((idx >> 22) & yMask), //nolint:gosec // fits in uint32 (logY <= 32)
		}
	}
	slices.SortFunc(triples, func(a, b triple) int {
		if a.termID != b.termID {
			if a.termID < b.termID {
				return -1
			}

			return 1
		}
		if a.x != b.x {
			if a.x < b.x {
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
	var xRuns []wiringXRun
	var terms []wiringTermSection
	for i := 0; i < len(triples); {
		tid := triples[i].termID
		for i < len(triples) && triples[i].termID == tid {
			x := triples[i].x
			for i < len(triples) && triples[i].termID == tid && triples[i].x == x {
				ys = append(ys, triples[i].y)
				i++
			}
			xRuns = append(xRuns, wiringXRun{x: x, yEnd: uint32(len(ys))}) //nolint:gosec // bounded by circuit wiring entries
		}
		terms = append(terms, wiringTermSection{termID: tid, xEnd: uint32(len(xRuns))}) //nolint:gosec // bounded by circuit wiring entries
	}

	return wiringPlan{terms: terms, xRuns: xRuns, ys: ys}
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
	allOuterZero := true
	var activeInMask [8]uint64
	addOp := func(col uint64, cIdx uint64, op cs.Operand) {
		for _, term := range op {
			inIdx := shiftIndex(term.Inner)
			outIdx := shiftIndex(term.Outer)
			if outIdx != 0 {
				allOuterZero = false
			}
			activeInMask[inIdx>>6] |= uint64(1) << (inIdx & 63)
			termBits := col | (inIdx << 4) | (outIdx << 13)
			seg := term.ValueIndex.Segment()
			idx := uint64(term.ValueIndex.Index())
			switch seg {
			case cs.SegmentConstant, cs.SegmentInOut:
				wordIdx := idx
				if seg == cs.SegmentInOut {
					wordIdx += uint64(len(sys.Constants))
				}
				addr := termBits | (wordIdx << logTermBits) | (cIdx << uint(logTermBits+logPub))
				pubIdx = append(pubIdx, addr)
			case cs.SegmentPrivate:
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

	var inKeyToDense [512]int16
	for i := range inKeyToDense {
		inKeyToDense[i] = -1
	}
	var activeInKeys []uint16
	for k := range 512 {
		if (activeInMask[k>>6]>>uint(k&63))&1 != 0 {
			inKeyToDense[k] = int16(len(activeInKeys)) //nolint:gosec // at most 512 keys
			activeInKeys = append(activeInKeys, uint16(k))
		}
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
		AllOuterZero:    allOuterZero,
		ActiveInMask:    activeInMask,
		ActiveInKeys:    activeInKeys,
		InKeyToDense:    inKeyToDense,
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

// accumulateWiringPlanHY computes dst[y] ^= sum_{(termID, x) touching y} rXTensor[x] * tTerm[termID]
// using 4-wide AVX-512 VPCLMULQDQ batch multiplication per unique termID.
func accumulateWiringPlanHY(dst []field.B128, plan *wiringPlan, tTerm, rXTensor []field.B128) {
	const chunk = 64
	var rxBuf, wBuf [chunk]field.B128
	xStart := uint32(0)
	yStart := uint32(0)
	for _, ts := range plan.terms {
		tt := tTerm[ts.termID]
		for xIdx := xStart; xIdx < ts.xEnd; {
			n := min(int(ts.xEnd-xIdx), chunk)
			for j := range n {
				rxBuf[j] = rXTensor[plan.xRuns[xIdx+uint32(j)].x]
				wBuf[j] = field.Zero
			}
			field.MulAddSliceScalar(wBuf[:n], rxBuf[:n], tt)
			for j := range n {
				w := wBuf[j]
				yEnd := plan.xRuns[xIdx+uint32(j)].yEnd
				for yIdx := yStart; yIdx < yEnd; yIdx++ {
					y := plan.ys[yIdx]
					dst[y] = dst[y].Add(w)
				}
				yStart = yEnd
			}
			xIdx += uint32(n) //nolint:gosec // n in [1, chunk=64]
		}
		xStart = ts.xEnd
	}
}

// evalWiringPlan evaluates sum_{termID, x, y} tTerm[termID] * tRX[x] * tRY[y] using the
// Setup-time pre-grouped (termID, x, y) plan and 4-wide AVX-512 VPCLMULQDQ field.InnerProd.
func evalWiringPlan(plan *wiringPlan, tTerm, tRY, tRX []field.B128) field.B128 {
	const chunk = 64
	var bufY, bufX [chunk]field.B128
	var acc field.B128
	xStart := uint32(0)
	yStart := uint32(0)
	for _, ts := range plan.terms {
		var accTerm field.B128
		n := 0
		for xIdx := xStart; xIdx < ts.xEnd; xIdx++ {
			xr := plan.xRuns[xIdx]
			var accY field.B128
			for yIdx := yStart; yIdx < xr.yEnd; yIdx++ {
				accY = accY.Add(tRY[plan.ys[yIdx]])
			}
			yStart = xr.yEnd
			if !accY.IsZero() {
				bufY[n] = accY
				bufX[n] = tRX[xr.x]
				n++
				if n == chunk {
					accTerm = accTerm.Add(field.InnerProd(bufY[:], bufX[:]))
					n = 0
				}
			}
		}
		if n > 0 {
			accTerm = accTerm.Add(field.InnerProd(bufY[:n], bufX[:n]))
		}
		if !accTerm.IsZero() {
			acc = acc.Add(accTerm.Mul(tTerm[ts.termID]))
		}
		xStart = ts.xEnd
	}

	return acc
}
