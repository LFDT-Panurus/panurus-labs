// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package spartan

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/basefold"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/inner"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/ntt"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// MaxProofBytes caps untrusted proof payloads before verification.
const MaxProofBytes = 2 << 20 // 2 MiB

type segRow struct {
	cIdx uint32
	aEnd uint32
	bEnd uint32
	cEnd uint32
}

// segCSR stores the active outer MulConstraints for a single WitnessSegment in compact CSR form.
type segCSR struct {
	rows []segRow
	idxs []uint32
}

func buildSegCSR(seg WitnessSegment, muls []MulConstraint) segCSR {
	var rows []segRow
	var idxs []uint32
	for i, mc := range muls {
		start := uint32(len(idxs)) //nolint:gosec // bounded by circuit wiring entries
		for _, wi := range mc.A {
			if wi.Seg == seg {
				idxs = append(idxs, wi.Index)
			}
		}
		aEnd := uint32(len(idxs)) //nolint:gosec // bounded by circuit wiring entries
		for _, wi := range mc.B {
			if wi.Seg == seg {
				idxs = append(idxs, wi.Index)
			}
		}
		bEnd := uint32(len(idxs)) //nolint:gosec // bounded by circuit wiring entries
		for _, wi := range mc.C {
			if wi.Seg == seg {
				idxs = append(idxs, wi.Index)
			}
		}
		cEnd := uint32(len(idxs)) //nolint:gosec // bounded by circuit wiring entries
		if cEnd > start {
			rows = append(rows, segRow{
				cIdx: uint32(i),
				aEnd: aEnd,
				bEnd: bEnd,
				cEnd: cEnd,
			})
		}
	}

	return segCSR{rows: rows, idxs: idxs}
}

func (s *segCSR) eval(rXTensor, vals []field.B128, lambda, lambdaSq field.B128) field.B128 {
	n := len(s.rows)
	if n == 0 {
		return field.Zero
	}
	// Stack-batch active (w, sub) pairs in chunks of 64 for 4-wide AVX-512 InnerProd.
	var wA, vA [64]field.B128
	var wB, vB [64]field.B128
	var wC, vC [64]field.B128
	var nA, nB, nC int
	var sA, sB, sC field.B128

	idxs := s.idxs
	prev := uint32(0)
	for _, row := range s.rows {
		w := rXTensor[row.cIdx]
		if row.aEnd > prev {
			var sub field.B128
			for k := prev; k < row.aEnd; k++ {
				sub = sub.Add(vals[idxs[k]])
			}
			if !sub.IsZero() {
				wA[nA] = w
				vA[nA] = sub
				nA++
				if nA == 64 {
					sA = sA.Add(field.InnerProd(wA[:], vA[:]))
					nA = 0
				}
			}
		}
		if row.bEnd > row.aEnd {
			var sub field.B128
			for k := row.aEnd; k < row.bEnd; k++ {
				sub = sub.Add(vals[idxs[k]])
			}
			if !sub.IsZero() {
				wB[nB] = w
				vB[nB] = sub
				nB++
				if nB == 64 {
					sB = sB.Add(field.InnerProd(wB[:], vB[:]))
					nB = 0
				}
			}
		}
		if row.cEnd > row.bEnd {
			var sub field.B128
			for k := row.bEnd; k < row.cEnd; k++ {
				sub = sub.Add(vals[idxs[k]])
			}
			if !sub.IsZero() {
				wC[nC] = w
				vC[nC] = sub
				nC++
				if nC == 64 {
					sC = sC.Add(field.InnerProd(wC[:], vC[:]))
					nC = 0
				}
			}
		}
		prev = row.cEnd
	}
	if nA > 0 {
		sA = sA.Add(field.InnerProd(wA[:nA], vA[:nA]))
	}
	if nB > 0 {
		sB = sB.Add(field.InnerProd(wB[:nB], vB[:nB]))
	}
	if nC > 0 {
		sC = sC.Add(field.InnerProd(wC[:nC], vC[:nC]))
	}

	return sA.Add(lambda.Mul(sB)).Add(lambdaSq.Mul(sC))
}

func checkFastRingSwitchStep3(outerCS *CompiledCS, base uint32, count int) bool {
	if count != 1 {
		return false
	}
	end := int(base) + inner.RingSwitchStep3DerivedCount
	if end > len(outerCS.DerivedToPub) {
		return false
	}
	for off := range inner.RingSwitchStep3DerivedCount {
		if off%384 == 255 {
			continue
		}
		if outerCS.DerivedToPub[int(base)+off] >= 0 {
			return false
		}
	}

	return true
}

// ZKVerifier holds the precomputed inner & outer constraint systems, BaseFold layouts, FRI params,
// and 32-byte relation tag τ for Binius64+1 verification.
type ZKVerifier struct {
	Inner        *inner.IOPVerifier
	Outer        *CompiledCS
	Layouts      [2]basefold.RoundLayout // Round 0: [precommit, trace]; Round 1: [private, mask]
	OracleSpecs  [4]fri.OracleSpec       // 0:precommit, 1:trace, 2:private, 3:mask
	FRIParams    *fri.Params
	NTTDomain    *ntt.Domain
	LogInvRate   int
	SecurityBits int
	RelationTag  [32]byte

	fastRingSwitchStep3 bool
	ringSwitchStep3Base uint32
	segPublic           segCSR
	segPrecommit        segCSR
	segPrivate          segCSR
}

// Setup constructs a ZKVerifier from a parsed ConstraintSystem and parameters.
func Setup(sys *cs.ConstraintSystem, csBytes []byte, logInvRate, securityBits int) (*ZKVerifier, error) {
	if logInvRate < 1 || logInvRate > 8 {
		return nil, errors.Errorf("binius64/spartan: logInvRate %d out of range [1, 8]", logInvRate)
	}
	if securityBits < 80 || securityBits > 256 {
		return nil, errors.Errorf("binius64/spartan: securityBits %d out of range [80, 256]", securityBits)
	}
	if sys.LogSegmentWords() < 1 {
		return nil, errors.New("binius64/spartan: constraint system must have LogSegmentWords >= 1")
	}
	innerV := inner.NewIOPVerifier(sys)

	// Build outer C_0^out symbolically by running innerV.Verify on BuilderChannel.
	bc := NewBuilderChannel()
	if _, err := innerV.Verify(sys.NInOut, bc); err != nil {
		return nil, err
	}
	outerCS := bc.Compile()

	nQueries, err := fri.CalculateNTestQueries(securityBits, logInvRate)
	if err != nil {
		return nil, err
	}

	// Combined 2-round oracle schedule:
	//   Round 0: [outer_precommit, inner_trace]
	//   Round 1: [outer_private, outer_mask]
	specs := [4]fri.OracleSpec{
		{Len: outerCS.PrecommitLen, IsZK: true},
		{Len: innerV.NWitnessElems, IsZK: true},
		{Len: outerCS.PrivateLen, IsZK: true},
		{Len: 1 << uint(outerCS.MaskMN+outerCS.MaskMD), IsZK: true},
	}
	// Binius64+1 Lemma 30: q + 1 ZK pad coordinates per ZK round.
	layout0 := basefold.LayoutRound(specs[0:2], nQueries+1)
	layout1 := basefold.LayoutRound(specs[2:4], nQueries+1)
	roundSpecs := []fri.OracleSpec{layout0.Spec(), layout1.Spec()}

	friParams, err := fri.OptimalForBatch(roundSpecs, logInvRate, nQueries)
	if err != nil {
		return nil, err
	}
	const maxLogDomainSize = 24
	if friParams.LogDomainSize() > maxLogDomainSize {
		return nil, errors.Errorf("binius64/spartan: FRI log domain size %d exceeds cap %d", friParams.LogDomainSize(), maxLogDomainSize)
	}
	nttDomain, err := ntt.NewDomain(friParams.LogDomainSize())
	if err != nil {
		return nil, err
	}

	if len(csBytes) == 0 {
		csBytes = sys.MarshalBytes()
	}

	// Compute 32-byte relation tag τ (ePrint 2026/3591 §4.1, Cor. 51).
	h := sha256.New()
	_, _ = h.Write([]byte("binius64+1/relation-tag/v1"))
	var u64 [8]byte
	binary.LittleEndian.PutUint64(u64[:], uint64(len(csBytes)))
	_, _ = h.Write(u64[:])
	_, _ = h.Write(csBytes)
	binary.LittleEndian.PutUint64(u64[:], uint64(logInvRate))
	_, _ = h.Write(u64[:])
	binary.LittleEndian.PutUint64(u64[:], uint64(securityBits))
	_, _ = h.Write(u64[:])
	binary.LittleEndian.PutUint64(u64[:], uint64(nQueries)) //nolint:gosec // non-negative query count
	_, _ = h.Write(u64[:])
	for _, a := range friParams.FoldArities {
		binary.LittleEndian.PutUint64(u64[:], uint64(a)) //nolint:gosec // non-negative fold arity
		_, _ = h.Write(u64[:])
	}
	var tag [32]byte
	h.Sum(tag[:0])

	return &ZKVerifier{
		Inner:               innerV,
		Outer:               outerCS,
		Layouts:             [2]basefold.RoundLayout{layout0, layout1},
		OracleSpecs:         specs,
		FRIParams:           friParams,
		NTTDomain:           nttDomain,
		LogInvRate:          logInvRate,
		SecurityBits:        securityBits,
		RelationTag:         tag,
		fastRingSwitchStep3: checkFastRingSwitchStep3(outerCS, bc.ringSwitchStep3Base, bc.ringSwitchStep3Count),
		ringSwitchStep3Base: bc.ringSwitchStep3Base,
		segPublic:           buildSegCSR(SegPublic, outerCS.MulConstraints),
		segPrecommit:        buildSegCSR(SegPrecommit, outerCS.MulConstraints),
		segPrivate:          buildSegCSR(SegPrivate, outerCS.MulConstraints),
	}, nil
}

// UnmarshalV2 deserializes a ZKVerifier v2 blob and builds the complete verifier.
func UnmarshalV2(data []byte) (*ZKVerifier, error) {
	hdr, err := cs.UnmarshalZKVerifierV2(data)
	if err != nil {
		return nil, err
	}

	return Setup(hdr.CS, hdr.CSBytes, hdr.LogInvRate, hdr.SecurityBits)
}

// --- Runtime ZKWrappedVerifierChannel + BaseFoldVerifierChannel ---

type oracleOperand struct {
	oracleIdx   int // 0:precommit, 1:trace, 2:private, 3:mask
	transparent inner.TransparentEval
}

type queuedRelation struct {
	operands []oracleOperand
	claim    field.B128
}

type wrappedChannel struct {
	v  *ZKVerifier
	vt *hash.VerifierTranscript

	// Public wire table (constants | inout | alive derived | 0-pad) + all derived values for PublicValue.
	public         []field.B128
	derivedVals    []field.B128
	inoutAlloc     uint32
	derivedAlloc   uint32
	precommitAlloc uint32
	privateAlloc   uint32

	roundCommitments [2]fri.MerkleCommitment
	relations        []queuedRelation
}

func (w *wrappedChannel) recvRoundRoot(round int) error {
	var root [32]byte
	if err := w.vt.ReadMessage(root[:]); err != nil {
		return err
	}
	spec := w.v.FRIParams.InputOracles[round]
	leafSize := 1 << uint(spec.LogBatchSize())
	depth := w.v.Layouts[round].LogLen + w.v.LogInvRate
	w.roundCommitments[round] = fri.MerkleCommitment{
		Root:     root,
		Depth:    depth,
		LeafSize: leafSize,
	}

	return nil
}

func (w *wrappedChannel) wireVal(wire inner.Wire) (field.B128, bool) {
	switch wire.Kind {
	case inner.WireConstant:
		return w.public[wire.ID], true
	case inner.WireInOut:
		return w.public[uint32(w.v.Outer.NConst)+wire.ID], true //nolint:gosec // bounded by circuit size
	case inner.WireDerived:
		return w.derivedVals[wire.ID], true
	default:
		return field.Zero, false
	}
}

func (w *wrappedChannel) PublicValue(e inner.SymElem) (field.B128, error) {
	if !e.IsWire {
		return e.Val, nil
	}
	if v, ok := w.wireVal(e.Wire); ok {
		return v, nil
	}

	return field.Zero, errors.New("binius64/spartan: PublicValue called on private/precommit wire")
}

func (w *wrappedChannel) elemPublicVal(e inner.SymElem) (field.B128, bool) {
	if !e.IsWire {
		return e.Val, true
	}

	return w.wireVal(e.Wire)
}

func (w *wrappedChannel) allocInOut(val field.B128) inner.SymElem {
	id := w.inoutAlloc
	w.inoutAlloc++
	w.public[uint32(w.v.Outer.NConst)+id] = val //nolint:gosec // bounded by circuit size

	return inner.WireElem(inner.Wire{Kind: inner.WireInOut, ID: id})
}

func (w *wrappedChannel) allocDerived(val field.B128) inner.SymElem {
	id := w.derivedAlloc
	w.derivedAlloc++
	w.derivedVals = append(w.derivedVals, val)
	if int(id) < len(w.v.Outer.DerivedToPub) {
		if pubIdx := w.v.Outer.DerivedToPub[id]; pubIdx >= 0 {
			w.public[pubIdx] = val
		}
	}

	return inner.WireElem(inner.Wire{Kind: inner.WireDerived, ID: id})
}

func (w *wrappedChannel) allocPrecommit() (inner.SymElem, uint32) {
	id := w.precommitAlloc
	w.precommitAlloc++

	return inner.WireElem(inner.Wire{Kind: inner.WirePrecommit, ID: id}), id
}

func (w *wrappedChannel) allocPrivate() inner.SymElem {
	id := w.privateAlloc
	w.privateAlloc++

	return inner.WireElem(inner.Wire{Kind: inner.WirePrivate, ID: id})
}

func (w *wrappedChannel) AllPublicWireValues(elems []inner.SymElem, dst []field.B128) bool {
	if len(elems) != len(dst) {
		return false
	}
	for i, e := range elems {
		if !e.IsWire {
			return false
		}
		val, ok := w.wireVal(e.Wire)
		if !ok {
			return false
		}
		dst[i] = val
	}

	return true
}

func (w *wrappedChannel) CanFastRingSwitchStep3() bool {
	return w.v.fastRingSwitchStep3 && w.derivedAlloc == w.v.ringSwitchStep3Base
}

func (w *wrappedChannel) CommitFastRingSwitchStep3(aVals *[128]field.B128, aVec *[128]inner.SymElem) {
	base := w.derivedAlloc
	newLen := int(base) + inner.RingSwitchStep3DerivedCount
	if cap(w.derivedVals) >= newLen {
		w.derivedVals = w.derivedVals[:newLen]
	} else {
		w.derivedVals = append(w.derivedVals, make([]field.B128, inner.RingSwitchStep3DerivedCount)...)
	}
	w.derivedAlloc = uint32(newLen) //nolint:gosec // bounded by circuit size
	for m := range 128 {
		k := 0
		if m != 0 {
			k = 128 - m
		}
		id := base + uint32(m*384+255)
		val := aVals[k]
		w.derivedVals[id] = val
		if pubIdx := w.v.Outer.DerivedToPub[id]; pubIdx >= 0 {
			w.public[pubIdx] = val
		}
		aVec[k] = inner.WireElem(inner.Wire{Kind: inner.WireDerived, ID: id})
	}
}

func (w *wrappedChannel) AllPrivateWires(elems []inner.SymElem) bool {
	for _, e := range elems {
		if !e.IsWire || e.Wire.Kind.IsPublic() {
			return false
		}
	}

	return true
}

func (w *wrappedChannel) AdvancePrivate(delta uint32) inner.SymElem {
	w.privateAlloc += delta

	return inner.WireElem(inner.Wire{Kind: inner.WirePrivate, ID: w.privateAlloc - 1})
}

func (w *wrappedChannel) Add(a, b inner.SymElem) inner.SymElem {
	if !a.IsWire && !b.IsWire {
		return inner.ConstElem(a.Val.Add(b.Val))
	}
	va, aPub := w.elemPublicVal(a)
	vb, bPub := w.elemPublicVal(b)
	if aPub && bPub {
		return w.allocDerived(va.Add(vb))
	}

	return w.allocPrivate()
}

func (w *wrappedChannel) Mul(a, b inner.SymElem) inner.SymElem {
	if !a.IsWire && !b.IsWire {
		return inner.ConstElem(a.Val.Mul(b.Val))
	}
	if (!a.IsWire && a.Val.IsZero()) || (!b.IsWire && b.Val.IsZero()) {
		return inner.ConstElem(field.Zero)
	}
	va, aPub := w.elemPublicVal(a)
	vb, bPub := w.elemPublicVal(b)
	if aPub && bPub {
		return w.allocDerived(va.Mul(vb))
	}

	return w.allocPrivate()
}

func (w *wrappedChannel) Square(a inner.SymElem) inner.SymElem {
	if !a.IsWire {
		return inner.ConstElem(a.Val.Square())
	}

	return w.Mul(a, a)
}

func (w *wrappedChannel) RecvOracle(_ int, _ bool) (int, error) {
	// Inner trace oracle is the 2nd (last) oracle in Round 0 -> triggers Round 0 Merkle root read!
	if err := w.recvRoundRoot(0); err != nil {
		return 0, err
	}

	return 1, nil
}

func (w *wrappedChannel) RecvOne() (inner.SymElem, error) {
	val, err := w.vt.ReadMessageB128()
	if err != nil {
		return inner.SymElem{}, err
	}
	inout := w.allocInOut(val)
	key, _ := w.allocPrecommit()

	return w.Add(inout, key), nil
}

func (w *wrappedChannel) RecvMany(n int) ([]inner.SymElem, error) {
	out := make([]inner.SymElem, n)
	for i := range n {
		v, err := w.RecvOne()
		if err != nil {
			return nil, err
		}
		out[i] = v
	}

	return out, nil
}

func (w *wrappedChannel) RecvPublicClaim() (inner.SymElem, error) {
	val, err := w.vt.ReadMessageB128()
	if err != nil {
		return inner.SymElem{}, err
	}

	return w.allocInOut(val), nil
}

func (w *wrappedChannel) Sample() inner.SymElem {
	return w.allocInOut(w.vt.SampleB128())
}

func (w *wrappedChannel) SampleMany(n int) []inner.SymElem {
	out := make([]inner.SymElem, n)
	for i := range n {
		out[i] = w.Sample()
	}

	return out
}

func (w *wrappedChannel) AssertZero(v inner.SymElem) error {
	if !v.IsWire && !v.Val.IsZero() {
		return errors.New("binius64/spartan: assert_zero failed on non-zero constant")
	}

	return nil
}

func (w *wrappedChannel) VerifyOracleRelation(oracleID int, transparent inner.TransparentEval, claim inner.SymElem) error {
	ciphertext, err := w.vt.ReadMessageB128()
	if err != nil {
		return err
	}
	ctElem := w.allocInOut(ciphertext)
	keyElem, keyIdx := w.allocPrecommit()
	decrypted := w.Add(ctElem, keyElem)
	_ = w.Add(claim, decrypted) // keep wire allocation aligned with BuilderChannel

	precommitTransparent := func(point []field.B128) (field.B128, error) {
		// eq(keyIdx, point)
		acc := field.One
		for b, p := range point {
			if ((keyIdx >> uint(b)) & 1) != 0 {
				acc = acc.Mul(p)
			} else {
				acc = acc.Mul(field.One.Add(p))
			}
		}

		return acc, nil
	}
	w.relations = append(w.relations, queuedRelation{
		operands: []oracleOperand{
			{oracleIdx: oracleID, transparent: transparent},
			{oracleIdx: 0, transparent: precommitTransparent},
		},
		claim: ciphertext,
	})

	return nil
}

// Verify checks a Binius64+1 ZK proof against inout public words, matching ZKVerifier::verify.
func (v *ZKVerifier) Verify(inout []uint64, proofBytes []byte) error {
	if len(proofBytes) > MaxProofBytes {
		return errors.Errorf("binius64/spartan: proof size %d exceeds MaxProofBytes %d", len(proofBytes), MaxProofBytes)
	}
	if len(inout) != v.Inner.CS.NInOut {
		return errors.Errorf("binius64/spartan: expected %d public words, got %d", v.Inner.CS.NInOut, len(inout))
	}

	vt := hash.NewVerifierTranscript(proofBytes)

	// 1. Absorb 32-byte relation tag τ at start of transcript.
	vt.Observe(v.RelationTag[:])

	// 2. Observe public inout words (8B LE each).
	var wordBuf [8]byte
	for _, w := range inout {
		binary.LittleEndian.PutUint64(wordBuf[:], w)
		vt.Observe(wordBuf[:])
	}

	// 3. Initialize ZKWrappedVerifierChannel (precommit oracle is 1st of Round 0).
	public := field.GetB128Buf(v.Outer.NPublic)
	defer field.PutB128Buf(public)
	copy(public, v.Outer.Constants)
	derivedBuf := field.GetB128Buf(len(v.Outer.DerivedToPub))
	defer field.PutB128Buf(derivedBuf)
	wc := &wrappedChannel{
		v:           v,
		vt:          vt,
		public:      public,
		derivedVals: derivedBuf[:0],
		relations:   make([]queuedRelation, 0, 4),
	}

	// 4. Replay inner IOP verifier through wrapped channel.
	innerOut, err := v.Inner.Verify(len(inout), wc)
	if err != nil {
		return err
	}

	// 5. Native checks outside C_0^out (PublicEvalClaim + WiringEvalClaim).
	publicWords := make([]uint64, 0, len(v.Inner.CS.Constants)+len(inout))
	publicWords = append(publicWords, v.Inner.CS.Constants...)
	publicWords = append(publicWords, inout...)
	if err := innerOut.PublicClaim.CheckNative(wc, publicWords); err != nil {
		return err
	}
	if err := innerOut.WiringClaim.CheckNative(wc); err != nil {
		return err
	}

	// 6. Outer IronSpartanIOPVerifier::verify.
	// Receive Round 1 oracles: private (idx 2) and mask (idx 3) -> reads Round 1 Merkle root!
	if err := wc.recvRoundRoot(1); err != nil {
		return err
	}

	// Mulcheck (mlecheck::verify_zk, degree 2, claim = 0).
	logMul := v.Outer.LogMul
	rMulcheck := make([]field.B128, logMul)
	for i := range logMul {
		rMulcheck[i] = vt.SampleB128()
	}
	maskEvalIn, err := vt.ReadMessageB128()
	if err != nil {
		return err
	}
	batchChal := vt.SampleB128()
	eval := batchChal.Mul(maskEvalIn)

	mleChals := make([]field.B128, logMul)
	var mleCoeffs [2]field.B128 // [a_1, a_2] (a_0 truncated!)
	for round := range logMul {
		z := rMulcheck[logMul-1-round]
		if err := vt.ReadMessageB128Slice(mleCoeffs[:]); err != nil {
			return err
		}
		r := vt.SampleB128()
		mleChals[round] = r
		// a_0 = eval - z * (a_1 + a_2)
		a0 := eval.Add(z.Mul(mleCoeffs[0].Add(mleCoeffs[1])))
		eval = a0.Add(mleCoeffs[0].Mul(r)).Add(mleCoeffs[1].Mul(r.Square()))
	}
	maskEvalOut, err := vt.ReadMessageB128()
	if err != nil {
		return err
	}
	evalOut := eval.Add(batchChal.Mul(maskEvalOut))

	rX := make([]field.B128, logMul)
	for i := range logMul {
		rX[i] = mleChals[logMul-1-i]
	}

	var abc [3]field.B128
	if err := vt.ReadMessageB128Slice(abc[:]); err != nil {
		return err
	}
	if abc[0].Mul(abc[1]).Add(abc[2]) != evalOut {
		return errors.New("binius64/spartan: outer mulcheck a*b - c != eval_out")
	}

	// Wiring MLE batching.
	lambda := vt.SampleB128()
	lambdaSq := lambda.Square()
	batchedSum := abc[0].Add(lambda.Mul(abc[1])).Add(lambdaSq.Mul(abc[2]))
	rXTensor := fri.EqIndPartialEvalPooled(rX)
	defer field.PutB128Buf(rXTensor)

	// Public segment wiring MLE evaluation via precomputed CSR + 4-wide InnerProd.
	publicEval := v.segPublic.eval(rXTensor, public, lambda, lambdaSq)

	precommitClaim, err := vt.ReadMessageB128()
	if err != nil {
		return err
	}
	privateClaim := batchedSum.Add(publicEval).Add(precommitClaim)

	makeSegmentTransparent := func(csr *segCSR) inner.TransparentEval {
		return func(rY []field.B128) (field.B128, error) {
			rYTensor := fri.EqIndPartialEvalPooled(rY)
			defer field.PutB128Buf(rYTensor)

			return csr.eval(rXTensor, rYTensor, lambda, lambdaSq), nil
		}
	}

	mD := v.Outer.MaskMD
	maskTransparent := func(point []field.B128) (field.B128, error) {
		qK := fri.EqIndPartialEval(point[:mD])
		qJ := fri.EqIndPartialEval(point[mD:])
		acc := field.Zero
		for j, rj := range rX {
			// sum_{k=0..2} qK[k] * rj^k
			poly := qK[0].Add(qK[1].Mul(rj)).Add(qK[2].Mul(rj.Square()))
			acc = acc.Add(qJ[j].Mul(poly))
		}

		return acc, nil
	}

	// Queue the 3 outer oracle relations (precommit=0, private=2, mask=3).
	wc.relations = append(wc.relations,
		queuedRelation{
			operands: []oracleOperand{{oracleIdx: 0, transparent: makeSegmentTransparent(&v.segPrecommit)}},
			claim:    precommitClaim,
		},
		queuedRelation{
			operands: []oracleOperand{{oracleIdx: 2, transparent: makeSegmentTransparent(&v.segPrivate)}},
			claim:    privateClaim,
		},
		queuedRelation{
			operands: []oracleOperand{{oracleIdx: 3, transparent: maskTransparent}},
			claim:    maskEvalOut,
		},
	)

	// 7. BaseFoldVerifierChannel::finish (verify_batch_zk_basefold).
	nVars := max(v.Layouts[0].LogLen, v.Layouts[1].LogLen)
	mu := vt.SampleB128()
	// Horner evaluation of claims at mu: sum_j mu^j * s_j.
	batchClaim := field.Zero
	for _, v := range slices.Backward(wc.relations) {
		batchClaim = batchClaim.Mul(mu).Add(v.claim)
	}
	sPrime, err := vt.ReadMessageB128()
	if err != nil {
		return err
	}
	gamma := vt.SampleB128()
	// extrapolate_line(batchClaim, sPrime, gamma)
	target := batchClaim.Add(sPrime.Add(batchClaim).Mul(gamma))

	// Oracle metadata: (round, posInRound, logLen, blockOffset).
	type oracleMeta struct {
		round       int
		logLen      int
		blockOffset int
	}
	metas := [4]oracleMeta{
		{round: 0, logLen: v.OracleSpecs[0].LogMsgLen(), blockOffset: v.Layouts[0].BlockOffsets[0]},
		{round: 0, logLen: v.OracleSpecs[1].LogMsgLen(), blockOffset: v.Layouts[0].BlockOffsets[1]},
		{round: 1, logLen: v.OracleSpecs[2].LogMsgLen(), blockOffset: v.Layouts[1].BlockOffsets[0]},
		{round: 1, logLen: v.OracleSpecs[3].LogMsgLen(), blockOffset: v.Layouts[1].BlockOffsets[1]},
	}

	multiplicandEval := func(rho, zeta []field.B128) (field.B128, error) {
		var roundPoints [2][]field.B128
		for r := range 2 {
			pt := rho[nVars-v.Layouts[r].LogLen:]
			if v.Layouts[r].IsZK {
				roundPoints[r] = basefold.ZKCommitPoint(pt)
			} else {
				roundPoints[r] = pt
			}
		}

		var roundEvals [2]field.B128
		muPow := field.One
		for _, rel := range wc.relations {
			for _, op := range rel.operands {
				m := metas[op.oracleIdx]
				rp := roundPoints[m.round]
				low := rp[:m.logLen]
				high := rp[m.logLen:]
				// eq(high, bits(blockOffset))
				eqHigh := field.One
				for b, h := range high {
					if ((m.blockOffset >> uint(b)) & 1) != 0 {
						eqHigh = eqHigh.Mul(h)
					} else {
						eqHigh = eqHigh.Mul(field.One.Add(h))
					}
				}
				val, err := op.transparent(low)
				if err != nil {
					return field.Zero, err
				}
				roundEvals[m.round] = roundEvals[m.round].Add(muPow.Mul(eqHigh).Mul(val))
			}
			muPow = muPow.Mul(mu)
		}

		zetaTensor := fri.EqIndPartialEval(zeta)
		total := field.Zero
		for r := range 2 {
			eqPrefix := field.One
			for _, p := range rho[:nVars-v.Layouts[r].LogLen] {
				eqPrefix = eqPrefix.Mul(field.One.Add(p))
			}
			total = total.Add(zetaTensor[r].Mul(roundEvals[r]).Mul(eqPrefix))
		}

		return total, nil
	}

	if err := basefold.VerifySumcheckBaseFoldWithDomain(
		v.FRIParams,
		v.NTTDomain,
		wc.roundCommitments[:],
		target,
		nVars,
		true,
		gamma,
		multiplicandEval,
		vt,
	); err != nil {
		return err
	}

	return vt.Finalize()
}
