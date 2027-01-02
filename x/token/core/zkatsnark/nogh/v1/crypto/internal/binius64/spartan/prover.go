// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package spartan

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/basefold"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/inner"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/merkle"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

type wiringKey struct {
	operandIdx    uint8
	constraintIdx uint32
}

type wiringTranspose struct {
	flatKeys  []wiringKey
	keysStart []uint32
	size      int
}

func buildWiringTranspose(seg WitnessSegment, paddedSize int, muls []MulConstraint) wiringTranspose {
	byIdx := make([][]wiringKey, paddedSize)
	total := 0
	for cIdx, mc := range muls {
		ops := [3][]WitnessIndex{mc.A, mc.B, mc.C}
		for opIdx, op := range ops {
			for _, wi := range op {
				if wi.Seg == seg {
					byIdx[wi.Index] = append(byIdx[wi.Index], wiringKey{
						operandIdx:    uint8(opIdx),
						constraintIdx: uint32(cIdx),
					})
					total++
				}
			}
		}
	}
	flat := make([]wiringKey, 0, total)
	starts := make([]uint32, paddedSize)
	for i, ks := range byIdx {
		starts[i] = uint32(len(flat)) //nolint:gosec // bounded by circuit wiring entries
		flat = append(flat, ks...)
	}

	return wiringTranspose{
		flatKeys:  flat,
		keysStart: starts,
		size:      paddedSize,
	}
}

func (wt *wiringTranspose) foldPooled(lambda field.B128, rXTensor []field.B128) []field.B128 {
	pows := [3]field.B128{field.One, lambda, lambda.Square()}
	out := field.GetB128Buf(wt.size)
	for i := range wt.size {
		start := wt.keysStart[i]
		var end uint32
		if i+1 < wt.size {
			end = wt.keysStart[i+1]
		} else {
			end = uint32(len(wt.flatKeys)) //nolint:gosec // bounded by circuit wiring entries
		}
		var acc field.B128
		for k := start; k < end; k++ {
			key := wt.flatKeys[k]
			acc = acc.Add(rXTensor[key.constraintIdx].Mul(pows[key.operandIdx]))
		}
		out[i] = acc
	}

	return out
}

// ZKProver holds reusable precomputed proving state for a Binius64+1 ConstraintSystem.
type ZKProver struct {
	Verifier           *ZKVerifier
	precommitTranspose wiringTranspose
	privateTranspose   wiringTranspose
	constMap           map[field.B128]uint32
	transcriptCap      int
}

// NewProver creates a ZKProver from an initialized ZKVerifier.
func NewProver(v *ZKVerifier) *ZKProver {
	preSize := 1 << uint(v.OracleSpecs[0].LogMsgLen())
	privSize := 1 << uint(v.OracleSpecs[2].LogMsgLen())
	constMap := make(map[field.B128]uint32, len(v.Outer.Constants))
	for i, c := range v.Outer.Constants {
		constMap[c] = uint32(i)
	}
	// Estimate proof tape capacity: ~256 KiB covers rate=1/8 and rate=1/4 without doubling,
	// scaling slightly with query count for rate=1/2.
	estCap := max(256<<10, v.FRIParams.NTestQueries*6144)

	return &ZKProver{
		Verifier:           v,
		precommitTranspose: buildWiringTranspose(SegPrecommit, preSize, v.Outer.MulConstraints),
		privateTranspose:   buildWiringTranspose(SegPrivate, privSize, v.Outer.MulConstraints),
		constMap:           constMap,
		transcriptCap:      estCap,
	}
}

func sampleRandomB128Into(dst []field.B128, rng io.Reader) error {
	var raw [1024]byte // 64 B128s per chunk on stack
	defer clear(raw[:])
	for off := 0; off < len(dst); {
		chunk := min(len(dst)-off, len(raw)/16)
		if _, err := io.ReadFull(rng, raw[:chunk*16]); err != nil {
			return errors.Wrap(err, "binius64/spartan: CSPRNG read failed")
		}
		for i := range chunk {
			dst[off+i] = field.B128{
				Lo: binary.LittleEndian.Uint64(raw[16*i : 16*i+8]),
				Hi: binary.LittleEndian.Uint64(raw[16*i+8 : 16*i+16]),
			}
		}
		off += chunk
	}

	return nil
}

func sampleRandomB128(n int, rng io.Reader) ([]field.B128, error) {
	out := make([]field.B128, n)
	if err := sampleRandomB128Into(out, rng); err != nil {
		clear(out)

		return nil, err
	}

	return out, nil
}

// --- Wrapped Prover Channel ---

type proverOracleOperand struct {
	oracleIdx int
	table     []field.B128
}

type proverQueuedRelation struct {
	operands []proverOracleOperand
	claim    field.B128
}

type wrappedProverChannel struct {
	v   *ZKVerifier
	pt  *hash.ProverTranscript
	rng io.Reader

	keys         []field.B128
	nextKeyIdx   int
	interaction  []field.B128
	precommitVec []field.B128

	roundMsgs      [2][]field.B128
	roundMasks     [2][]field.B128
	roundCodewords [2][]field.B128
	roundTrees     [2]*merkle.SaltedTree
	relations      []proverQueuedRelation
}

func (c *wrappedProverChannel) commitRound(round int, constituents [][]field.B128) error {
	var specs []fri.OracleSpec
	if round == 0 {
		specs = c.v.OracleSpecs[0:2]
	} else {
		specs = c.v.OracleSpecs[2:4]
	}
	msg, mask, err := basefold.BuildZKRoundTables(c.v.Layouts[round], specs, constituents, c.rng)
	if err != nil {
		return err
	}
	cw, err := fri.EncodeMasked(c.v.NTTDomain, msg, mask, c.v.LogInvRate)
	if err != nil {
		field.PutB128Buf(msg)
		field.PutB128Buf(mask)

		return err
	}
	leafSize := 1 << uint(c.v.FRIParams.InputOracles[round].LogBatchSize())
	tree, root, err := merkle.CommitSalted(cw, leafSize, c.rng)
	if err != nil {
		field.PutB128Buf(msg)
		field.PutB128Buf(mask)
		field.PutB128Buf(cw)

		return err
	}
	c.roundMsgs[round] = msg
	c.roundMasks[round] = mask
	c.roundCodewords[round] = cw
	c.roundTrees[round] = tree
	c.pt.WriteMessage(root[:])

	return nil
}

func (c *wrappedProverChannel) wipeRounds() {
	for r := range 2 {
		if c.roundMsgs[r] != nil {
			field.PutB128Buf(c.roundMsgs[r])
			c.roundMsgs[r] = nil
		}
		if c.roundMasks[r] != nil {
			field.PutB128Buf(c.roundMasks[r])
			c.roundMasks[r] = nil
		}
		if c.roundCodewords[r] != nil {
			field.PutB128Buf(c.roundCodewords[r])
			c.roundCodewords[r] = nil
		}
		if c.roundTrees[r] != nil {
			c.roundTrees[r].Wipe()
			c.roundTrees[r] = nil
		}
	}
}

func (c *wrappedProverChannel) SendOracle(elems []field.B128) (int, error) {
	if err := c.commitRound(0, [][]field.B128{c.precommitVec, elems}); err != nil {
		return 0, err
	}

	return 1, nil
}

func (c *wrappedProverChannel) SendOne(v field.B128) error {
	if c.nextKeyIdx >= len(c.keys) {
		return errors.New("binius64/spartan: OTP precommit keys exhausted")
	}
	key := c.keys[c.nextKeyIdx]
	c.nextKeyIdx++
	ct := v.Add(key)
	c.pt.WriteMessageB128(ct)
	c.interaction = append(c.interaction, ct)

	return nil
}

func (c *wrappedProverChannel) SendMany(vs []field.B128) error {
	for _, v := range vs {
		if err := c.SendOne(v); err != nil {
			return err
		}
	}

	return nil
}

func (c *wrappedProverChannel) SendPublicClaim(v field.B128) error {
	c.pt.WriteMessageB128(v)
	c.interaction = append(c.interaction, v)

	return nil
}

func (c *wrappedProverChannel) Sample() field.B128 {
	r := c.pt.SampleB128()
	c.interaction = append(c.interaction, r)

	return r
}

func (c *wrappedProverChannel) SampleMany(n int) []field.B128 {
	out := make([]field.B128, n)
	for i := range n {
		out[i] = c.Sample()
	}

	return out
}

func (c *wrappedProverChannel) ProveOracleRelation(oracleID int, transparentTable []field.B128, claim field.B128) error {
	keyIdx := c.nextKeyIdx
	if keyIdx >= len(c.keys) {
		return errors.New("binius64/spartan: OTP precommit keys exhausted in ProveOracleRelation")
	}
	ct := claim.Add(c.keys[keyIdx])
	if err := c.SendOne(claim); err != nil {
		return err
	}
	keyInd := make([]field.B128, 1<<uint(c.v.OracleSpecs[0].LogMsgLen()))
	keyInd[keyIdx] = field.One
	c.relations = append(c.relations, proverQueuedRelation{
		operands: []proverOracleOperand{
			{oracleIdx: oracleID, table: transparentTable},
			{oracleIdx: 0, table: keyInd},
		},
		claim: ct,
	})

	return nil
}

// --- Replay Channel (fills outer witness public + private wires) ---

type replayChannel struct {
	v        *ZKVerifier
	constMap map[field.B128]uint32

	public        []field.B128
	derivedVals   []field.B128
	precommitVals []field.B128
	privateAll    []field.B128 // all symbolic private wires (alive + pruned)
	privateAlive  []field.B128 // compacted alive private wires

	events   []field.B128
	eventIdx int
	keys     []field.B128
	keyIdx   int

	inoutAlloc     uint32
	derivedAlloc   uint32
	precommitAlloc uint32
	privateAlloc   uint32
}

func (rc *replayChannel) wireVal(w inner.Wire) field.B128 {
	switch w.Kind {
	case inner.WireConstant:
		return rc.public[w.ID]
	case inner.WireInOut:
		return rc.public[uint32(rc.v.Outer.NConst)+w.ID] //nolint:gosec // bounded by circuit size
	case inner.WireDerived:
		return rc.derivedVals[w.ID]
	case inner.WirePrecommit:
		return rc.precommitVals[w.ID]
	case inner.WirePrivate:
		return rc.privateAll[w.ID]
	default:
		panic("binius64/spartan: unknown wire kind in replay")
	}
}

func (rc *replayChannel) toWire(e inner.SymElem) inner.Wire {
	if e.IsWire {
		return e.Wire
	}
	if id, ok := rc.constMap[e.Val]; ok {
		return inner.Wire{Kind: inner.WireConstant, ID: id}
	}
	panic("binius64/spartan: replay constant missing from compiled C_0^out constant table")
}

func (rc *replayChannel) allocInOut(val field.B128) inner.SymElem {
	id := rc.inoutAlloc
	rc.inoutAlloc++
	rc.public[uint32(rc.v.Outer.NConst)+id] = val //nolint:gosec // bounded by circuit size

	return inner.WireElem(inner.Wire{Kind: inner.WireInOut, ID: id})
}

func (rc *replayChannel) allocDerived(val field.B128) inner.SymElem {
	id := rc.derivedAlloc
	rc.derivedAlloc++
	rc.derivedVals = append(rc.derivedVals, val)
	if int(id) < len(rc.v.Outer.DerivedToPub) {
		if pubIdx := rc.v.Outer.DerivedToPub[id]; pubIdx >= 0 {
			rc.public[pubIdx] = val
		}
	}

	return inner.WireElem(inner.Wire{Kind: inner.WireDerived, ID: id})
}

func (rc *replayChannel) allocPrecommit(val field.B128) inner.SymElem {
	id := rc.precommitAlloc
	rc.precommitAlloc++
	rc.precommitVals = append(rc.precommitVals, val)

	return inner.WireElem(inner.Wire{Kind: inner.WirePrecommit, ID: id})
}

func (rc *replayChannel) allocPrivate(val field.B128) inner.SymElem {
	id := rc.privateAlloc
	rc.privateAlloc++
	rc.privateAll = append(rc.privateAll, val)
	if int(id) < len(rc.v.Outer.PrivToIdx) {
		if aliveIdx := rc.v.Outer.PrivToIdx[id]; aliveIdx >= 0 {
			rc.privateAlive[aliveIdx] = val
		}
	}

	return inner.WireElem(inner.Wire{Kind: inner.WirePrivate, ID: id})
}

func (rc *replayChannel) AllPublicWireValues(elems []inner.SymElem, dst []field.B128) bool {
	if len(elems) != len(dst) {
		return false
	}
	for i, e := range elems {
		if !e.IsWire || !e.Wire.Kind.IsPublic() {
			return false
		}
		dst[i] = rc.wireVal(e.Wire)
	}

	return true
}

func (rc *replayChannel) CanFastRingSwitchStep3() bool {
	return rc.v.fastRingSwitchStep3 && rc.derivedAlloc == rc.v.ringSwitchStep3Base
}

func (rc *replayChannel) CommitFastRingSwitchStep3(aVals *[128]field.B128, aVec *[128]inner.SymElem) {
	base := rc.derivedAlloc
	newLen := int(base) + inner.RingSwitchStep3DerivedCount
	if cap(rc.derivedVals) >= newLen {
		rc.derivedVals = rc.derivedVals[:newLen]
	} else {
		rc.derivedVals = append(rc.derivedVals, make([]field.B128, inner.RingSwitchStep3DerivedCount)...)
	}
	rc.derivedAlloc = uint32(newLen) //nolint:gosec // bounded by circuit size
	for m := range 128 {
		k := 0
		if m != 0 {
			k = 128 - m
		}
		id := base + uint32(m*384+255)
		val := aVals[k]
		rc.derivedVals[id] = val
		if pubIdx := rc.v.Outer.DerivedToPub[id]; pubIdx >= 0 {
			rc.public[pubIdx] = val
		}
		aVec[k] = inner.WireElem(inner.Wire{Kind: inner.WireDerived, ID: id})
	}
}

func (rc *replayChannel) Add(a, b inner.SymElem) inner.SymElem {
	if !a.IsWire && !b.IsWire {
		return inner.ConstElem(a.Val.Add(b.Val))
	}
	wa := rc.toWire(a)
	wb := rc.toWire(b)
	sum := rc.wireVal(wa).Add(rc.wireVal(wb))
	if wa.Kind.IsPublic() && wb.Kind.IsPublic() {
		return rc.allocDerived(sum)
	}

	return rc.allocPrivate(sum)
}

func (rc *replayChannel) Mul(a, b inner.SymElem) inner.SymElem {
	if !a.IsWire && !b.IsWire {
		return inner.ConstElem(a.Val.Mul(b.Val))
	}
	if (!a.IsWire && a.Val.IsZero()) || (!b.IsWire && b.Val.IsZero()) {
		return inner.ConstElem(field.Zero)
	}
	wa := rc.toWire(a)
	wb := rc.toWire(b)
	prod := rc.wireVal(wa).Mul(rc.wireVal(wb))
	if wa.Kind.IsPublic() && wb.Kind.IsPublic() {
		return rc.allocDerived(prod)
	}

	return rc.allocPrivate(prod)
}

func (rc *replayChannel) Square(a inner.SymElem) inner.SymElem {
	if !a.IsWire {
		return inner.ConstElem(a.Val.Square())
	}

	return rc.Mul(a, a)
}

func (rc *replayChannel) RecvOracle(_ int, _ bool) (int, error) { return 1, nil }

func (rc *replayChannel) nextEvent() (field.B128, error) {
	if rc.eventIdx >= len(rc.events) {
		return field.Zero, errors.New("binius64/spartan: replay events exhausted")
	}
	v := rc.events[rc.eventIdx]
	rc.eventIdx++

	return v, nil
}

func (rc *replayChannel) RecvOne() (inner.SymElem, error) {
	ct, err := rc.nextEvent()
	if err != nil {
		return inner.SymElem{}, err
	}
	if rc.keyIdx >= len(rc.keys) {
		return inner.SymElem{}, errors.New("binius64/spartan: replay keys exhausted")
	}
	k := rc.keys[rc.keyIdx]
	rc.keyIdx++

	return rc.Add(rc.allocInOut(ct), rc.allocPrecommit(k)), nil
}

func (rc *replayChannel) RecvMany(n int) ([]inner.SymElem, error) {
	out := make([]inner.SymElem, n)
	for i := range n {
		v, err := rc.RecvOne()
		if err != nil {
			return nil, err
		}
		out[i] = v
	}

	return out, nil
}

func (rc *replayChannel) RecvPublicClaim() (inner.SymElem, error) {
	v, err := rc.nextEvent()
	if err != nil {
		return inner.SymElem{}, err
	}

	return rc.allocInOut(v), nil
}

func (rc *replayChannel) Sample() inner.SymElem {
	v, err := rc.nextEvent()
	if err != nil {
		panic(err.Error())
	}

	return rc.allocInOut(v)
}

func (rc *replayChannel) SampleMany(n int) []inner.SymElem {
	out := make([]inner.SymElem, n)
	for i := range n {
		out[i] = rc.Sample()
	}

	return out
}

func (rc *replayChannel) AssertZero(v inner.SymElem) error {
	val := v.Val
	if v.IsWire {
		val = rc.wireVal(v.Wire)
	}
	if !val.IsZero() {
		return errors.New("binius64/spartan: outer replay assert_zero failed")
	}

	return nil
}

func (rc *replayChannel) VerifyOracleRelation(_ int, _ inner.TransparentEval, claim inner.SymElem) error {
	dec, err := rc.RecvOne()
	if err != nil {
		return err
	}

	return rc.AssertZero(rc.Add(claim, dec))
}

func (rc *replayChannel) PublicValue(e inner.SymElem) (field.B128, error) {
	if !e.IsWire {
		return e.Val, nil
	}

	return rc.wireVal(e.Wire), nil
}

// --- Outer ZK Mulcheck (Libra + degree-2 MLE-check with a_0 truncated) ---

func evalLibraUni(maskBuf []field.B128, varIdx, rowStride int, x field.B128) field.B128 {
	base := varIdx * rowStride
	g0, g1, g2 := maskBuf[base], maskBuf[base+1], maskBuf[base+2]

	return g0.Add(g1.Mul(x)).Add(g2.Mul(x.Square()))
}

func evalOuterOperand(op []WitnessIndex, public, precommit, private []field.B128) field.B128 {
	var acc field.B128
	for _, wi := range op {
		switch wi.Seg {
		case SegPublic:
			acc = acc.Add(public[wi.Index])
		case SegPrecommit:
			acc = acc.Add(precommit[wi.Index])
		case SegPrivate:
			acc = acc.Add(private[wi.Index])
		}
	}

	return acc
}

func proveOuterMulcheck(
	outer *CompiledCS,
	public, precommit, private, maskBuf []field.B128,
	pt *hash.ProverTranscript,
) (abc [3]field.B128, maskEvalOut field.B128, rX []field.B128) {
	logMul := outer.LogMul
	nMul := len(outer.MulConstraints)
	rowStride := 1 << uint(outer.MaskMD)

	mulA := field.GetB128Buf(nMul)
	mulB := field.GetB128Buf(nMul)
	mulC := field.GetB128Buf(nMul)
	defer field.PutB128Buf(mulA)
	defer field.PutB128Buf(mulB)
	defer field.PutB128Buf(mulC)
	for i, mc := range outer.MulConstraints {
		mulA[i] = evalOuterOperand(mc.A, public, precommit, private)
		mulB[i] = evalOuterOperand(mc.B, public, precommit, private)
		mulC[i] = evalOuterOperand(mc.C, public, precommit, private)
	}

	rMulcheck := make([]field.B128, logMul)
	for i := range logMul {
		rMulcheck[i] = pt.SampleB128()
	}

	// mask_eval_in = sum_i ((1-z_i)*g_i(0) + z_i*g_i(1))
	var maskEvalIn field.B128
	for i := range logMul {
		g0 := maskBuf[i*rowStride]
		g1 := evalLibraUni(maskBuf, i, rowStride, field.One)
		s := g0.Add(rMulcheck[i].Mul(g1.Add(g0)))
		maskEvalIn = maskEvalIn.Add(s)
	}
	pt.WriteMessageB128(maskEvalIn)
	batchChal := pt.SampleB128()

	mleChals := make([]field.B128, logMul)
	var prefixSum field.B128
	var coeffs [2]field.B128

	for round := range logMul {
		varIdx := logMul - 1 - round
		half := 1 << uint(varIdx)
		eqLow := fri.EqIndPartialEvalPooled(rMulcheck[:varIdx])

		m0 := field.MulAddTriple(eqLow, mulA[:half], mulB[:half], mulC[:half])
		p1 := field.MulAddTriple(eqLow, mulA[half:2*half], mulB[half:2*half], mulC[half:2*half])
		var m2 field.B128
		for i := range half {
			m2 = m2.Add(eqLow[i].Mul(mulA[i+half].Add(mulA[i]).Mul(mulB[i+half].Add(mulB[i]))))
		}
		field.PutB128Buf(eqLow)
		m1 := m0.Add(p1).Add(m2)

		g1 := maskBuf[varIdx*rowStride+1]
		g2 := maskBuf[varIdx*rowStride+2]
		coeffs[0] = m1.Add(batchChal.Mul(g1))
		coeffs[1] = m2.Add(batchChal.Mul(g2))
		pt.WriteMessageB128(coeffs[0])
		pt.WriteMessageB128(coeffs[1])

		r := pt.SampleB128()
		mleChals[round] = r

		// Fold mulA, mulB, mulC high-to-low.
		field.FoldSlice(mulA[:half], mulA[:half], mulA[half:2*half], r)
		field.FoldSlice(mulB[:half], mulB[:half], mulB[half:2*half], r)
		field.FoldSlice(mulC[:half], mulC[:half], mulC[half:2*half], r)

		prefixSum = prefixSum.Add(evalLibraUni(maskBuf, varIdx, rowStride, r))
	}

	maskEvalOut = prefixSum
	pt.WriteMessageB128(maskEvalOut)

	rX = make([]field.B128, logMul)
	for i := range logMul {
		rX[i] = mleChals[logMul-1-i]
	}
	abc = [3]field.B128{mulA[0], mulB[0], mulC[0]}
	pt.WriteMessageB128(abc[0])
	pt.WriteMessageB128(abc[1])
	pt.WriteMessageB128(abc[2])

	return abc, maskEvalOut, rX
}

// aesZeroBuf is a read-only zero buffer used as CTR plaintext input for aesCTRRNG.
var aesZeroBuf [1024]byte

// aesCTRRNG is a per-proof AES-256-CTR CSPRNG seeded once from crypto/rand.Reader so
// Prove makes a single getrandom() syscall per proof while preserving IND-CPA randomness.
type aesCTRRNG struct {
	stream cipher.Stream
}

func newAESCTRRNG() (*aesCTRRNG, func(), error) {
	var seed [48]byte // 32-byte AES-256 key + 16-byte IV
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		clear(seed[:])

		return nil, nil, errors.Wrap(err, "binius64/spartan: CSPRNG seed failed")
	}
	blk, err := aes.NewCipher(seed[:32])
	if err != nil {
		clear(seed[:])

		return nil, nil, errors.Wrap(err, "binius64/spartan: aes.NewCipher failed")
	}
	r := &aesCTRRNG{stream: cipher.NewCTR(blk, seed[32:48])}
	clear(seed[:])

	return r, func() { r.stream = nil }, nil
}

func (r *aesCTRRNG) Read(p []byte) (int, error) {
	off := 0
	for off < len(p) {
		n := min(len(p)-off, len(aesZeroBuf))
		r.stream.XORKeyStream(p[off:off+n], aesZeroBuf[:n])
		off += n
	}

	return len(p), nil
}

// Prove generates a Binius64+1 zero-knowledge proof for (inout, private) using rng (defaults to
// a fresh per-proof AES-256-CTR CSPRNG seeded from crypto/rand.Reader when nil). All private
// witness, OTP key, mask, and Merkle salt buffers are wiped before returning.
func (p *ZKProver) Prove(inout, private []uint64, rng io.Reader) ([]byte, error) {
	if rng == nil {
		fastRNG, cleanup, err := newAESCTRRNG()
		if err != nil {
			return nil, err
		}
		defer cleanup()
		rng = fastRNG
	}
	v := p.Verifier
	if err := v.Inner.CS.CheckWitness(inout, private); err != nil {
		return nil, err
	}

	pt := hash.NewProverTranscriptWithCap(p.transcriptCap)

	// 1. Absorb 32-byte relation tag τ.
	pt.Observe(v.RelationTag[:])

	// 2. Observe public inout words (8B LE each).
	var wordBuf [8]byte
	for _, w := range inout {
		binary.LittleEndian.PutUint64(wordBuf[:], w)
		pt.Observe(wordBuf[:])
	}

	// 3. Sample precommit OTP keys + 2 dummy blinding constraints.
	keys, err := sampleRandomB128(v.Outer.NPrecommit, rng)
	if err != nil {
		return nil, err
	}
	defer clear(keys)

	precommitSize := 1 << uint(v.OracleSpecs[0].LogMsgLen())
	precommitVec := field.GetB128Buf(precommitSize)
	defer field.PutB128Buf(precommitVec)
	copy(precommitVec, keys)
	var preDummy [4]field.B128
	if err := sampleRandomB128Into(preDummy[:], rng); err != nil {
		clear(preDummy[:])

		return nil, err
	}
	defer clear(preDummy[:])
	for i := range 2 {
		a, b := preDummy[2*i], preDummy[2*i+1]
		base := v.Outer.NPrecommit + 3*i
		precommitVec[base] = a
		precommitVec[base+1] = b
		precommitVec[base+2] = a.Mul(b)
	}

	// 4. Run inner Binius64+1 IOP prover through wrapped channel.
	wpc := &wrappedProverChannel{
		v:            v,
		pt:           pt,
		rng:          rng,
		keys:         keys,
		interaction:  make([]field.B128, 0, v.Outer.NInOut),
		precommitVec: precommitVec,
		relations:    make([]proverQueuedRelation, 0, 4),
	}
	defer wpc.wipeRounds()

	if err := v.Inner.Prove(inout, private, wpc); err != nil {
		return nil, err
	}

	// 5. Replay recorded interaction to construct outer witness (public, private).
	public := field.GetB128Buf(v.Outer.NPublic)
	defer field.PutB128Buf(public)
	copy(public, v.Outer.Constants)

	nPrivAlive := v.Outer.PrivateLen - 6
	privateSize := 1 << uint(v.OracleSpecs[2].LogMsgLen())
	privateVec := field.GetB128Buf(privateSize)
	defer field.PutB128Buf(privateVec)

	derivedBuf := field.GetB128Buf(len(v.Outer.DerivedToPub))
	defer field.PutB128Buf(derivedBuf)
	precommitValsBuf := field.GetB128Buf(v.Outer.NPrecommit)
	defer field.PutB128Buf(precommitValsBuf)
	privateAllBuf := field.GetB128Buf(len(v.Outer.PrivToIdx))
	defer field.PutB128Buf(privateAllBuf)

	rc := &replayChannel{
		v:             v,
		constMap:      p.constMap,
		public:        public,
		derivedVals:   derivedBuf[:0],
		precommitVals: precommitValsBuf[:0],
		privateAll:    privateAllBuf[:0],
		privateAlive:  privateVec,
		events:        wpc.interaction,
		keys:          keys,
	}

	if _, err := v.Inner.Verify(len(inout), rc); err != nil {
		return nil, errors.Wrap(err, "binius64/spartan: outer witness replay failed")
	}
	if rc.keyIdx != len(keys) || rc.eventIdx != len(wpc.interaction) {
		return nil, errors.Errorf("binius64/spartan: replay mismatch (keys %d/%d, events %d/%d)",
			rc.keyIdx, len(keys), rc.eventIdx, len(wpc.interaction))
	}

	// Add 2 dummy blinding constraints to private segment.
	var privDummy [4]field.B128
	if err := sampleRandomB128Into(privDummy[:], rng); err != nil {
		clear(privDummy[:])

		return nil, err
	}
	defer clear(privDummy[:])
	for i := range 2 {
		a, b := privDummy[2*i], privDummy[2*i+1]
		base := nPrivAlive + 3*i
		privateVec[base] = a
		privateVec[base+1] = b
		privateVec[base+2] = a.Mul(b)
	}

	// 6. Outer IronSpartan prover: sample Libra mask, commit Round 1 [private, mask].
	maskSize := 1 << uint(v.Outer.MaskMN+v.Outer.MaskMD)
	maskBuf := field.GetB128Buf(maskSize)
	defer field.PutB128Buf(maskBuf)
	if err := sampleRandomB128Into(maskBuf, rng); err != nil {
		return nil, err
	}

	if err := wpc.commitRound(1, [][]field.B128{privateVec, maskBuf}); err != nil {
		return nil, err
	}

	// Outer ZK mulcheck.
	abc, maskEvalOut, rX := proveOuterMulcheck(v.Outer, public, precommitVec, privateVec, maskBuf, pt)

	// Wiring MLE batching.
	lambda := pt.SampleB128()
	lambdaSq := lambda.Square()
	batchedSum := abc[0].Add(lambda.Mul(abc[1])).Add(lambdaSq.Mul(abc[2]))
	rXTensor := fri.EqIndPartialEvalPooled(rX)
	defer field.PutB128Buf(rXTensor)

	publicEval := v.segPublic.eval(rXTensor, public, lambda, lambdaSq)

	precommitPoly := p.precommitTranspose.foldPooled(lambda, rXTensor)
	defer field.PutB128Buf(precommitPoly)
	precommitClaim := field.InnerProd(precommitVec, precommitPoly)
	pt.WriteMessageB128(precommitClaim)

	privateClaim := batchedSum.Add(publicEval).Add(precommitClaim)
	privatePoly := p.privateTranspose.foldPooled(lambda, rXTensor)
	defer field.PutB128Buf(privatePoly)

	// Expand libra_eval transparent table.
	libraPoly := field.GetB128Buf(maskSize)
	defer field.PutB128Buf(libraPoly)
	rowStride := 1 << uint(v.Outer.MaskMD)
	for j, rj := range rX {
		base := j * rowStride
		libraPoly[base] = field.One
		libraPoly[base+1] = rj
		libraPoly[base+2] = rj.Square()
	}

	wpc.relations = append(wpc.relations,
		proverQueuedRelation{
			operands: []proverOracleOperand{{oracleIdx: 0, table: precommitPoly}},
			claim:    precommitClaim,
		},
		proverQueuedRelation{
			operands: []proverOracleOperand{{oracleIdx: 2, table: privatePoly}},
			claim:    privateClaim,
		},
		proverQueuedRelation{
			operands: []proverOracleOperand{{oracleIdx: 3, table: libraPoly}},
			claim:    maskEvalOut,
		},
	)

	// 7. Combined BaseFold opening.
	mu := pt.SampleB128()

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

	var rawTrans [2][]field.B128
	for r := range 2 {
		rawTrans[r] = field.GetB128Buf(1 << uint(v.Layouts[r].LogLen))
		defer field.PutB128Buf(rawTrans[r])
	}
	muPow := field.One
	for _, rel := range wpc.relations {
		for _, op := range rel.operands {
			m := metas[op.oracleIdx]
			start := m.blockOffset << uint(m.logLen)
			field.MulAddSliceScalar(rawTrans[m.round][start:start+len(op.table)], op.table, muPow)
		}
		muPow = muPow.Mul(mu)
	}

	// Bit-complement transparent tables in-place for ZK rounds (matching BuildZKRoundTables).
	roundTrans := make([][]field.B128, 2)
	for r := range 2 {
		rLen := len(rawTrans[r])
		if v.Layouts[r].IsZK {
			revMask := rLen - 1
			for i := range rLen / 2 {
				j := i ^ revMask
				rawTrans[r][i], rawTrans[r][j] = rawTrans[r][j], rawTrans[r][i]
			}
		}
		roundTrans[r] = rawTrans[r]
	}

	sPrime := field.InnerProd(wpc.roundMasks[0], roundTrans[0]).
		Add(field.InnerProd(wpc.roundMasks[1], roundTrans[1]))
	pt.WriteMessageB128(sPrime)
	gamma := pt.SampleB128()

	if err := basefold.ProveSumcheckBaseFold(
		v.FRIParams,
		v.NTTDomain,
		v.Layouts[:],
		wpc.roundMsgs[:],
		wpc.roundMasks[:],
		roundTrans,
		wpc.roundCodewords[:],
		wpc.roundTrees[:],
		gamma,
		pt,
		rng,
	); err != nil {
		return nil, err
	}

	return pt.Finalize(), nil
}
