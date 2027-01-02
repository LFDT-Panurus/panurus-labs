// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package inner

import (
	"math/rand/v2"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type directProverChannel struct {
	pt       *hash.ProverTranscript
	traceVec []field.B128
	relTrans []field.B128
	relClaim field.B128
}

func (c *directProverChannel) SendOracle(elems []field.B128) (int, error) {
	c.traceVec = append([]field.B128(nil), elems...)

	return 0, nil
}
func (c *directProverChannel) SendOne(v field.B128) error {
	c.pt.WriteMessageB128(v)

	return nil
}
func (c *directProverChannel) SendMany(vs []field.B128) error {
	for _, v := range vs {
		c.pt.WriteMessageB128(v)
	}

	return nil
}
func (c *directProverChannel) SendPublicClaim(v field.B128) error {
	c.pt.WriteMessageB128(v)

	return nil
}
func (c *directProverChannel) Sample() field.B128 { return c.pt.SampleB128() }
func (c *directProverChannel) SampleMany(n int) []field.B128 {
	out := make([]field.B128, n)
	for i := range n {
		out[i] = c.pt.SampleB128()
	}

	return out
}
func (c *directProverChannel) ProveOracleRelation(_ int, transparentTable []field.B128, claim field.B128) error {
	c.relTrans = transparentTable
	c.relClaim = claim

	return nil
}

type directVerifierChannel struct {
	vt       *hash.VerifierTranscript
	traceVec []field.B128
	relClaim field.B128
}

func (c *directVerifierChannel) Add(a, b SymElem) SymElem              { return ConstElem(a.Val.Add(b.Val)) }
func (c *directVerifierChannel) Mul(a, b SymElem) SymElem              { return ConstElem(a.Val.Mul(b.Val)) }
func (c *directVerifierChannel) Square(a SymElem) SymElem              { return ConstElem(a.Val.Square()) }
func (c *directVerifierChannel) RecvOracle(_ int, _ bool) (int, error) { return 0, nil }
func (c *directVerifierChannel) RecvOne() (SymElem, error) {
	v, err := c.vt.ReadMessageB128()

	return ConstElem(v), err
}
func (c *directVerifierChannel) RecvMany(n int) ([]SymElem, error) {
	out := make([]SymElem, n)
	for i := range n {
		v, err := c.vt.ReadMessageB128()
		if err != nil {
			return nil, err
		}
		out[i] = ConstElem(v)
	}

	return out, nil
}
func (c *directVerifierChannel) RecvPublicClaim() (SymElem, error) { return c.RecvOne() }
func (c *directVerifierChannel) Sample() SymElem                   { return ConstElem(c.vt.SampleB128()) }
func (c *directVerifierChannel) SampleMany(n int) []SymElem {
	out := make([]SymElem, n)
	for i := range n {
		out[i] = ConstElem(c.vt.SampleB128())
	}

	return out
}
func (c *directVerifierChannel) AssertZero(v SymElem) error {
	if !v.Val.IsZero() {
		return errors.Errorf("assert_zero failed: val=%x:%x", v.Val.Hi, v.Val.Lo)
	}

	return nil
}
func (c *directVerifierChannel) VerifyOracleRelation(_ int, _ TransparentEval, claim SymElem) error {
	c.relClaim = claim.Val

	return nil
}
func (c *directVerifierChannel) PublicValue(e SymElem) (field.B128, error) { return e.Val, nil }

var ErrAssertZeroFailed = errors.New("assert_zero failed")

func TestInnerProverVerifierDirect(t *testing.T) {
	a := uint64(0x0123456789abcdef)
	b := uint64(0xfedcba9876543210)
	c := a & b
	sIdx := func(seg cs.ValueSegment, idx uint32, v cs.ShiftVariant, amt uint8) cs.ShiftedValueIndex {
		return cs.ShiftedValueIndex{
			ValueIndex: cs.ValueIndex((uint32(seg) << 30) | idx),
			Inner:      cs.Shift{Variant: v, Amount: amt},
			Outer:      cs.Shift{Variant: cs.ShiftSll, Amount: 0},
		}
	}
	sys := &cs.ConstraintSystem{
		Constants: []uint64{0, ^uint64(0)},
		NInOut:    2,
		NPrivate:  4,
		AndConstraints: []cs.AndConstraint{
			{
				A: cs.Operand{sIdx(cs.SegmentInOut, 0, cs.ShiftSll, 0)},
				B: cs.Operand{sIdx(cs.SegmentInOut, 1, cs.ShiftSll, 0)},
				C: cs.Operand{sIdx(cs.SegmentPrivate, 0, cs.ShiftSll, 0)},
			},
			{
				A: cs.Operand{sIdx(cs.SegmentInOut, 0, cs.ShiftSll, 3), sIdx(cs.SegmentInOut, 1, cs.ShiftSll, 0)},
				B: cs.Operand{sIdx(cs.SegmentInOut, 0, cs.ShiftSll, 0), sIdx(cs.SegmentInOut, 1, cs.ShiftSlr, 5)},
				C: cs.Operand{sIdx(cs.SegmentPrivate, 1, cs.ShiftSll, 0)},
			},
		},
	}
	d := ((a << 3) ^ b) & (a ^ (b >> 5))
	inout := []uint64{a, b}
	priv := []uint64{c, d, 0, 0}
	require.NoError(t, sys.CheckWitness(inout, priv))

	v := NewIOPVerifier(sys)
	pc := &directProverChannel{pt: hash.NewProverTranscript()}
	require.NoError(t, v.Prove(inout, priv, pc))

	vc := &directVerifierChannel{
		vt:       hash.NewVerifierTranscript(pc.pt.Finalize()),
		traceVec: pc.traceVec,
	}
	out, err := v.Verify(len(inout), vc)
	require.NoError(t, err)
	pubWords := append(append([]uint64(nil), sys.Constants...), inout...)
	require.NoError(t, out.PublicClaim.CheckNative(vc, pubWords))
	require.NoError(t, out.WiringClaim.CheckNative(vc))
	require.Equal(t, pc.relClaim, vc.relClaim)
	require.Equal(t, pc.relClaim, field.InnerProd(pc.traceVec, pc.relTrans[:len(pc.traceVec)]))
}

func TestShiftIndsParity(t *testing.T) {
	ch := &directVerifierChannel{}
	rI := make([]SymElem, 6)
	rJ := make([]SymElem, 6)
	rS := make([]SymElem, 6)
	rIF := make([]field.B128, 6)
	rJF := make([]field.B128, 6)
	rSF := make([]field.B128, 6)
	pt := hash.NewProverTranscript()
	for i := range 6 {
		rIF[i] = pt.SampleB128()
		rJF[i] = pt.SampleB128()
		rSF[i] = pt.SampleB128()
		rI[i] = ConstElem(rIF[i])
		rJ[i] = ConstElem(rJF[i])
		rS[i] = ConstElem(rSF[i])
	}
	got := EvaluateShiftInds(ch, rI, rJ, rS)
	eqI := eqIndPlain(rIF)
	eqJ := eqIndPlain(rJF)
	eqS := eqIndPlain(rSF)
	for vIdx := range 8 {
		variant := cs.ShiftVariant(vIdx)
		var acc field.B128
		for amt := range 64 {
			s := cs.Shift{Variant: variant, Amount: uint8(amt)}
			ws := eqS[amt]
			for outBit := range 64 {
				if inBit, ok := evalShiftOutputBit(s, outBit); ok {
					acc = acc.Add(ws.Mul(eqI[outBit]).Mul(eqJ[inBit]))
				}
			}
		}
		require.Equal(t, got[vIdx].Val, acc, "mismatch for variant %d", vIdx)
	}
}

func eqIndPlain(r []field.B128) []field.B128 {
	out := make([]field.B128, 1<<uint(len(r)))
	out[0] = field.One
	for k, rk := range r {
		stride := 1 << uint(k)
		for i := range stride {
			v := out[i].Mul(rk)
			out[i+stride] = v
			out[i] = out[i].Add(v)
		}
	}

	return out
}

func TestEvalWordsLUT8Parity(t *testing.T) {
	rng := rand.New(rand.NewPCG(909, 1010))
	var lag [64]field.B128
	for i := range lag {
		lag[i] = field.B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
	}
	lut := buildByteLUT8(lag[:])
	words := []uint64{0, ^uint64(0), 1, 1 << 63, 0x0123456789ABCDEF, rng.Uint64(), rng.Uint64()}
	got := make([]field.B128, len(words))
	evalWordsLUT8(got, &lut, words)
	for i, w := range words {
		want := lut[0][w&0xff].
			Add(lut[1][(w>>8)&0xff]).
			Add(lut[2][(w>>16)&0xff]).
			Add(lut[3][(w>>24)&0xff]).
			Add(lut[4][(w>>32)&0xff]).
			Add(lut[5][(w>>40)&0xff]).
			Add(lut[6][(w>>48)&0xff]).
			Add(lut[7][w>>56])
		assert.Equal(t, want, got[i], "word index %d", i)
	}
}

func TestUnivariateSkipGFNIParity(t *testing.T) {
	mats, ok := getSkipGFNIMatrices()
	require.True(t, ok, "getSkipGFNIMatrices must succeed on canonical B8 subspaces")
	if !hasGFNIUnivariateSkip() {
		return
	}
	andDom := NewB8Subspace(7)
	shiftDom := NewB8Subspace(6)
	rng := rand.New(rand.NewPCG(1111, 2222))

	for _, nAnd := range []int{1, 7, 63, 64, 65, 130} {
		andA := make([]uint64, nAnd)
		andB := make([]uint64, nAnd)
		andC := make([]uint64, nAnd)
		eqZero := make([]field.B128, nAnd)
		for k := range nAnd {
			andA[k] = rng.Uint64()
			andB[k] = rng.Uint64()
			andC[k] = rng.Uint64()
			eqZero[k] = field.B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}
		nPadded := ((nAnd + 63) / 64) * 64
		nChunks := nPadded / 64
		eqLo := make([]uint64, nPadded)
		eqHi := make([]uint64, nPadded)
		for k := range nAnd {
			eqLo[k] = eqZero[k].Lo
			eqHi[k] = eqZero[k].Hi
		}
		aB := splitWordsToBytePlanes(andA, nPadded)
		bB := splitWordsToBytePlanes(andB, nPadded)
		cB := splitWordsToBytePlanes(andC, nPadded)

		ak := make([]field.B128, nAnd)
		bk := make([]field.B128, nAnd)
		ck := make([]field.B128, nAnd)
		for u := range 64 {
			lag := evalNativeLagrange(shiftDom, andDom.Points[64+u])
			lut := buildByteLUT8(lag)
			evalWordsLUT8(ak, &lut, andA)
			evalWordsLUT8(bk, &lut, andB)
			evalWordsLUT8(ck, &lut, andC)
			want := field.MulAddTriple(eqZero, ak, bk, ck)
			got := univariateSkipGFNI(eqLo, eqHi, &aB, &bB, &cB, &mats[u], nChunks)
			assert.Equal(t, want, got, "nAnd=%d u=%d", nAnd, u)
		}
	}
}
