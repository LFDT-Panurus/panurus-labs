// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package inner

import (
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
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
