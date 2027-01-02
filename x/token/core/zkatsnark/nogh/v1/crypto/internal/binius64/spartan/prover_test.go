// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package spartan

import (
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func vIdx(seg cs.ValueSegment, idx uint32) cs.ValueIndex {
	return cs.ValueIndex((uint32(seg) << 30) | idx)
}

func sIdx(seg cs.ValueSegment, idx uint32, v cs.ShiftVariant, amt uint8) cs.ShiftedValueIndex {
	return cs.ShiftedValueIndex{
		ValueIndex: vIdx(seg, idx),
		Inner:      cs.Shift{Variant: v, Amount: amt},
		Outer:      cs.Shift{Variant: cs.ShiftSll, Amount: 0},
	}
}

func buildTinyTestCS() (*cs.ConstraintSystem, []uint64, []uint64) {
	a := uint64(0x0123456789abcdef)
	b := uint64(0xfedcba9876543210)
	c := a & b
	d := ((a << 3) ^ b) & (a ^ (b >> 5))
	e := c & d

	sys := &cs.ConstraintSystem{
		Constants: []uint64{0, ^uint64(0)},
		NInOut:    2,
		NPrivate:  4,
		AndConstraints: []cs.AndConstraint{
			{
				// a & b = c
				A: cs.Operand{sIdx(cs.SegmentInOut, 0, cs.ShiftSll, 0)},
				B: cs.Operand{sIdx(cs.SegmentInOut, 1, cs.ShiftSll, 0)},
				C: cs.Operand{sIdx(cs.SegmentPrivate, 0, cs.ShiftSll, 0)},
			},
			{
				// ((a << 3) ^ b) & (a ^ (b >> 5)) = d
				A: cs.Operand{
					sIdx(cs.SegmentInOut, 0, cs.ShiftSll, 3),
					sIdx(cs.SegmentInOut, 1, cs.ShiftSll, 0),
				},
				B: cs.Operand{
					sIdx(cs.SegmentInOut, 0, cs.ShiftSll, 0),
					sIdx(cs.SegmentInOut, 1, cs.ShiftSlr, 5),
				},
				C: cs.Operand{sIdx(cs.SegmentPrivate, 1, cs.ShiftSll, 0)},
			},
			{
				// c & d = e
				A: cs.Operand{sIdx(cs.SegmentPrivate, 0, cs.ShiftSll, 0)},
				B: cs.Operand{sIdx(cs.SegmentPrivate, 1, cs.ShiftSll, 0)},
				C: cs.Operand{sIdx(cs.SegmentPrivate, 2, cs.ShiftSll, 0)},
			},
			{
				// (c ^ c) & all1 = 0
				A: cs.Operand{
					sIdx(cs.SegmentPrivate, 0, cs.ShiftSll, 0),
					sIdx(cs.SegmentPrivate, 0, cs.ShiftSll, 0),
				},
				B: cs.Operand{sIdx(cs.SegmentConstant, 1, cs.ShiftSll, 0)},
				C: cs.Operand{sIdx(cs.SegmentConstant, 0, cs.ShiftSll, 0)},
			},
		},
	}

	return sys, []uint64{a, b}, []uint64{c, d, e, 0}
}

func TestZKProverVerifierRoundTrip(t *testing.T) {
	sys, inout, priv := buildTinyTestCS()
	v, err := Setup(sys, nil, 1, 96)
	require.NoError(t, err)

	p := NewProver(v)
	proof, err := p.Prove(inout, priv, rand.Reader)
	require.NoError(t, err)
	require.NotEmpty(t, proof)

	// Pure-Go verifier MUST accept our pure-Go proof!
	require.NoError(t, v.Verify(inout, proof))

	// Negative 1: wrong public input must be rejected.
	badInOut := append([]uint64(nil), inout...)
	badInOut[0] ^= 1
	require.Error(t, v.Verify(badInOut, proof))

	// Negative 2: flipped proof byte must be rejected.
	badProof := append([]byte(nil), proof...)
	badProof[len(badProof)/2] ^= 0x01
	require.Error(t, v.Verify(inout, badProof))

	// Negative 3: unsatisfied witness must be rejected by prover.
	badPriv := append([]uint64(nil), priv...)
	badPriv[0] ^= 1
	_, err = p.Prove(inout, badPriv, rand.Reader)
	require.Error(t, err)
}

func TestExportGoProofForRust(t *testing.T) {
	dir := os.Getenv("BINIUS64_EXPORT_DIR")
	if dir == "" {
		t.Skip("set BINIUS64_EXPORT_DIR to export pure-Go proof for Rust cross-verification")
	}
	sys, inout, priv := buildTinyTestCS()
	v, err := Setup(sys, nil, 3, 128)
	require.NoError(t, err)
	p := NewProver(v)
	proof, err := p.Prove(inout, priv, rand.Reader)
	require.NoError(t, err)
	require.NoError(t, v.Verify(inout, proof))

	require.NoError(t, os.MkdirAll(dir, 0o750)) //nolint:gosec // test-only export dir from env
	vkBytes := cs.MarshalZKVerifierV2(sys, 3, 128)
	pubBytes := make([]byte, 8*len(inout))
	for i, w := range inout {
		binary.LittleEndian.PutUint64(pubBytes[8*i:8*i+8], w)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vk.bin"), vkBytes, 0o600))   //nolint:gosec // test-only export dir from env
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pub.bin"), pubBytes, 0o600)) //nolint:gosec // test-only export dir from env
	require.NoError(t, os.WriteFile(filepath.Join(dir, "proof.bin"), proof, 0o600))  //nolint:gosec // test-only export dir from env
}

type detReader struct {
	rng *mathrand.ChaCha8
}

func (d *detReader) Read(p []byte) (int, error) {
	return d.rng.Read(p)
}

func TestFastRingSwitchAndSegCSRParity(t *testing.T) {
	sys, inout, priv := buildTinyTestCS()
	vFast, err := Setup(sys, nil, 3, 128)
	require.NoError(t, err)
	require.True(t, vFast.fastRingSwitchStep3, "fastRingSwitchStep3 must be active on compiled CS")

	vSlow := *vFast
	vSlow.fastRingSwitchStep3 = false

	seed := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	proofFast, err := NewProver(vFast).Prove(inout, priv, &detReader{rng: mathrand.NewChaCha8(seed)})
	require.NoError(t, err)
	proofSlow, err := NewProver(&vSlow).Prove(inout, priv, &detReader{rng: mathrand.NewChaCha8(seed)})
	require.NoError(t, err)
	assert.Equal(t, proofSlow, proofFast, "fast RingSwitch Step-3 proof must be bit-identical to symbolic path")

	require.NoError(t, vFast.Verify(inout, proofFast))
	require.NoError(t, vSlow.Verify(inout, proofFast))

	// Verify segCSR.eval matches naive MulConstraints scan on all three segments.
	rng := mathrand.New(mathrand.NewPCG(17, 23))
	rX := make([]field.B128, len(vFast.Outer.MulConstraints))
	for i := range rX {
		rX[i] = field.B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
	}
	lambda := field.B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
	lambdaSq := lambda.Square()

	cases := []struct {
		name string
		seg  WitnessSegment
		csr  *segCSR
		size int
	}{
		{"public", SegPublic, &vFast.segPublic, vFast.Outer.NPublic},
		{"precommit", SegPrecommit, &vFast.segPrecommit, 1 << uint(vFast.OracleSpecs[0].LogMsgLen())},
		{"private", SegPrivate, &vFast.segPrivate, 1 << uint(vFast.OracleSpecs[2].LogMsgLen())},
	}
	for _, tc := range cases {
		vals := make([]field.B128, tc.size)
		for i := range vals {
			vals[i] = field.B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}
		var nA, nB, nC field.B128
		for i, mc := range vFast.Outer.MulConstraints {
			w := rX[i]
			for _, idx := range mc.A {
				if idx.Seg == tc.seg {
					nA = nA.Add(w.Mul(vals[idx.Index]))
				}
			}
			for _, idx := range mc.B {
				if idx.Seg == tc.seg {
					nB = nB.Add(w.Mul(vals[idx.Index]))
				}
			}
			for _, idx := range mc.C {
				if idx.Seg == tc.seg {
					nC = nC.Add(w.Mul(vals[idx.Index]))
				}
			}
		}
		want := nA.Add(lambda.Mul(nB)).Add(lambdaSq.Mul(nC))
		got := tc.csr.eval(rX, vals, lambda, lambdaSq)
		assert.Equal(t, want, got, "segCSR mismatch for %s", tc.name)
	}
}
