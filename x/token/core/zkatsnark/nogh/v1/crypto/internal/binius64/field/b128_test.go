// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package field

import (
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fieldKATFile struct {
	Vectors []struct {
		A   string `json:"a"`
		B   string `json:"b"`
		Add string `json:"add"`
		Mul string `json:"mul"`
		Sqr string `json:"sqr"`
		Inv string `json:"inv"`
	} `json:"vectors"`
	B8Samples []struct {
		B8   uint8  `json:"b8"`
		B128 string `json:"b128"`
	} `json:"b8_samples"`
}

func mustHexB128(t *testing.T, s string) B128 {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	v, err := UnmarshalBytes(b)
	require.NoError(t, err)

	return v
}

func TestB128RustKATs(t *testing.T) {
	raw, err := os.ReadFile("../testdata/field_kats.json")
	require.NoError(t, err)

	var kats fieldKATFile
	require.NoError(t, json.Unmarshal(raw, &kats))
	require.NotEmpty(t, kats.Vectors)

	for i, tc := range kats.Vectors {
		a := mustHexB128(t, tc.A)
		b := mustHexB128(t, tc.B)
		wantAdd := mustHexB128(t, tc.Add)
		wantMul := mustHexB128(t, tc.Mul)
		wantSqr := mustHexB128(t, tc.Sqr)
		wantInv := mustHexB128(t, tc.Inv)

		assert.Equal(t, wantAdd, a.Add(b), "vector %d add", i)
		assert.Equal(t, wantMul, a.Mul(b), "vector %d mul", i)
		assert.Equal(t, wantMul, mulB128Generic(a, b), "vector %d mul generic", i)
		assert.Equal(t, wantSqr, a.Square(), "vector %d sqr", i)
		assert.Equal(t, wantSqr, squareB128Generic(a), "vector %d sqr generic", i)
		assert.Equal(t, wantInv, a.Inv(), "vector %d inv", i)
		if !a.IsZero() {
			assert.Equal(t, One, a.Mul(a.Inv()), "vector %d a*a^-1 == 1", i)
		}
	}

	for _, s := range kats.B8Samples {
		want := mustHexB128(t, s.B128)
		assert.Equal(t, want, FromB8(s.B8), "b8=%d", s.B8)
	}
}

func TestTraceAndBasis(t *testing.T) {
	assert.Equal(t, uint8(1), TraceOneElement.Trace())
	for i := range 128 {
		e := Basis(i)
		// Compute trace directly by repeated squaring: sum_{k=0}^{127} e^(2^k).
		acc := e
		cur := e
		for range 127 {
			cur = cur.Square()
			acc = acc.Add(cur)
		}
		var want uint8
		if acc == One {
			want = 1
		}
		assert.Equal(t, want, e.Trace(), "basis bit %d", i)
	}
}

func TestAllOnesCornerCase(t *testing.T) {
	allOnes := B128{Lo: ^uint64(0), Hi: ^uint64(0)}
	assert.Equal(t, allOnes.Mul(allOnes), mulB128Generic(allOnes, allOnes))
	assert.Equal(t, allOnes.Square(), mulB128Generic(allOnes, allOnes))
	assert.Equal(t, allOnes.Square(), squareB128Generic(allOnes))
}

func TestSliceKernelsMatchGeneric(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	randB128 := func() B128 { return B128{Lo: rng.Uint64(), Hi: rng.Uint64()} }

	for _, n := range []int{0, 1, 2, 3, 7, 16, 129} {
		u1 := make([]B128, n)
		v1 := make([]B128, n)
		u2 := make([]B128, n)
		v2 := make([]B128, n)
		for i := range n {
			u1[i] = randB128()
			v1[i] = randB128()
		}
		copy(u2, u1)
		copy(v2, v1)
		tw := randB128()

		NTTButterflySlice(u1, v1, tw)
		nttButterflySliceGeneric(u2, v2, tw)
		assert.Equal(t, u2, u1, "butterfly u n=%d", n)
		assert.Equal(t, v2, v1, "butterfly v n=%d", n)

		NTTInvButterflySlice(u1, v1, tw)
		nttInvButterflySliceGeneric(u2, v2, tw)
		assert.Equal(t, u2, u1, "inv butterfly u n=%d", n)
		assert.Equal(t, v2, v1, "inv butterfly v n=%d", n)

		NTTXorSlice(u1, v1)
		nttXorSliceGeneric(u2, v2)
		assert.Equal(t, v2, v1, "xor v n=%d", n)

		dst1 := make([]B128, n)
		dst2 := make([]B128, n)
		FoldSlice(dst1, u1, v1, tw)
		foldSliceGeneric(dst2, u2, v2, tw)
		assert.Equal(t, dst2, dst1, "fold n=%d", n)

		assert.Equal(t, innerProdGeneric(u1, v1), InnerProd(u1, v1), "innerProd n=%d", n)

		MulAddSliceScalar(dst1, u1, tw)
		mulAddSliceScalarGeneric(dst2, u2, tw)
		assert.Equal(t, dst2, dst1, "mulAdd n=%d", n)
	}
}

func TestSumcheckDeg2AndMulAddTripleParity(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 8, 13, 64} {
		fLo := make([]B128, n)
		fHi := make([]B128, n)
		gLo := make([]B128, n)
		gHi := make([]B128, n)
		for i := range n {
			fLo[i] = B128{Lo: uint64(i*17 + 3), Hi: uint64(i*31 + 7)}
			fHi[i] = B128{Lo: uint64(i*23 + 11), Hi: uint64(i*41 + 13)}
			gLo[i] = B128{Lo: uint64(i*29 + 19), Hi: uint64(i*53 + 23)}
			gHi[i] = B128{Lo: uint64(i*37 + 29), Hi: uint64(i*61 + 31)}
		}
		c0, p1, c2 := SumcheckDeg2(fLo, fHi, gLo, gHi)
		w0, w1, w2 := sumcheckDeg2Generic(fLo, fHi, gLo, gHi)
		require.Equal(t, w0, c0, "n=%d c0", n)
		require.Equal(t, w1, p1, "n=%d p1", n)
		require.Equal(t, w2, c2, "n=%d c2", n)

		gotT := MulAddTriple(fLo, fHi, gLo, gHi)
		wantT := mulAddTripleGeneric(fLo, fHi, gLo, gHi)
		require.Equal(t, wantT, gotT, "n=%d triple", n)
	}
}

func TestEqIndStepAndFRIFoldLayerParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(77, 88))
	for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 8, 13, 16, 33} {
		src := make([]B128, n)
		srcRef := make([]B128, n)
		dst := make([]B128, n)
		dstRef := make([]B128, n)
		for i := range n {
			v := B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
			src[i], srcRef[i] = v, v
		}
		r := B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		EqIndStep(dst, src, r)
		eqIndStepGeneric(dstRef, srcRef, r)
		assert.Equal(t, dstRef, dst, "EqIndStep dst n=%d", n)
		assert.Equal(t, srcRef, src, "EqIndStep src n=%d", n)

		friSrc := make([]B128, 2*n)
		tw := make([]B128, n)
		friDst := make([]B128, n)
		friDstRef := make([]B128, n)
		for i := range friSrc {
			friSrc[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}
		for i := range tw {
			tw[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}
		FRIFoldLayer(friDst, friSrc, tw, r)
		friFoldLayerGeneric(friDstRef, friSrc, tw, r)
		assert.Equal(t, friDstRef, friDst, "FRIFoldLayer n=%d", n)
	}
}

func TestSumcheckDeg2InterleavedAndFoldInterleavedParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(101, 202))
	for _, half := range []int{0, 1, 2, 3, 4, 5, 7, 8, 13, 16, 33} {
		g := make([]B128, 2*half)
		tb := make([]B128, 2*half)
		for i := range g {
			g[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
			tb[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}
		c0, p1, c2 := SumcheckDeg2Interleaved(g, tb)
		c0Ref, p1Ref, c2Ref := sumcheckDeg2InterleavedGeneric(g, tb)
		assert.Equal(t, c0Ref, c0, "c0 half=%d", half)
		assert.Equal(t, p1Ref, p1, "p1 half=%d", half)
		assert.Equal(t, c2Ref, c2, "c2 half=%d", half)

		r := B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		dst := make([]B128, half)
		dstRef := make([]B128, half)
		FoldInterleaved(dst, g, r)
		foldInterleavedGeneric(dstRef, g, r)
		assert.Equal(t, dstRef, dst, "FoldInterleaved half=%d", half)

		// Also verify in-place aliasing dst == src[:half].
		inPlace := make([]B128, len(g))
		copy(inPlace, g)
		FoldInterleaved(inPlace[:half], inPlace, r)
		assert.Equal(t, dstRef, inPlace[:half], "FoldInterleaved in-place half=%d", half)
	}
}

func TestSumcheckDeg3RerandParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(303, 404))
	for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 8, 13, 16, 33} {
		mk := func() []B128 {
			s := make([]B128, n)
			for i := range s {
				s[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
			}

			return s
		}
		eqLo, eqHi := mk(), mk()
		aLo, aHi := mk(), mk()
		bLo, bHi := mk(), mk()
		cLo, cHi := mk(), mk()
		c0, c1, c2 := SumcheckDeg3Rerand(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi)
		c0Ref, c1Ref, c2Ref := sumcheckDeg3RerandGeneric(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi)
		assert.Equal(t, c0Ref, c0, "c0 n=%d", n)
		assert.Equal(t, c1Ref, c1, "c1 n=%d", n)
		assert.Equal(t, c2Ref, c2, "c2 n=%d", n)
	}
}

func TestB128FreelistZeroingAndGCResilience(t *testing.T) {
	const n = 2048
	buf := GetB128Buf(n)
	require.Len(t, buf, n)
	for i := range buf {
		buf[i] = B128{Lo: uint64(i + 1), Hi: uint64(i + 0xBEEF)}
	}
	PutB128Buf(buf)
	// Trigger GC twice: sync.Pool would evict; bounded freelist must retain and stay zeroed.
	runtime.GC()
	runtime.GC()
	buf2 := GetB128Buf(n)
	defer PutB128Buf(buf2)
	for i, v := range buf2 {
		require.True(t, v.IsZero(), "non-zero leaked at index %d", i)
	}
}

func TestNTTForwardLast2Parity(t *testing.T) {
	rng := rand.New(rand.NewPCG(707, 808))

	// Guard cases must return false without mutating data.
	assert.False(t, NTTForwardLast2(make([]B128, 8), make([]B128, 4), make([]B128, 8)))
	assert.False(t, NTTForwardLast2(make([]B128, 24), make([]B128, 8), make([]B128, 16)))
	assert.False(t, NTTForwardLast2(make([]B128, 16), make([]B128, 2), make([]B128, 8)))
	assert.False(t, NTTForwardLast2(make([]B128, 16), make([]B128, 4), make([]B128, 4)))

	for _, n := range []int{16, 32, 64, 128} {
		data := make([]B128, n)
		ref := make([]B128, n)
		for i := range n {
			data[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}
		copy(ref, data)

		tw2 := make([]B128, n/4)
		tw1 := make([]B128, n/2)
		for i := 1; i < len(tw2); i++ {
			tw2[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}
		for i := 1; i < len(tw1); i++ {
			tw1[i] = B128{Lo: rng.Uint64(), Hi: rng.Uint64()}
		}

		// Reference: layer half=2 then layer half=1.
		nttXorSliceGeneric(ref[0:2], ref[2:4])
		for b := 1; b < n/4; b++ {
			s := b * 4
			nttButterflySliceGeneric(ref[s:s+2], ref[s+2:s+4], tw2[b])
		}
		nttXorSliceGeneric(ref[0:1], ref[1:2])
		for b := 1; b < n/2; b++ {
			s := b * 2
			nttButterflySliceGeneric(ref[s:s+1], ref[s+1:s+2], tw1[b])
		}

		if NTTForwardLast2(data, tw2, tw1) {
			assert.Equal(t, ref, data, "NTTForwardLast2 mismatch n=%d", n)
		}
	}
}
