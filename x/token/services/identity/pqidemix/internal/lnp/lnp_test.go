/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"math"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// schoolbookMulModQ computes exact negacyclic product a * b in Z_Q[X]/(X^64+1),
// centered in [-(Q-1)/2, (Q-1)/2], using math/big as an independent reference.
func schoolbookMulModQ(a, b *Poly) Poly {
	var t [2 * D]big.Int
	var prod big.Int
	for i := range D {
		for j := range D {
			prod.Mul(big.NewInt(a[i]), big.NewInt(b[j]))
			t[i+j].Add(&t[i+j], &prod)
		}
	}
	qBig := big.NewInt(Q)
	halfQ := big.NewInt((Q - 1) >> 1)
	var out Poly
	var diff, rem big.Int
	for i := range D {
		diff.Sub(&t[i], &t[D+i])
		rem.Mod(&diff, qBig) // in [0, Q)
		if rem.Cmp(halfQ) > 0 {
			rem.Sub(&rem, qBig)
		}
		out[i] = rem.Int64()
	}

	return out
}

func TestParamsSanity(t *testing.T) {
	// 2 * Inv2 == 1 mod Q
	bigQ := big.NewInt(Q)
	var tmp big.Int
	tmp.Mul(big.NewInt(2), big.NewInt(Inv2))
	tmp.Mod(&tmp, bigQ)
	assert.Equal(t, int64(1), tmp.Int64())

	// 4 * Inv4 == 1 mod Q
	tmp.Mul(big.NewInt(4), big.NewInt(Inv4))
	tmp.Mod(&tmp, bigQ)
	assert.Equal(t, int64(1), tmp.Int64())

	// ModP * PInv == 1 mod Q
	tmp.Mul(big.NewInt(ModP), big.NewInt(PInv))
	tmp.Mod(&tmp, bigQ)
	assert.Equal(t, int64(1), tmp.Int64())

	// M * Gamma == Q - 1
	assert.Equal(t, QMinus1, M*Gamma)

	// Montgomery inverse: p * pinvNeg == -1 mod 2^64
	for i := range 3 {
		assert.Equal(t, ^uint64(0), moduliPU[i]*moduliMontPInvNeg[i])
	}
}

func TestCRTRoundTrip(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x42

	cases := []Poly{
		{}, // zero
		{1},
		{-1},
		{(Q - 1) / 2, -(Q - 1) / 2, 123456789, -987654321},
	}

	var rnd Poly
	PolyUrandom(&rnd, Q, Log2Q, seed, 1)
	PolyRedC(&rnd, &rnd, Q)
	cases = append(cases, rnd)

	for idx, tc := range cases {
		var crt CRTPoly
		var got Poly
		PolyToCRT(&crt, &tc)
		CRTFromPoly(&got, &crt)
		assert.Equal(t, tc, got, "case %d", idx)
	}
}

func TestCRTMulAddMatchesSchoolbook(t *testing.T) {
	var seed [32]byte
	seed[0] = 0xA5
	seed[31] = 0x5A

	var a, b, c, d Poly
	PolyUrandom(&a, Q, Log2Q, seed, 10)
	PolyRedC(&a, &a, Q)
	PolyUrandom(&b, Q, Log2Q, seed, 11)
	PolyRedC(&b, &b, Q)
	PolyUrandom(&c, Q, Log2Q, seed, 12)
	PolyRedC(&c, &c, Q)
	PolyUrandom(&d, Q, Log2Q, seed, 13)
	PolyRedC(&d, &d, Q)

	var ca, cb, cc, cd, acc CRTPoly
	PolyToCRT(&ca, &a)
	PolyToCRT(&cb, &b)
	PolyToCRT(&cc, &c)
	PolyToCRT(&cd, &d)

	CRTMulAdd(&acc, &ca, &cb)
	CRTMulAdd(&acc, &cc, &cd)

	var got Poly
	CRTFromPoly(&got, &acc)

	ref1 := schoolbookMulModQ(&a, &b)
	ref2 := schoolbookMulModQ(&c, &d)
	var expected Poly
	for i := range D {
		expected[i] = redC(ref1[i]+ref2[i], Q)
	}
	assert.Equal(t, expected, got)
}

func TestAsmVsGenericCRTPolyMAC(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x11

	var a, b Poly
	PolyUrandom(&a, Q, Log2Q, seed, 1)
	PolyUrandom(&b, Q, Log2Q, seed, 2)

	var ca, cb, acc CRTPoly
	PolyToCRT(&ca, &a)
	PolyToCRT(&cb, &b)
	CRTMulAdd(&acc, &ca, &cb)
	var got Poly
	CRTFromPoly(&got, &acc)

	// Reference 64-bit generic path.
	var caGen, cbGen, accGen CRTPoly
	for pi := range 3 {
		p := ModuliP[pi]
		for j := range D {
			caGen[pi][j] = int64(modPos(a[j], p)) //nolint:gosec // bounded < p < 2^46
			cbGen[pi][j] = int64(modPos(b[j], p)) //nolint:gosec // bounded < p < 2^46
		}
		nttForward(&caGen[pi], pi)
		nttForward(&cbGen[pi], pi)
		crtPolyMACGeneric(&accGen[pi], &caGen[pi], &cbGen[pi], moduliPU[pi], moduliMontPInvNeg[pi])
	}
	var r [3][D]uint64
	for pi := range 3 {
		nttInverseScaled(&r[pi], &accGen[pi], pi, moduliINTTKD64U[pi])
	}
	var want Poly
	for j := range D {
		var sumModQ uint64
		var z float64
		for pi := range 3 {
			p := ModuliP[pi]
			pHalf := (p - 1) >> 1
			x := int64(r[pi][j]) //nolint:gosec // r[pi][j] < p < 2^46
			if x > pHalf {
				x -= p
			}
			term := mulMod(uint64(PpModQ[pi]), modPos(x, Q), uint64(Q)) //nolint:gosec // PpModQ[pi] > 0
			sumModQ = addMod(sumModQ, term, uint64(Q))
			z += float64(x) / float64(p)
		}
		roundZ := int64(z + 0.5)
		if z < 0 {
			roundZ = int64(z - 0.5)
		}
		subTerm := mulMod(modPos(PModQ, Q), modPos(roundZ, Q), uint64(Q))
		val := int64(subMod(sumModQ, subTerm, uint64(Q))) //nolint:gosec // bounded < Q < 2^50
		if val > (Q-1)>>1 {
			val -= Q
		}
		want[j] = val
	}
	assert.Equal(t, want, got)

	// Verify szAcc4RowsBlock and dotFromBits match their generic implementations.
	const ncols = 64
	const nbytes = ncols / 8
	var g0, g1, g2, g3 [ncols]int64
	var a0, a1, a2, a3 [ncols]int64
	var sFlat [ncols]int64
	var pBits, nBits [nbytes]byte
	for b := range nbytes {
		pBits[b] = 0xA5 ^ byte((b*17)&0xff)
		nBits[b] = 0x3C ^ byte((b*29)&0xff)
	}
	for j := range ncols {
		sFlat[j] = int64(j*13 - 200)
		g0[j], a0[j] = int64(j*7), int64(j*7)
		g1[j], a1[j] = int64(-j*3), int64(-j*3)
	}
	bitsBlock := append(append([]byte(nil), pBits[:]...), nBits[:]...)
	s0, s1, s2, s3 := []int64{1234567890123}, []int64{-9876543210987}, []int64{42}, []int64{-1}
	szAcc4RowsBlock(a0[:], a1[:], a2[:], a3[:], bitsBlock, 2*nbytes, nbytes, 0, nbytes, s0, s1, s2, s3)
	szAcc4RowsBlockGeneric(g0[:], g1[:], g2[:], g3[:], bitsBlock, 2*nbytes, nbytes, 0, nbytes, s0, s1, s2, s3)
	assert.Equal(t, g0, a0)
	assert.Equal(t, g1, a1)
	assert.Equal(t, g2, a2)
	assert.Equal(t, g3, a3)
	assert.Equal(t, dotFromBitsGeneric(sFlat[:], pBits[:], nBits[:]), dotFromBits(sFlat[:], pBits[:], nBits[:]))
}

func TestRNGAndShake128(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	// Chunked vs single-shot Urandom must be bit-identical.
	var r1, r2 RNG
	r1.Init(seed, 42)
	r2.Init(seed, 42)

	whole := make([]byte, 100)
	r1.Urandom(whole)

	chunked := make([]byte, 100)
	r2.Urandom(chunked[:3])
	r2.Urandom(chunked[3:19])
	r2.Urandom(chunked[19:32])
	r2.Urandom(chunked[32:33])
	r2.Urandom(chunked[33:])
	assert.Equal(t, whole, chunked)

	// ReinitDom must match fresh Init with same (seed, dom).
	r1.ReinitDom(seed, 123456)
	var r3 RNG
	r3.Init(seed, 123456)
	b1 := make([]byte, 64)
	b3 := make([]byte, 64)
	r1.Urandom(b1)
	r3.Urandom(b3)
	assert.Equal(t, b3, b1)

	// BrandomK1 produces values in {-1, 0, 1} for both aligned and unaligned lengths.
	for _, n := range []int{1, 7, 8, 13, 64, 256} {
		out := make([]int8, n)
		r1.BrandomK1(out)
		for _, v := range out {
			assert.True(t, v >= -1 && v <= 1, "val=%d", v)
		}
	}

	// Shake128 Clone produces identical independent streams.
	s := NewShake128()
	s.Absorb([]byte("panurus-lnp-prefix"))
	sClone := s.Clone()

	s.Absorb([]byte("-branch-a"))
	sClone.Absorb([]byte("-branch-a"))
	outA := make([]byte, 32)
	outB := make([]byte, 32)
	s.Squeeze(outA)
	sClone.Squeeze(outB)
	assert.Equal(t, outA, outB)

	s2 := NewShake128()
	s2.Absorb([]byte("panurus-lnp-prefix"))
	s3 := s2.Clone()
	s2.Absorb([]byte("-x"))
	s3.Absorb([]byte("-y"))
	s2.Squeeze(outA)
	s3.Squeeze(outB)
	assert.NotEqual(t, outA, outB)
}

func TestCoderRoundTripAndErrors(t *testing.T) {
	hdr := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	uVals := []int64{0, 1, 12288, 6144, 42, Q - 1, Q / 2}
	gVals := []int64{0, 1, -1, 123456, -654321, 1 << 20, -(1 << 20), 10000000}
	hVals := []int64{0, 1, -1, 2, -2, 3, -3, 7, -8, 0, 1}

	buf := make([]byte, 512)
	enc := NewEncoder(buf)
	enc.Bytes(hdr)
	enc.Urandom3(uVals, Q, Log2Q)
	enc.Grandom3(gVals, Log2Stdev3)
	enc.Ghint3(hVals)
	n := enc.End()
	require.Positive(t, n)
	require.NoError(t, enc.Err())

	// Verify Grandom3NBits matches actual bits written by Grandom3.
	gBuf := make([]byte, 256)
	gEnc := NewEncoder(gBuf)
	gEnc.Grandom3(gVals, Log2Stdev3)
	assert.Equal(t, Grandom3NBits(gVals, Log2Stdev3), gEnc.Offset())

	dec := NewDecoder(buf[:n])
	gotHdr := make([]byte, len(hdr))
	require.NoError(t, dec.Bytes(gotHdr))
	assert.Equal(t, hdr, gotHdr)

	gotU := make([]int64, len(uVals))
	require.NoError(t, dec.Urandom3(gotU, Q, Log2Q))
	assert.Equal(t, uVals, gotU)

	gotG := make([]int64, len(gVals))
	require.NoError(t, dec.Grandom3(gotG, Log2Stdev3))
	assert.Equal(t, gVals, gotG)

	gotH := make([]int64, len(hVals))
	require.NoError(t, dec.Ghint3(gotH))
	assert.Equal(t, hVals, gotH)

	require.NoError(t, dec.End())
	assert.Equal(t, n*8, dec.Offset())

	// Truncated buffer must fail.
	decTrunc := NewDecoder(buf[:n-1])
	require.NoError(t, decTrunc.Bytes(gotHdr))
	require.NoError(t, decTrunc.Urandom3(gotU, Q, Log2Q))
	require.NoError(t, decTrunc.Grandom3(gotG, Log2Stdev3))
	_ = decTrunc.Ghint3(gotH)
	require.Error(t, decTrunc.End())

	// Value >= modulus must fail.
	badBuf := make([]byte, 8)
	badEnc := NewEncoder(badBuf)
	badEnc.Urandom3([]int64{ModP}, ModP+1, LogModP)
	badN := badEnc.End()
	require.Positive(t, badN)
	badDec := NewDecoder(badBuf[:badN])
	outBad := make([]int64, 1)
	assert.Error(t, badDec.Urandom3(outBad, ModP, LogModP))
}

func TestPolyAutoAndAutostable(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x33

	var a, b, autoA, autoB, autoAutoA Poly
	PolyUrandom(&a, Q, Log2Q, seed, 1)
	PolyRedC(&a, &a, Q)
	PolyUrandom(&b, Q, Log2Q, seed, 2)
	PolyRedC(&b, &b, Q)

	// Involution: sigma(sigma(a)) == a (including in-place).
	PolyAuto(&autoA, &a)
	PolyAuto(&autoAutoA, &autoA)
	assert.Equal(t, a, autoAutoA)

	inPlace := a
	PolyAuto(&inPlace, &inPlace)
	assert.Equal(t, autoA, inPlace)

	// Ring homomorphism: sigma(a * b) == sigma(a) * sigma(b).
	PolyAuto(&autoB, &b)
	ab := schoolbookMulModQ(&a, &b)
	var autoAB Poly
	PolyAuto(&autoAB, &ab)
	autoAautoB := schoolbookMulModQ(&autoA, &autoB)
	assert.Equal(t, autoAB, autoAautoB)

	// Autostable challenge: PolyAuto(c) == c and |c[i]| <= Omega.
	var c, autoC Poly
	PolyUrandomAutostable(&c, Omega, OmegaBits, seed, 7)
	PolyAuto(&autoC, &c)
	assert.Equal(t, c, autoC)
	assert.LessOrEqual(t, PolyLInf(&c), int64(Omega))
}

func TestPolyUrandomBndAndNorms(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x55

	var p Poly
	PolyUrandomBnd(&p, -2, 2, seed, 0)
	for i := range D {
		assert.True(t, p[i] >= -2 && p[i] <= 2)
	}
	assert.LessOrEqual(t, PolyLInf(&p), int64(2))
	assert.LessOrEqual(t, PolyL2Sqr(&p), uint64(D*4))
}

func TestDCompress(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x88

	var r Poly
	PolyUrandom(&r, Q, Log2Q, seed, 1)
	PolyRedC(&r, &r, Q)
	// Include edge values 0, Q-1, -(Q-1)/2, GammaBy2, -GammaBy2.
	r[0] = 0
	r[1] = -1
	r[2] = GammaBy2
	r[3] = -GammaBy2
	r[4] = GammaBy2 + 1

	var r1, r0 Poly
	DCompressDecompose(&r1, &r0, &r)
	for i := range D {
		// r1 * Gamma + r0 == r (mod Q)
		lhs := modPos(r1[i]*Gamma+r0[i], Q)
		rhs := modPos(r[i], Q)
		assert.Equal(t, rhs, lhs, "coeff %d", i)
		assert.True(t, r0[i] >= -GammaBy2-1 && r0[i] <= GammaBy2, "r0[%d]=%d", i, r0[i])
		assert.True(t, r1[i] >= 0 && r1[i] < M, "r1[%d]=%d", i, r1[i])
	}

	// UseGhint with zero hint must recover r1.
	var zero, got Poly
	DCompressUseGhint(&got, &zero, &r)
	assert.Equal(t, r1, got)

	// Power2Round: |r_pos - r1*2^DCompD| <= 2^(DCompD-1).
	var p2r Poly
	DCompressPower2Round(&p2r, &r)
	for i := range D {
		v := int64(modPos(r[i], Q)) //nolint:gosec // bounded modular residue < 2^50
		diff := v - (p2r[i] << DCompD)
		assert.True(t, diff > -Pow2DBy2 && diff <= Pow2DBy2, "coeff %d diff=%d", i, diff)
	}
}

func TestRpHelpersAndFalconDecodePK(t *testing.T) {
	// EncAttrs: 5 attributes of 32 bytes.
	attrs := make([]byte, NAttrs*AttrLen)
	for i := range attrs {
		attrs[i] = byte((i*37 + 13) & 0xff)
	}
	polys := make([]Poly, NAttrs)
	EncAttrs(polys, attrs)
	for i := range polys {
		for j := range D {
			assert.True(t, polys[i][j] >= -7 && polys[i][j] <= 8)
		}
		assert.LessOrEqual(t, PolyL2Sqr(&polys[i]), uint64(64*64))
	}

	// DecVecModP round-trip.
	var redPolys [ComRows]Poly
	for i := range ComRows {
		PolyRedP(&redPolys[i], &polys[i], ModP)
	}
	encBuf := make([]byte, NymLen)
	enc := NewEncoder(encBuf)
	for i := range ComRows {
		enc.Urandom3(redPolys[i][:], ModP, LogModP)
	}
	n := enc.End()
	require.Equal(t, NymLen, n)

	decPolys := make([]Poly, ComRows)
	readN, err := DecVecModP(decPolys, encBuf)
	require.NoError(t, err)
	assert.Equal(t, NymLen, readN)
	for i := range ComRows {
		assert.Equal(t, polys[i], decPolys[i])
	}

	// PolyMulModP: X^63 * X == -1.
	var x, x63, prod Poly
	x[1] = 1
	x63[D-1] = 1
	PolyMulModP(&prod, &x63, &x)
	var negOne Poly
	negOne[0] = -1
	assert.Equal(t, negOne, prod)

	// FalconDecodePK: encode a synthetic 512-coeff polynomial h and verify
	// B2 * aut(s) == aut(h * s) in Z_12289[Y]/(Y^512+1).
	var h [512]uint16
	for i := range 512 {
		h[i] = uint16((i*7919 + 17) % int(ModP))
	}
	pk := encodeFalcon512PK(h)

	b2, err := FalconDecodePK(pk)
	require.NoError(t, err)

	// Random s in Z_12289[Y]/(Y^512+1).
	var s [512]int64
	for i := range 512 {
		s[i] = int64((i*131)%11) - 5
	}

	// Compute h * s mod (Y^512 + 1, 12289) directly.
	var hsFull [1024]int64
	for i := range 512 {
		for j := range 512 {
			hsFull[i+j] += int64(h[i]) * s[j]
		}
	}
	var hs [512]int64
	for i := range 512 {
		hs[i] = redC(hsFull[i]-hsFull[512+i], ModP)
	}

	// Split s into 8 degree-64 polys via poly_toisoring.
	var sVec [8]Poly
	for i := range 8 {
		for j := range D {
			sVec[i][j] = s[8*j+i]
		}
	}

	// Compute B2 * sVec in R_p^8 and compare with aut(h * s).
	for i := range 8 {
		var rowSum Poly
		for l := range 8 {
			var term Poly
			PolyMulModP(&term, &b2[i][l], &sVec[l])
			for j := range D {
				rowSum[j] = redC(rowSum[j]+term[j], ModP)
			}
		}
		var expected Poly
		for j := range D {
			expected[j] = hs[8*j+i]
		}
		assert.Equal(t, expected, rowSum, "row %d", i)
	}

	// Malformed Falcon pubkeys must be rejected.
	_, err = FalconDecodePK(pk[:896])
	require.Error(t, err)

	badHdr := append([]byte(nil), pk...)
	badHdr[0] = 0x0A
	_, err = FalconDecodePK(badHdr)
	require.Error(t, err)

	badCoeff := h
	badCoeff[100] = uint16(ModP)
	_, err = FalconDecodePK(encodeFalcon512PK(badCoeff))
	assert.Error(t, err)
}

func encodeFalcon512PK(h [512]uint16) []byte {
	out := make([]byte, 897)
	out[0] = 0x09
	pos := 1
	var acc uint32
	accLen := 0
	for _, w := range h {
		acc = (acc << 14) | uint32(w)
		accLen += 14
		for accLen >= 8 {
			accLen -= 8
			out[pos] = byte((acc >> uint(accLen)) & 0xff)
			pos++
		}
	}
	if accLen > 0 {
		out[pos] = byte((acc << uint(8-accLen)) & 0xff)
	}

	return out
}

func TestCoderGrandom3OverflowAndPolyLInfMinInt64(t *testing.T) {
	// With log2o = 61, ao = 1<<62; nones = 3 gives z1 = 2, so ao*z1 = 2^63 overflows int64.
	// Bitstream: 3 ones, 1 zero, then 62 zero bits (9 bytes total).
	buf := make([]byte, 16)
	buf[0] = 0x07 // bits 0,1,2 = 1; bit 3 = 0
	var out [1]int64
	dec := NewDecoder(buf)
	err := dec.Grandom3(out[:], 61)
	require.Error(t, err, "Grandom3 must reject signed int64 overflow")

	// PolyLInf must not treat math.MinInt64 as negative/smaller than 0.
	var p Poly
	p[0] = -1 << 63
	assert.Equal(t, int64(1<<63-1), PolyLInf(&p))
}

func TestRNGWipeResetsInit(t *testing.T) {
	var seed1, seed2 [32]byte
	for i := range 32 {
		seed1[i] = byte(i + 1)
		seed2[i] = byte(0x80 + i)
	}

	var rng RNG
	rng.Init(seed1, 7)
	var b1 [64]byte
	rng.Urandom(b1[:])
	rng.Wipe()

	// ReinitDom after Wipe must initialize with seed2, not reuse wiped/old key schedule.
	rng.ReinitDom(seed2, 9)
	var got [64]byte
	rng.Urandom(got[:])

	var fresh RNG
	fresh.Init(seed2, 9)
	var want [64]byte
	fresh.Urandom(want[:])
	fresh.Wipe()
	rng.Wipe()

	assert.Equal(t, want, got)
}

func TestPolyToCRTOutOfRange(t *testing.T) {
	var src Poly
	minP := min(ModuliP[0], min(ModuliP[1], ModuliP[2]))
	src[0] = 5*minP + 17
	src[1] = -5*minP - 23
	src[2] = 1 << 60
	src[3] = -(1 << 60)

	var got, want CRTPoly
	PolyToCRT(&got, &src)
	polyToCRTGeneric(&want, &src)
	assert.Equal(t, want, got)
}

func TestRejOnetimeMatchesRejStandard(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x5a
	var r1, r2 RNG
	r1.Init(seed, 1)
	r2.Init(seed, 1)
	defer r1.Wipe()
	defer r2.Wipe()

	var v, zPos, zNeg [1]Poly
	v[0][0] = 300
	zPos[0][0] = 1000  // <zPos, v> = +300000 >= 0
	zNeg[0][0] = -1000 // <zNeg, v> = -300000 < 0

	const (
		scM     = 1.75
		stdevSq = int64(250000)
	)
	for range 200 {
		got := RejOnetime(zPos[:], v[:], scM, stdevSq, &r1)
		want := RejStandard(zPos[:], v[:], scM, stdevSq, &r2)
		assert.Equal(t, want, got, "RejOnetime must match RejStandard when <z,v> >= 0")
	}
	for range 50 {
		got := RejOnetime(zNeg[:], v[:], scM, stdevSq, &r1)
		_ = RejStandard(zNeg[:], v[:], scM, stdevSq, &r2)
		assert.False(t, got, "RejOnetime must reject when <z,v> < 0")
	}
	// Verify RNG stream advancement is identical regardless of sign branch.
	var tail1, tail2 [32]byte
	r1.Urandom(tail1[:])
	r2.Urandom(tail2[:])
	assert.Equal(t, tail2, tail1)
}

func TestRemPosQ(t *testing.T) {
	cases := []int64{
		0, 1, -1,
		Q - 1, Q, Q + 1,
		-Q + 1, -Q, -Q - 1,
		2*Q - 1, 2 * Q, -2 * Q,
		256*Q - 1, -256 * Q,
		(int64(1) << 62), -(int64(1) << 62),
		math.MaxInt64, math.MinInt64,
	}
	for _, x := range cases {
		got := remPosQ(x)
		require.GreaterOrEqual(t, got, int64(0), "remPosQ(%d)", x)
		assert.Equal(t, modPos(x, Q), uint64(got), "remPosQ(%d)", x) //nolint:gosec // got >= 0 verified above
	}
}

func TestP0NTTDotToPolyModPMatchesSchoolbook(t *testing.T) {
	var rng RNG
	rng.Init([32]byte{0x42, 0x99}, 1)
	defer rng.Wipe()

	const cols = 1 + ComRho
	for trial := range 25 {
		var a [cols]Poly
		var b [cols]Poly
		var aNTT [cols][D]int64
		var bNTT [cols][D]int64
		for c := range cols {
			for j := range D {
				a[c][j] = int64(rng.UrandomU64()%uint64(ModP)) - (ModP-1)/2
				if c == 0 {
					b[c][j] = int64(rng.UrandomU64()%uint64(ModP)) - (ModP-1)/2
				} else {
					b[c][j] = int64(rng.UrandomU64()%5) - 2
				}
			}
			PolyToP0NTT(&aNTT[c], &a[c])
			PolyToP0NTT(&bNTT[c], &b[c])
		}

		var want, prod Poly
		for c := range cols {
			PolyMulModP(&prod, &a[c], &b[c])
			for j := range D {
				want[j] += prod[j]
			}
		}
		PolyRedC(&want, &want, ModP)

		var got Poly
		P0NTTDotToPolyModP(&got, aNTT[:], bNTT[:])
		assert.Equal(t, want, got, "trial %d", trial)
	}
}

func TestCRTFromPoly2AndDiagToCRT(t *testing.T) {
	var rng RNG
	rng.Init([32]byte{0x77, 0x11}, 9)
	defer rng.Wipe()

	// Verify diagToCRTDispatch matches PolyToCRT(a + b*X^32) bit-for-bit.
	for range 20 {
		a := redC(int64(rng.UrandomU64()%uint64(Q)), Q)
		b := redC(int64(rng.UrandomU64()%uint64(Q)), Q)
		var p Poly
		p[0] = a
		p[D/2] = b
		var want, got CRTPoly
		PolyToCRT(&want, &p)
		diagToCRTDispatch(&got, a, b)
		assert.Equal(t, want, got)
	}

	// Verify 2-prime Garner CRTFromPoly2 matches 3-prime CRTFromPoly on short-vector products.
	for range 20 {
		var a, b [8]Poly
		var aCRT, bCRT [8]CRTPoly
		for i := range 8 {
			for j := range D {
				a[i][j] = redC(int64(rng.UrandomU64()%uint64(Q)), Q)
				b[i][j] = int64(rng.UrandomU64()%uint64(1<<30)) - (1 << 29)
			}
			PolyToCRT(&aCRT[i], &a[i])
			PolyToCRT(&bCRT[i], &b[i])
		}
		var acc3, acc2 CRTPoly
		crtPolyDotAdd(&acc3, aCRT[:], bCRT[:])
		crtPolyDotAdd2(&acc2, aCRT[:], bCRT[:])
		var want, got Poly
		CRTFromPoly(&want, &acc3)
		CRTFromPoly2(&got, &acc2)
		assert.Equal(t, want, got)
	}
}

func TestCRTAutoMatchesPolyAuto(t *testing.T) {
	var rng RNG
	rng.Init([32]byte{0x42, 0x13, 0x37}, 1)
	defer rng.Wipe()

	for trial := range 16 {
		var p, autoP Poly
		for j := range D {
			v := int64(rng.UrandomU64()%uint64(Q)) - (Q >> 1)
			p[j] = v
		}
		PolyAuto(&autoP, &p)

		var pCRT, wantCRT, gotCRT CRTPoly
		PolyToCRT(&pCRT, &p)
		PolyToCRT(&wantCRT, &autoP)
		CRTAuto(&gotCRT, &pCRT)
		require.Equal(t, wantCRT, gotCRT, "trial %d: CRTAuto must match PolyToCRT(PolyAuto(p))", trial)
	}
}

func TestDotFloat64Branchless(t *testing.T) {
	var z, v [3]Poly
	for i := range z {
		for j := range D {
			z[i][j] = int64((i+1)*(j-31)) * 1000003
			v[i][j] = int64((3-i)*(32-j)) * 999983
		}
	}
	// Reference exact signed int64/float64 sum (small enough to verify sign and magnitude).
	var ref float64
	for i := range z {
		for j := range D {
			ref += float64(z[i][j]) * float64(v[i][j])
		}
	}
	got, neg := dotFloat64(z[:], v[:])
	assert.Equal(t, ref < 0, neg)
	assert.InDelta(t, ref, got, 1e-9*absF64(ref)+1)

	// Zero inner product must report neg == false.
	var zero [1]Poly
	gotZ, negZ := dotFloat64(zero[:], zero[:])
	assert.False(t, negZ)
	assert.Zero(t, gotZ)
}

func absF64(x float64) float64 {
	if x < 0 {
		return -x
	}

	return x
}

func TestCDFScan155MatchesGeneric(t *testing.T) {
	// Boundary cases around every threshold entry.
	for i := range len(cdf155) - 1 {
		hi, lo := cdf155[i].hi, cdf155[i].lo
		for _, tc := range [][2]uint64{
			{hi, lo},
			{hi, lo - 1},
			{hi, lo + 1},
			{hi - 1, lo},
			{hi + 1, lo},
		} {
			want := cdfScan155Generic(tc[0], tc[1])
			got := cdfScan155Dispatch(tc[0], tc[1])
			require.Equal(t, want, got, "entry %d (%d,%d)", i, tc[0], tc[1])
		}
	}
	// Edge cases: all zeros and all ones.
	assert.Equal(t, cdfScan155Generic(0, 0), cdfScan155Dispatch(0, 0))
	assert.Equal(t, cdfScan155Generic(^uint64(0), ^uint64(0)), cdfScan155Dispatch(^uint64(0), ^uint64(0)))

	// Random 128-bit samples.
	var rng RNG
	rng.Init([32]byte{0xde, 0xad, 0xbe, 0xef}, 42)
	defer rng.Wipe()
	for range 256 {
		hi, lo := rng.UrandomU128()
		require.Equal(t, cdfScan155Generic(hi, lo), cdfScan155Dispatch(hi, lo))
	}
}

func TestP2ParamsConsistency(t *testing.T) {
	// Verify P2Params fields stay strictly in sync with package constants
	// and exact mathematical identities (Q-1 = M*Gamma, Stdev^2, Bsq).
	require.Equal(t, Q, P2Params.Q)
	require.Equal(t, QMinus1, P2Params.QMinus1)
	require.Equal(t, QMinus1, M*Gamma)
	require.Equal(t, KMSIS, P2Params.KMSIS)
	require.Equal(t, M2, P2Params.M2)
	require.Equal(t, Log2Stdev1, P2Params.Log2Stdev1)
	require.Equal(t, Log2Stdev2, P2Params.Log2Stdev2)
	require.Equal(t, Bsq, P2Params.Bsq)
	require.Equal(t, ProofLen, P2Params.ProofLen)
	require.Equal(t, 1, P2Params.Rej1)
	require.Equal(t, 2, P2Params.Rej2)
	require.Equal(t, 2, P1Params.Rej2)

	// Verify Stdev1Sq and Stdev2Sq match round((1.55 * 2^Log2Stdev)^2).
	s1 := 1.55 * float64(uint64(1)<<uint(Log2Stdev1))
	s2 := 1.55 * float64(uint64(1)<<uint(Log2Stdev2))
	assert.InDelta(t, s1*s1, float64(P2Params.Stdev1Sq), 1.0)
	assert.InDelta(t, s2*s2, float64(P2Params.Stdev2Sq), 1.0)
}

func TestCRTPolyDotAdd2PrimeMajor(t *testing.T) {
	// Verify crtPolyDotAdd2PrimeMajor matches crtPolyDotAdd2 across chunk
	// boundaries (including n > 252 to exercise crtPolyDot512IFMA's chunk loop).
	var seed [32]byte
	seed[0] = 0x77
	const maxN = 300
	aCRT := make([]CRTPoly, maxN)
	a0 := make([][D]int64, maxN)
	a1 := make([][D]int64, maxN)
	bCRT := make([]CRTPoly, maxN)
	var tmp Poly
	for i := range maxN {
		PolyUrandom(&tmp, Q, Log2Q, seed, uint64(2*i+1))
		PolyToCRT2(&aCRT[i], &tmp)
		a0[i] = aCRT[i][0]
		a1[i] = aCRT[i][1]
		PolyUrandom(&tmp, Q, Log2Q, seed, uint64(2*i+2))
		PolyToCRT(&bCRT[i], &tmp)
	}

	for _, n := range []int{0, 1, 76, 252, 253, 300} {
		var want, got CRTPoly
		crtPolyDotAdd2(&want, aCRT[:n], bCRT[:n])
		crtPolyDotAdd2PrimeMajor(&got, a0[:n], a1[:n], bCRT[:n])
		require.Equal(t, want[0], got[0], "prime 0 mismatch at n=%d", n)
		require.Equal(t, want[1], got[1], "prime 1 mismatch at n=%d", n)
	}
}
