/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

//nolint:gosec // G115: bit-level test conversions
package falcon512

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func TestFPEMUKATBitExact(t *testing.T) {
	for idx, tc := range falconFPEMUKATs {
		seed := decodeHex(t, tc.seedHex)
		wantPK := decodeHex(t, tc.pkHex)
		wantSK := decodeHex(t, tc.skHex)
		sseed := decodeHex(t, tc.sseedHex)
		wantS1Bytes := decodeHex(t, tc.s1Hex)
		wantS2Bytes := decodeHex(t, tc.s2Hex)

		pk, sk, err := keygenFromSeed(seed)
		require.NoError(t, err, "case %d keygen", idx)
		require.Equal(t, wantPK, pk, "case %d pk mismatch", idx)
		require.Equal(t, wantSK, sk, "case %d sk mismatch", idx)
		require.NoError(t, CheckKeypair(sk, pk), "case %d CheckKeypair", idx)

		var target [N]int16
		for i := range N {
			target[i] = int16((i*137 + idx*997 + 42) % Q)
		}
		s1, s2, err := preimageSampleFromSeed(&target, sk, sseed)
		require.NoError(t, err, "case %d preimage sample", idx)

		var gotS1Bytes, gotS2Bytes [2 * N]byte
		for i := range N {
			binary.LittleEndian.PutUint16(gotS1Bytes[2*i:], uint16(s1[i]))
			binary.LittleEndian.PutUint16(gotS2Bytes[2*i:], uint16(s2[i]))
		}
		require.Equal(t, wantS1Bytes, gotS1Bytes[:], "case %d s1 mismatch", idx)
		require.Equal(t, wantS2Bytes, gotS2Bytes[:], "case %d s2 mismatch", idx)
	}
}

func TestKeygenPreimageAlgebraicAndNorm(t *testing.T) {
	pk, sk, err := Keygen()
	require.NoError(t, err)
	require.Len(t, pk, PubKeyLen)
	require.Len(t, sk, PrivKeyLen)
	require.NoError(t, CheckKeypair(sk, pk))

	// Decode h from pk.
	var h [N]uint16
	require.Equal(t, PubKeyLen-1, modqDecode(h[:], pk[1:]))

	// Sample preimage for a centered target including negative values.
	var target [N]int16
	for i := range N {
		target[i] = int16(((i*313 + 7) % Q) - Q/2)
	}
	s1, s2, err := PreimageSample(&target, sk)
	require.NoError(t, err)
	require.True(t, isShort(s1[:], s2[:]))

	// Directly verify (s1 + h*s2) mod (X^512+1, 12289) == target mod 12289.
	var prod [N]int64
	for i := range N {
		for j := range N {
			v := int64(h[i]) * int64(s2[j])
			if i+j < N {
				prod[i+j] += v
			} else {
				prod[i+j-N] -= v
			}
		}
	}
	for i := range N {
		lhs := ((int64(s1[i])+prod[i])%Q + Q) % Q
		rhs := ((int64(target[i]) % Q) + Q) % Q
		require.Equal(t, rhs, lhs, "coeff %d mismatch", i)
	}
}

func TestFPREdgeCases(t *testing.T) {
	// Test fprSqrt across positive and negative odd/even exponents.
	for _, v := range []float64{0.0, 0.25, 0.5, 0.75, 1.0, 2.0, 3.0, 12289.0, 1e-6, 1e6} {
		got := math.Float64frombits(uint64(fprSqrt(fpr(math.Float64bits(v)))))
		want := math.Sqrt(v)
		assert.Equal(t, math.Float64bits(want), math.Float64bits(got), "sqrt(%g)", v)
	}

	// Test fprLt across all sign combinations.
	vals := []float64{-1e9, -2.5, -1.0, -0.5, 0.0, 0.5, 1.0, 2.5, 1e9}
	for _, a := range vals {
		for _, b := range vals {
			want := 0
			if a < b {
				want = 1
			}
			got := fprLt(fpr(math.Float64bits(a)), fpr(math.Float64bits(b)))
			assert.Equal(t, want, got, "fprLt(%g, %g)", a, b)
		}
	}

	// Test fprAdd/fprSub/fprMul/fprDiv against IEEE-754 float64.
	for _, a := range []float64{-1234.5, -1.0, 0.0, 0.5, 1.0, 12289.0} {
		for _, b := range []float64{-7.25, -0.5, 0.5, 1.0, 3.75} {
			fa := fpr(math.Float64bits(a))
			fb := fpr(math.Float64bits(b))
			assert.Equal(t, math.Float64bits(a+b), uint64(fprAdd(fa, fb)), "add(%g,%g)", a, b)
			assert.Equal(t, math.Float64bits(a-b), uint64(fprSub(fa, fb)), "sub(%g,%g)", a, b)
			assert.Equal(t, math.Float64bits(a*b), uint64(fprMul(fa, fb)), "mul(%g,%g)", a, b)
			wantDiv := math.Float64bits(a / b)
			if a == 0 {
				// Pornin's FALCON_FPEMU fpr_div explicitly clears the sign bit on x == 0 (s &= d).
				wantDiv = 0
			}
			assert.Equal(t, wantDiv, uint64(fprDiv(fa, fb)), "div(%g,%g)", a, b)
		}
	}
}

func TestCheckKeypairRejectsMalformedAndSingularKeys(t *testing.T) {
	pk, sk, err := Keygen()
	require.NoError(t, err)

	// Wrong lengths & headers.
	require.Error(t, CheckKeypair(sk[:PrivKeyLen-1], pk))
	require.Error(t, CheckKeypair(sk, pk[:PubKeyLen-1]))

	badPKHdr := append([]byte(nil), pk...)
	badPKHdr[0] = 0x0A
	require.Error(t, CheckKeypair(sk, badPKHdr))

	badSKHdr := append([]byte(nil), sk...)
	badSKHdr[0] = 0x5A
	require.Error(t, CheckKeypair(badSKHdr, pk))

	// Forbidden -128 (0x80) in F (starts at offset 1 + 384 + 384 = 769).
	badF := append([]byte(nil), sk...)
	badF[769] = 0x80
	require.Error(t, CheckKeypair(badF, pk))

	// Mismatched keypair.
	pk2, _, err := Keygen()
	require.NoError(t, err)
	require.Error(t, CheckKeypair(sk, pk2))

	// Singular-key DoS vector (F = f -> G = g -> f*G - g*F = 0 != q).
	// completePrivate would succeed, but checkNTRUEquation MUST reject it!
	var f, g, F, G [N]int8
	require.NoError(t, decodeAndVerifyPrivKey(&f, &g, &F, &G, sk))
	singularSK := make([]byte, PrivKeyLen)
	singularSK[0] = skHeaderByte
	u := 1
	u += trimI8Encode(singularSK[u:], f[:], maxFGBits)
	u += trimI8Encode(singularSK[u:], g[:], maxFGBits)
	u += trimI8Encode(singularSK[u:], f[:], maxBigFGBits) // F = f!
	require.Equal(t, PrivKeyLen, u)

	require.Error(t, CheckKeypair(singularSK, pk), "singular key (F=f, G=g) must be rejected")
	var zeroTarget [N]int16
	_, _, err = PreimageSample(&zeroTarget, singularSK)
	require.Error(t, err, "PreimageSample must reject singular key without hanging")
}

func TestConcurrentPreimageSample(t *testing.T) {
	pk, sk, err := Keygen()
	require.NoError(t, err)

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			assert.NoError(t, CheckKeypair(sk, pk))
			var target [N]int16
			target[0] = int16(id + 1)
			s1, s2, sampleErr := PreimageSample(&target, sk)
			if !assert.NoError(t, sampleErr) {
				return
			}
			assert.True(t, isShort(s1[:], s2[:]))
		}(g)
	}
	wg.Wait()
}

func FuzzCheckKeypair(f *testing.F) {
	pk := decodeHex(&testing.T{}, falconFPEMUKATs[0].pkHex)
	sk := decodeHex(&testing.T{}, falconFPEMUKATs[0].skHex)

	f.Add(sk, pk)
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, PrivKeyLen), make([]byte, PubKeyLen))
	f.Add(sk[:PrivKeyLen/2], pk[:PubKeyLen/2])

	f.Fuzz(func(_ *testing.T, skIn, pkIn []byte) {
		_ = CheckKeypair(skIn, pkIn)
	})
}
