/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGaussianAndRejectionRates(t *testing.T) {
	t.Parallel()

	var seed [32]byte
	seed[0] = 0x42
	var rng RNG
	rng.Init(seed, 0)

	// 1. Verify PolyGrandom empirical standard deviation matches 1.55 * 2^log2o.
	const log2o = 10
	expectedSigma := 1.55 * math.Exp2(log2o)
	const nPolys = 1000
	var sum, sumSq float64
	var p Poly
	for range nPolys {
		PolyGrandom(&p, log2o, &rng)
		for j := range D {
			x := float64(p[j])
			sum += x
			sumSq += x * x
		}
	}
	n := float64(nPolys * D)
	mean := sum / n
	std := math.Sqrt(sumSq/n - mean*mean)
	assert.InDelta(t, 0.0, mean, expectedSigma*0.05, "PolyGrandom mean should be near 0")
	assert.InDelta(t, expectedSigma, std, expectedSigma*0.05, "PolyGrandom stdev should match 1.55*2^log2o")

	// 2. Verify RejStandard, RejBimodal, and RejOnetime acceptance rates.
	// With v = 0, RejStandard accepts with prob 1/M, RejBimodal with prob 1/M,
	// and RejOnetime with prob 1/M (since <z, 0> = 0 >= 0).
	// With small non-zero v (||v|| = sigma / 10) and z = y + v (or y +/- v),
	// expected acceptance is ~1/M for Standard/Bimodal and ~1/(2*M) for Onetime.
	const trials = 4000
	const M = 1.5
	stdevSq := int64(expectedSigma * expectedSigma)
	v := []Poly{{}}
	v[0][0] = int64(expectedSigma / 10.0) // small shift so M=1.5 comfortably dominates

	var accStd, accBim, accOne int
	var y, z Poly
	for i := range trials {
		PolyGrandom(&y, log2o, &rng)

		z = y
		z[0] += v[0][0]
		if RejStandard([]Poly{z}, v, M, stdevSq, &rng) {
			accStd++
		}

		// Bimodal: flip sign of v uniformly.
		z = y
		if i%2 == 0 {
			z[0] += v[0][0]
		} else {
			z[0] -= v[0][0]
		}
		if RejBimodal([]Poly{z}, v, M, stdevSq, &rng) {
			accBim++
		}

		// Onetime: z = y + v; accepts iff <z,v> >= 0 and RejStandard.
		z = y
		z[0] += v[0][0]
		if RejOnetime([]Poly{z}, v, M, stdevSq, &rng) {
			accOne++
		}
	}

	assert.InDelta(t, 1.0/M, float64(accStd)/trials, 0.05, "RejStandard acceptance rate should be ~1/M")
	assert.InDelta(t, 1.0/M, float64(accBim)/trials, 0.05, "RejBimodal acceptance rate should be ~1/M")
	assert.InDelta(t, 0.5/M, float64(accOne)/trials, 0.05, "RejOnetime acceptance rate should be ~1/(2*M)")
}

func TestProveVerifyP2RoundTrip(t *testing.T) {
	t.Parallel()

	// Build a deterministic synthetic P2 statement A (14 x 67 over R_p) and
	// a valid short witness s (67 polys) satisfying:
	//   - binary constraints on Ps = {16..23}
	//   - L2 norm bounds on all Z=9 groups Es[0..8]
	//   - linear relation A*s + t = 0 (mod ModP)
	var stmtSeed [32]byte
	stmtSeed[0] = 0x11
	A := make([][]Poly, NPrime)
	for i := range NPrime {
		A[i] = make([]Poly, M1)
		for j := range M1 {
			PolyUrandom(&A[i][j], ModP, LogModP, stmtSeed, uint64(i*M1+j+1))
			PolyRedC(&A[i][j], &A[i][j], ModP)
		}
	}

	s := make([]Poly, M1)
	// Binary witness indices Ps = {16..23}: set alternating 0/1 bits.
	for _, idx := range Ps {
		for j := range D {
			s[idx][j] = int64((idx + j) & 1)
		}
	}
	// Non-binary witness indices: set small coefficients in {-1, 0, 1} so every
	// group easily satisfies L2Bsq (smallest bound is 1681 for 11*64=704 coeffs).
	isBin := make(map[int]bool, len(Ps))
	for _, idx := range Ps {
		isBin[idx] = true
	}
	for i := range M1 {
		if isBin[i] {
			continue
		}
		for j := range D {
			s[i][j] = int64(((i + j) % 3) - 1)
		}
	}

	// Compute t = -(A * s) mod ModP (centered) so A*s + t = 0 (mod ModP).
	tVec := make([]Poly, NPrime)
	var prod Poly
	for i := range NPrime {
		var acc Poly
		for j := range M1 {
			PolyMulModP(&prod, &A[i][j], &s[j])
			for k := range D {
				acc[k] = redC(acc[k]+prod[k], ModP)
			}
		}
		for k := range D {
			tVec[i][k] = redC(-acc[k], ModP)
		}
	}

	ctx := []byte("stage-c2-pure-go-prover-roundtrip")
	proof, err := ProveP2(A, tVec, s, ctx)
	require.NoError(t, err)
	require.NotEmpty(t, proof)
	require.LessOrEqual(t, len(proof), MaxProofLen)

	cache := NewStmtCache(A)
	require.NoError(t, VerifyP2(cache, tVec, proof, ctx))

	// Wrong context must fail verification.
	require.Error(t, VerifyP2(cache, tVec, proof, []byte("wrong-context")))

	// Cheating-prover negative tests: decode valid proof, tamper individual
	// fields to violate each verifier soundness check (patches 0006-0009),
	// re-encode, and assert VerifyP2 rejects every one.
	type proofFields struct {
		tB   [L + LExt]Poly
		h    [Lambda / 2]Poly
		tA1  [KMSIS]Poly
		c    Poly
		hint [KMSIS]Poly
		z1   [M1Ext]Poly
		z21  [m2Prime]Poly
		z3   [loff3]Poly
		z4   [loff4]Poly
	}
	decodeValid := func() proofFields {
		var pf proofFields
		require.NoError(t, decProofP2(proof, &pf.tB, &pf.h, &pf.tA1, &pf.c, &pf.hint, &pf.z1, &pf.z21, &pf.z3, &pf.z4))
		for i := range pf.h {
			PolyRedC(&pf.h[i], &pf.h[i], Q)
		}
		for i := range pf.z1 {
			PolyRedC(&pf.z1[i], &pf.z1[i], Q)
		}
		for i := range pf.z21 {
			PolyRedC(&pf.z21[i], &pf.z21[i], Q)
		}
		for i := range pf.z3 {
			PolyRedC(&pf.z3[i], &pf.z3[i], Q)
		}
		for i := range pf.z4 {
			PolyRedC(&pf.z4[i], &pf.z4[i], Q)
		}

		return pf
	}

	tamperCases := []struct {
		name   string
		mutate func(*proofFields)
	}{
		{
			name:   "h0_nonzero",
			mutate: func(pf *proofFields) { pf.h[0][0] = 1 },
		},
		{
			name:   "hd2_nonzero",
			mutate: func(pf *proofFields) { pf.h[1][D/2] = -1 },
		},
		{
			name:   "z3_norm_exceeded",
			mutate: func(pf *proofFields) { pf.z3[0][0] = 20000000 }, // 2e7^2 = 4e14 > Bz3sqr
		},
		{
			name:   "z4_norm_exceeded",
			mutate: func(pf *proofFields) { pf.z4[0][0] = Bz4 + 1 },
		},
		{
			name:   "z1_tampered",
			mutate: func(pf *proofFields) { pf.z1[0][0] += 1 },
		},
		{
			name:   "z21_tampered",
			mutate: func(pf *proofFields) { pf.z21[0][0] += 1 },
		},
		{
			name:   "hint_tampered",
			mutate: func(pf *proofFields) { pf.hint[0][0] += 1 },
		},
		{
			name:   "challenge_tampered",
			mutate: func(pf *proofFields) { pf.c[0] = (pf.c[0] + 1) % (Omega + 1) },
		},
	}

	for _, tc := range tamperCases {
		pf := decodeValid()
		tc.mutate(&pf)
		badProof, encErr := encProofForP(
			&P2Params,
			pf.tB[:], pf.h[:], pf.tA1[:], &pf.c,
			pf.hint[:], pf.z1[:], pf.z21[:], &pf.z3, &pf.z4,
		)
		require.NoError(t, encErr, tc.name)
		require.Error(t, VerifyP2(cache, tVec, badProof, ctx), "tampered proof %s must be rejected", tc.name)
	}

	// Trailing byte after valid proof must be rejected.
	require.Error(t, VerifyP2(cache, tVec, append(append([]byte(nil), proof...), 0x00), ctx))
}
