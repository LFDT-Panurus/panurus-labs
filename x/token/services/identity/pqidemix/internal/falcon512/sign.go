/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

//nolint:gosec // G115: bit-exact Falcon-512 preimage sampling arithmetic
package falcon512

import (
	"crypto/rand"
	"runtime"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"golang.org/x/crypto/sha3"
)

const maxSignDynTries = 1024

func smallintsToFPR(r []fpr, t []int8, logn uint) {
	n := 1 << logn
	for u := range n {
		r[u] = fprOf(int64(t[u]))
	}
}

func ffSamplingFFTDynTree(spc *samplerContext, t0, t1, g00, g01, g11 []fpr, logn uint, tmp []fpr) {
	if logn == 0 {
		leaf := fprMul(fprSqrt(g00[0]), fprInvSigma9)
		t0[0] = fprOf(int64(sampler(spc, t0[0], leaf)))
		t1[0] = fprOf(int64(sampler(spc, t1[0], leaf)))

		return
	}

	n := 1 << logn
	hn := n >> 1

	polyLDLFFT(g00, g01, g11, logn)

	polySplitFFT(tmp[:hn], tmp[hn:n], g00, logn)
	copy(g00[:n], tmp[:n])
	polySplitFFT(tmp[:hn], tmp[hn:n], g11, logn)
	copy(g11[:n], tmp[:n])
	copy(tmp[:n], g01[:n])
	copy(g01[:hn], g00[:hn])
	copy(g01[hn:n], g11[:hn])

	z1 := tmp[n : 2*n]
	polySplitFFT(z1[:hn], z1[hn:n], t1, logn)
	ffSamplingFFTDynTree(spc, z1[:hn], z1[hn:n],
		g11[:hn], g11[hn:n], g01[hn:n], logn-1, tmp[2*n:])
	polyMergeFFT(tmp[2*n:3*n], z1[:hn], z1[hn:n], logn)

	copy(z1, t1[:n])
	polySub(z1, tmp[2*n:3*n], logn)
	copy(t1[:n], tmp[2*n:3*n])
	polyMulFFT(tmp[:n], z1, logn)
	polyAdd(t0, tmp[:n], logn)

	z0 := tmp[:n]
	polySplitFFT(z0[:hn], z0[hn:n], t0, logn)
	ffSamplingFFTDynTree(spc, z0[:hn], z0[hn:n],
		g00[:hn], g00[hn:n], g01[:hn], logn-1, tmp[n:])
	polyMergeFFT(t0, z0[:hn], z0[hn:n], logn)
}

type signDynScratch struct {
	b00, b01, b10, b11 [N]fpr
	g00, g01, g11      [N]fpr
	t0, t1, tx, ty     [N]fpr
	tmp                [4 * N]fpr
	s1tmp, s2tmp       [N]int16
}

func doSignDyn(spc *samplerContext, s2 []int16, f, g, F, G []int8, hm []uint16) bool {
	var sc signDynScratch
	defer func() {
		sc = signDynScratch{}
		runtime.KeepAlive(&sc)
	}()

	// Lattice basis B = [[g, -f], [G, -F]] in FFT domain.
	smallintsToFPR(sc.b01[:], f, LogN)
	smallintsToFPR(sc.b00[:], g, LogN)
	smallintsToFPR(sc.b11[:], F, LogN)
	smallintsToFPR(sc.b10[:], G, LogN)
	fft(sc.b01[:], LogN)
	fft(sc.b00[:], LogN)
	fft(sc.b11[:], LogN)
	fft(sc.b10[:], LogN)
	polyNeg(sc.b01[:], LogN)
	polyNeg(sc.b11[:], LogN)

	// Gram matrix G = B * B*.
	copy(sc.g00[:], sc.b00[:])
	polyMulSelfAdjFFT(sc.g00[:], LogN)
	copy(sc.t0[:], sc.b01[:])
	polyMulSelfAdjFFT(sc.t0[:], LogN)
	polyAdd(sc.g00[:], sc.t0[:], LogN)

	copy(sc.g01[:], sc.b00[:])
	polyMulAdjFFT(sc.g01[:], sc.b10[:], LogN)
	copy(sc.t0[:], sc.b01[:])
	polyMulAdjFFT(sc.t0[:], sc.b11[:], LogN)
	polyAdd(sc.g01[:], sc.t0[:], LogN)

	copy(sc.g11[:], sc.b10[:])
	polyMulSelfAdjFFT(sc.g11[:], LogN)
	copy(sc.t1[:], sc.b11[:])
	polyMulSelfAdjFFT(sc.t1[:], LogN)
	polyAdd(sc.g11[:], sc.t1[:], LogN)

	// Target vector [hm, 0] mapped through B.
	for u := range N {
		sc.t0[u] = fprOf(int64(hm[u]))
	}
	fft(sc.t0[:], LogN)
	ni := fprInverseOfQ
	copy(sc.t1[:], sc.t0[:])
	polyMulFFT(sc.t1[:], sc.b01[:], LogN)
	polyMulConst(sc.t1[:], fprNeg(ni), LogN)
	polyMulFFT(sc.t0[:], sc.b11[:], LogN)
	polyMulConst(sc.t0[:], ni, LogN)

	// Fast Fourier sampling (mutates g00, g01, g11; result in t0, t1).
	ffSamplingFFTDynTree(spc, sc.t0[:], sc.t1[:], sc.g00[:], sc.g01[:], sc.g11[:], LogN, sc.tmp[:])

	// Reconstruct lattice point using preserved basis (b00, b01, b10, b11).
	copy(sc.tx[:], sc.t0[:])
	copy(sc.ty[:], sc.t1[:])
	polyMulFFT(sc.tx[:], sc.b00[:], LogN)
	polyMulFFT(sc.ty[:], sc.b10[:], LogN)
	polyAdd(sc.tx[:], sc.ty[:], LogN)

	copy(sc.ty[:], sc.t0[:])
	polyMulFFT(sc.ty[:], sc.b01[:], LogN)
	copy(sc.t0[:], sc.tx[:])
	polyMulFFT(sc.t1[:], sc.b11[:], LogN)
	polyAdd(sc.t1[:], sc.ty[:], LogN)

	ifft(sc.t0[:], LogN)
	ifft(sc.t1[:], LogN)

	for u := range N {
		sc.s1tmp[u] = int16(int32(hm[u]) - int32(fprRint(sc.t0[u])))
		sc.s2tmp[u] = int16(-fprRint(sc.t1[u]))
	}
	if isShort(sc.s1tmp[:], sc.s2tmp[:]) {
		copy(s2, sc.s2tmp[:])

		return true
	}

	return false
}

// PreimageSample samples a short Falcon-512 preimage (s1, s2) satisfying
// s1 + h*s2 = t mod (X^512+1, 12289) and ||s1||^2 + ||s2||^2 <= 34034726,
// matching LaZer's falcon_preimage_sample_chk.
func PreimageSample(t *[N]int16, sk []byte) (s1, s2 [N]int16, err error) {
	if t == nil {
		return s1, s2, errors.New("falcon512: nil target")
	}
	var seed [48]byte
	defer wipeSlice(seed[:])
	if _, err = rand.Read(seed[:]); err != nil {
		return s1, s2, errors.Wrap(err, "falcon512: reading OS randomness")
	}

	return preimageSampleFromSeed(t, sk, seed[:])
}

func preimageSampleFromSeed(t *[N]int16, sk, seed []byte) (s1, s2 [N]int16, err error) {
	if t == nil {
		return s1, s2, errors.New("falcon512: nil target")
	}
	var f, g, F, G [N]int8
	var h, tu [N]uint16
	defer func() {
		wipeSlice(f[:])
		wipeSlice(g[:])
		wipeSlice(F[:])
		wipeSlice(G[:])
		wipeSlice(h[:])
		wipeSlice(tu[:])
	}()

	if err = decodeAndVerifyPrivKey(&f, &g, &F, &G, sk); err != nil {
		return s1, s2, err
	}

	// Normalize t[u] into [0, Q-1] regardless of signed input range.
	for u := range N {
		v := int32(t[u]) % Q
		if v < 0 {
			v += Q
		}
		tu[u] = uint16(v)
	}

	rng := sha3.NewShake256()
	defer rng.Reset()
	_, _ = rng.Write(seed)

	var spc samplerContext
	defer spc.p.wipe()
	spc.sigmaMin = fprSigmaMin9

	ok := false
	for range maxSignDynTries {
		spc.p.init(rng)
		if doSignDyn(&spc, s2[:], f[:], g[:], F[:], G[:], tu[:]) {
			ok = true

			break
		}
	}
	if !ok {
		wipeSlice(s2[:])

		return s1, s2, errors.New("falcon512: preimage sampling failed to converge")
	}

	if !computePublic(h[:], f[:], g[:]) {
		wipeSlice(s2[:])

		return s1, s2, errors.New("falcon512: failed to compute public key")
	}
	toNTTMonty(h[:], LogN)
	if !reconstructS1(s1[:], tu[:], s2[:], h[:]) {
		wipeSlice(s1[:])
		wipeSlice(s2[:])

		return s1, s2, errors.New("falcon512: reconstructed preimage failed norm check")
	}

	return s1, s2, nil
}
