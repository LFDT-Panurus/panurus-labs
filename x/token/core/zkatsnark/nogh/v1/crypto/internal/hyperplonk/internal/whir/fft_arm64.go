//go:build arm64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

// BN254 scalar field modulus q and 2*q, referenced by fft_arm64.s.
//
//nolint:unused // referenced from fft_arm64.s
var (
	//lint:ignore U1000 referenced from fft_arm64.s
	frModulus = fr.Element{
		0x43e1f593f0000001,
		0x2833e84879b97091,
		0xb85045b68181585d,
		0x30644e72e131a029,
	}
	//lint:ignore U1000 referenced from fft_arm64.s
	frModulus2 = fr.Element{
		0x87c3eb27e0000002,
		0x5067d090f372e122,
		0x70a08b6d0302b0ba,
		0x60c89ce5c2634053,
	}
)

//go:noescape
func mulVecLazyAsm(dst, src, tw *fr.Element, n int)

//go:noescape
func mulByConstLazyAsm(a, c *fr.Element, n int)

//go:noescape
func difStageLazyAsm(a, b, tw *fr.Element, m int)

//go:noescape
func difStage4LazyAsm(a, tw *fr.Element, n int)

//go:noescape
func difLastTwoStagesReduceAsm(a, w4 *fr.Element, n int)

//go:noescape
func subVecInPlaceAsm(dst, src *fr.Element, n int)

//go:noescape
func addScaledVecAsm(dst, src, scalar *fr.Element, n int)

//go:noescape
func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)

func subVecInPlace(dst, src []fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		subVecInPlaceAsm(&dst[0], &src[0], len(dst))
	}
}

func addScaledVec(dst, src []fr.Element, scalar *fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		addScaledVecAsm(&dst[0], &src[0], scalar, len(dst))
	}
}

func innerProd(a, b []fr.Element) fr.Element {
	var out fr.Element
	if len(a) > 0 {
		_ = b[len(a)-1]
		innerProdAsm(&a[0], &b[0], len(a), &out)
	}

	return out
}

func mulVecLazy(dst, src, tw []fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		_ = tw[len(dst)-1]
		mulVecLazyAsm(&dst[0], &src[0], &tw[0], len(dst))
	}
}

func mulByConstLazy(a []fr.Element, c *fr.Element) {
	if len(a) > 0 {
		mulByConstLazyAsm(&a[0], c, len(a))
	}
}

// difFFTLazy computes an in-place single-threaded DIF FFT on a (len(a) a power
// of two >= 4) using Harvey's lazy [0, 2q) representation, reducing all outputs
// to canonical [0, q) in the fused bottom stages.
// Inputs may be in [0, 2q); twiddles must be canonical [0, q).
func difFFTLazy(a []fr.Element, twiddles [][]fr.Element, stage int) {
	n := len(a)
	if n < 4 || n&(n-1) != 0 {
		panic("whir: difFFTLazy requires power-of-two length >= 4")
	}
	if n > 256 {
		m := n >> 1
		_ = twiddles[stage][m-1]
		difStageLazyAsm(&a[0], &a[m], &twiddles[stage][0], m)
		difFFTLazy(a[:m], twiddles, stage+1)
		difFFTLazy(a[m:], twiddles, stage+1)

		return
	}
	// L1-resident kernel for n <= 256.
	s := stage
	for blk := n; blk >= 16; blk >>= 1 {
		m := blk >> 1
		_ = twiddles[s][m-1]
		tw := &twiddles[s][0]
		for off := 0; off < n; off += blk {
			difStageLazyAsm(&a[off], &a[off+m], tw, m)
		}
		s++
	}
	if n >= 8 {
		_ = twiddles[s][3]
		difStage4LazyAsm(&a[0], &twiddles[s][0], n)
		s++
	}
	_ = twiddles[s][1]
	difLastTwoStagesReduceAsm(&a[0], &twiddles[s][1], n)
}
