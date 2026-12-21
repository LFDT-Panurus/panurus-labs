//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package frvec

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"golang.org/x/sys/cpu"
)

// hasAMD64ADX reports whether the CPU supports ADX (ADCX/ADOX) and BMI2 (MULX)
// for dual-carry-chain 256-bit Montgomery arithmetic in frvec_amd64.s.
var hasAMD64ADX = cpu.X86.HasADX && cpu.X86.HasBMI2

// hasAVX512IFMA reports whether the CPU supports AVX-512F + AVX-512IFMA + AVX-512VL
// for 8-way radix-2^52 BN254 SIMD kernels in frvec_ifma_amd64.s.
var hasAVX512IFMA = cpu.X86.HasAVX512F && cpu.X86.HasAVX512IFMA && cpu.X86.HasAVX512VL

// BN254 scalar field modulus q and 2*q, referenced by frvec_amd64.s.
var (
	//lint:ignore U1000 referenced from frvec_amd64.s
	frModulus = fr.Element{
		0x43e1f593f0000001,
		0x2833e84879b97091,
		0xb85045b68181585d,
		0x30644e72e131a029,
	}
	//lint:ignore U1000 referenced from frvec_amd64.s
	frModulus2 = fr.Element{
		0x87c3eb27e0000002,
		0x5067d090f372e122,
		0x70a08b6d0302b0ba,
		0x60c89ce5c2634053,
	}
)

//go:noescape
func foldAsm(lo, hi, r *fr.Element, n int)

//go:noescape
func foldIFMAAsm(lo, hi, r *fr.Element, n int)

//go:noescape
func foldPublicAsm(lo, hi, r *fr.Element, n int)

//go:noescape
func eqLevelAsm(eq, pt *fr.Element, prevLen int)

//go:noescape
func addEqLastLevelAsm(dst, sub, last *fr.Element, half int)

//go:noescape
func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)

//go:noescape
func innerProdStrided4Asm(t, eq *fr.Element, n int, out *fr.Element)

//go:noescape
func productEval2Asm(fLo, fHi, wLo, wHi *fr.Element, n int, out *fr.Element)

//go:noescape
func productEval12Asm(fLo, fHi, wLo, wHi *fr.Element, n int, s1, s2 *fr.Element)

//go:noescape
func addScaledStrided4Asm(w, eq, scalar *fr.Element, n int)

//go:noescape
func mulPairsAsm(dst, src *fr.Element, n int)

//go:noescape
func mulByConstAsm(a, c *fr.Element, n int)

//go:noescape
func halvesScaledAsm(l, r, v, scale *fr.Element, n int)

//go:noescape
func eqLevelSplitAsm(dst, prev, pt *fr.Element, m int)

//go:noescape
func wiringLeavesAsm(num, den, w, sigma, beta, gamma, id, one *fr.Element, n int)

//go:noescape
func logUpCombineLayerAsm(curP, curQ, nextP, nextQ *fr.Element, n int)

//go:noescape
func logUpBuildLeavesAsm(dstQ, id, col1, col2, beta, beta2, gamma *fr.Element, n int)

//go:noescape
func layerGruenEvalAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)

//go:noescape
func logUpLayerGruenEvalAsm(pLLo, pLHi, pRLo, pRHi, qLLo, qLHi, qRLo, qRHi, eq, lambda *fr.Element, n int, sum1, sumInf *fr.Element)

type gateGruenArgs struct {
	ql, qr, qm, qo, qcpi *fr.Element
	a, b, c, eq          *fr.Element
	stride               int
	n                    int
	sum1, sum2, sumInf   *fr.Element
}

//go:noescape
func gateGruenEvalAsm(args *gateGruenArgs)

func foldRangeKernel(lo, hi []fr.Element, r fr.Element) {
	if !hasAMD64ADX {
		foldRangeGeneric(lo, hi, r)

		return
	}
	n := len(lo)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		foldIFMAAsm(&lo[0], &hi[0], &r, n8)
		if n > n8 {
			foldAsm(&lo[n8], &hi[n8], &r, n-n8)
		}

		return
	}
	foldAsm(&lo[0], &hi[0], &r, n)
}

func foldPublicRangeKernel(lo, hi []fr.Element, r fr.Element) {
	if !hasAMD64ADX {
		foldPublicRangeGeneric(lo, hi, r)

		return
	}
	foldPublicAsm(&lo[0], &hi[0], &r, len(lo))
}

func eqKernel(eq []fr.Element, pt []fr.Element) {
	if !hasAMD64ADX {
		eqGeneric(eq, pt)

		return
	}
	prevLen := 1
	for i := range pt {
		eqLevelAsm(&eq[0], &pt[i], prevLen)
		prevLen <<= 1
	}
}

func addEqLastLevelKernel(dst, sub []fr.Element, last *fr.Element) {
	if !hasAMD64ADX {
		addEqLastLevelGeneric(dst, sub, last)

		return
	}
	addEqLastLevelAsm(&dst[0], &sub[0], last, len(sub))
}

func productEvalRange0Kernel(f, w []fr.Element, start, end, half int, local []fr.Element) {
	if !hasAMD64ADX {
		productEvalRange0Generic(f, w, start, end, half, local)

		return
	}
	const tile = 2048
	for off := start; off < end; off += tile {
		tEnd := min(off+tile, end)
		tn := tEnd - off
		var t0, t1, t2 fr.Element
		innerProdAsm(&f[off], &w[off], tn, &t0)
		innerProdAsm(&f[off+half], &w[off+half], tn, &t1)
		productEval2Asm(&f[off], &f[off+half], &w[off], &w[off+half], tn, &t2)
		local[0].Add(&local[0], &t0)
		local[1].Add(&local[1], &t1)
		local[2].Add(&local[2], &t2)
	}
}

func productEval12Kernel(fLo, fHi, wLo, wHi []fr.Element) (s1, s2 fr.Element) {
	if !hasAMD64ADX {
		return productEval12Generic(fLo, fHi, wLo, wHi)
	}
	productEval12Asm(&fLo[0], &fHi[0], &wLo[0], &wHi[0], len(fLo), &s1, &s2)

	return s1, s2
}

func layerGruenEvalRangeKernel(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	if !hasAMD64ADX {
		return layerGruenEvalRangeGeneric(tL1, tR1, tL2, tR2, eqRem, start, end, half)
	}
	layerGruenEvalAsm(
		&tL1[start], &tL1[start+half],
		&tR1[start], &tR1[start+half],
		&tL2[start], &tL2[start+half],
		&tR2[start], &tR2[start+half],
		&eqRem[start], end-start, &sum1, &sumInf,
	)

	return sum1, sumInf
}

func logUpLayerGruenEvalRangeKernel(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	if !hasAMD64ADX {
		return logUpLayerGruenEvalRangeGeneric(pL, pR, qL, qR, eqRem, lambda, start, end, half)
	}
	logUpLayerGruenEvalAsm(
		&pL[start], &pL[start+half],
		&pR[start], &pR[start+half],
		&qL[start], &qL[start+half],
		&qR[start], &qR[start+half],
		&eqRem[start], &lambda, end-start, &sum1, &sumInf,
	)

	return sum1, sumInf
}

func gateGruenEvalRangeKernel(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, start, end, half int) (sum1, sum2, sumInf fr.Element) {
	if !hasAMD64ADX {
		return gateGruenEvalRangeGeneric(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, start, end, half)
	}
	args := gateGruenArgs{
		ql:     &tQL[start],
		qr:     &tQR[start],
		qm:     &tQM[start],
		qo:     &tQO[start],
		qcpi:   &tQCPi[start],
		a:      &tA[start],
		b:      &tB[start],
		c:      &tC[start],
		eq:     &eqRem[start],
		stride: half * fr.Bytes,
		n:      end - start,
		sum1:   &sum1,
		sum2:   &sum2,
		sumInf: &sumInf,
	}
	gateGruenEvalAsm(&args)

	return sum1, sum2, sumInf
}

func innerProdKernel(a, b []fr.Element) fr.Element {
	if !hasAMD64ADX {
		return innerProdGeneric(a, b)
	}
	var out fr.Element
	innerProdAsm(&a[0], &b[0], len(a), &out)

	return out
}

func innerProdStrided4Kernel(t, eq []fr.Element, col int) fr.Element {
	if !hasAMD64ADX {
		return innerProdStrided4Generic(t, eq, col)
	}
	var out fr.Element
	innerProdStrided4Asm(&t[col], &eq[0], len(eq), &out)

	return out
}

func addScaledStrided4Kernel(w, eq []fr.Element, scalar *fr.Element, col int) {
	if !hasAMD64ADX {
		addScaledStrided4Generic(w, eq, scalar, col)

		return
	}
	addScaledStrided4Asm(&w[col], &eq[0], scalar, len(eq))
}

func mulPairsKernel(dst, src []fr.Element) {
	if !hasAMD64ADX {
		mulPairsGeneric(dst, src)

		return
	}
	mulPairsAsm(&dst[0], &src[0], len(dst))
}

func mulByConstKernel(a []fr.Element, c *fr.Element) {
	if !hasAMD64ADX {
		mulByConstGeneric(a, c)

		return
	}
	mulByConstAsm(&a[0], c, len(a))
}

func halvesScaledKernel(l, r, v []fr.Element, scale *fr.Element) {
	if !hasAMD64ADX {
		halvesScaledGeneric(l, r, v, scale)

		return
	}
	halvesScaledAsm(&l[0], &r[0], &v[0], scale, len(l))
}

func eqLevelSplitKernel(dst, prev []fr.Element, pt *fr.Element) {
	if !hasAMD64ADX {
		eqLevelSplitGeneric(dst, prev, pt)

		return
	}
	eqLevelSplitAsm(&dst[0], &prev[0], pt, len(prev))
}

func wiringLeavesKernel(num, den, w, sigma []fr.Element, beta, gamma, startID *fr.Element) {
	if !hasAMD64ADX {
		wiringLeavesGeneric(num, den, w, sigma, beta, gamma, startID)

		return
	}
	var one fr.Element
	one.SetOne()
	id := *startID
	wiringLeavesAsm(&num[0], &den[0], &w[0], &sigma[0], beta, gamma, &id, &one, len(num))
}

func logUpCombineLayerKernel(curP, curQ, nextP, nextQ []fr.Element) {
	if !hasAMD64ADX {
		logUpCombineLayerGeneric(curP, curQ, nextP, nextQ)

		return
	}
	logUpCombineLayerAsm(&curP[0], &curQ[0], &nextP[0], &nextQ[0], len(curP))
}

func logUpBuildLeavesKernel(dstQ, id, col1, col2 []fr.Element, beta, gamma *fr.Element) {
	if !hasAMD64ADX {
		logUpBuildLeavesGeneric(dstQ, id, col1, col2, beta, gamma)

		return
	}
	var beta2 fr.Element
	beta2.Square(beta)
	logUpBuildLeavesAsm(&dstQ[0], &id[0], &col1[0], &col2[0], beta, &beta2, gamma, len(dstQ))
}
