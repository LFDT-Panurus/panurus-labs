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

// hasAVX512IFMA reports whether the CPU supports AVX-512F + AVX-512IFMA + AVX-512VL + AVX-512VBMI2
// for 8-way radix-2^52 BN254 SIMD kernels in frvec_ifma_amd64.s.
var hasAVX512IFMA = cpu.X86.HasAVX512F && cpu.X86.HasAVX512IFMA && cpu.X86.HasAVX512VL && cpu.X86.HasAVX512VBMI2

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
func foldPublicIFMAAsm(lo, hi, r *fr.Element, n int)

//go:noescape
func eqLevelAsm(eq, pt *fr.Element, prevLen int)

//go:noescape
func eqLevelIFMAAsm(eq, pt *fr.Element, prevLen int)

//go:noescape
func addEqLastLevelAsm(dst, sub, last *fr.Element, half int)

//go:noescape
func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)

//go:noescape
func innerProdIFMAAsm(a, b *fr.Element, n int, out *fr.Element)

//go:noescape
func innerProdStrided4Asm(t, eq *fr.Element, n int, out *fr.Element)

//go:noescape
func innerProdStrided4IFMAAsm(t, eq *fr.Element, n int, out *fr.Element)

//go:noescape
func innerProdMaskedColsIFMAAsm(t, eq *fr.Element, n int, mask uint64, out *[4]fr.Element)

//go:noescape
func productEval2Asm(fLo, fHi, wLo, wHi *fr.Element, n int, out *fr.Element)

//go:noescape
func productEval12Asm(fLo, fHi, wLo, wHi *fr.Element, n int, s1, s2 *fr.Element)

//go:noescape
func productEval12IFMAAsm(fLo, fHi, wLo, wHi *fr.Element, n int, s1, s2 *fr.Element)

//go:noescape
func addScaledStrided4Asm(w, eq, scalar *fr.Element, n int)

//go:noescape
func addScaledStrided4IFMAAsm(w, eq, scalar *fr.Element, n int)

//go:noescape
func mulPairsAsm(dst, src *fr.Element, n int)

//go:noescape
func mulPairsIFMAAsm(dst, src *fr.Element, n int)

//go:noescape
func mulByConstAsm(a, c *fr.Element, n int)

//go:noescape
func mulByConstIFMAAsm(a, c *fr.Element, n int)

//go:noescape
func halvesScaledAsm(l, r, v, scale *fr.Element, n int)

//go:noescape
func halvesScaledIFMAAsm(l, r, v, scale *fr.Element, n int)

//go:noescape
func addScaledIFMAAsm(dst, src, scale *fr.Element, n int)

//go:noescape
func eqLevelSplitAsm(dst, prev, pt *fr.Element, m int)

//go:noescape
func eqLevelSplitIFMAAsm(dstLo, dstHi, prev, pt *fr.Element, n int)

//go:noescape
func wiringLeavesAsm(num, den, w, sigma, beta, gamma, id, one *fr.Element, n int)

//go:noescape
func wiringLeavesIFMAAsm(num, den, w, sigma, beta, gamma, ids8, eight *fr.Element, n int)

//go:noescape
func logUpCombineLayerAsm(curP, curQ, nextP, nextQ *fr.Element, n int)

//go:noescape
func logUpCombineLayerIFMAAsm(curP, curQ, nextP, nextQ *fr.Element, n int)

//go:noescape
func logUpBuildLeavesAsm(dstQ, id, col1, col2, beta, beta2, gamma *fr.Element, n int)

//go:noescape
func logUpBuildLeavesIFMAAsm(dstQ, id, col1, col2, beta, beta2, gamma *fr.Element, n int)

//go:noescape
func layerGruenEvalAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)

//go:noescape
func layerGruenEvalIFMAAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)

//go:noescape
func layerGruenEval12IFMAAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sum2 *fr.Element)

//go:noescape
func logUpLayerGruenEvalAsm(pLLo, pLHi, pRLo, pRHi, qLLo, qLHi, qRLo, qRHi, eq, lambda *fr.Element, n int, sum1, sumInf *fr.Element)

//go:noescape
func logUpLayerGruenEvalIFMAAsm(pLLo, pLHi, pRLo, pRHi, qLLo, qLHi, qRLo, qRHi, eq, lambda *fr.Element, n int, sum1, sumInf *fr.Element)

type gateGruenArgs struct {
	ql, qr, qm, qo, qcpi *fr.Element
	a, b, c, eq          *fr.Element
	stride               int
	n                    int
	sum1, sum2, sumInf   *fr.Element
}

//go:noescape
func gateGruenEvalAsm(args *gateGruenArgs)

//go:noescape
func gateGruenEvalIFMAAsm(args *gateGruenArgs)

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
	n := len(lo)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		foldPublicIFMAAsm(&lo[0], &hi[0], &r, n8)
		if n > n8 {
			foldPublicAsm(&lo[n8], &hi[n8], &r, n-n8)
		}

		return
	}
	foldPublicAsm(&lo[0], &hi[0], &r, n)
}

func eqKernel(eq []fr.Element, pt []fr.Element) {
	if !hasAMD64ADX {
		eqGeneric(eq, pt)

		return
	}
	prevLen := 1
	for i := range pt {
		if hasAVX512IFMA && prevLen >= 8 {
			eqLevelIFMAAsm(&eq[0], &pt[i], prevLen)
		} else {
			eqLevelAsm(&eq[0], &pt[i], prevLen)
		}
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
		if hasAVX512IFMA && tn >= 8 {
			t0 = innerProdKernel(f[off:tEnd], w[off:tEnd])
			t1, t2 = productEval12Kernel(f[off:tEnd], f[off+half:tEnd+half], w[off:tEnd], w[off+half:tEnd+half])
		} else {
			innerProdAsm(&f[off], &w[off], tn, &t0)
			innerProdAsm(&f[off+half], &w[off+half], tn, &t1)
			productEval2Asm(&f[off], &f[off+half], &w[off], &w[off+half], tn, &t2)
		}
		local[0].Add(&local[0], &t0)
		local[1].Add(&local[1], &t1)
		local[2].Add(&local[2], &t2)
	}
}

func productEval12Kernel(fLo, fHi, wLo, wHi []fr.Element) (s1, s2 fr.Element) {
	if !hasAMD64ADX {
		return productEval12Generic(fLo, fHi, wLo, wHi)
	}
	n := len(fLo)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		productEval12IFMAAsm(&fLo[0], &fHi[0], &wLo[0], &wHi[0], n8, &s1, &s2)
		if n > n8 {
			var t1, t2 fr.Element
			productEval12Asm(&fLo[n8], &fHi[n8], &wLo[n8], &wHi[n8], n-n8, &t1, &t2)
			s1.Add(&s1, &t1)
			s2.Add(&s2, &t2)
		}

		return s1, s2
	}
	productEval12Asm(&fLo[0], &fHi[0], &wLo[0], &wHi[0], n, &s1, &s2)

	return s1, s2
}

func layerGruenEvalRangeKernel(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	if !hasAMD64ADX {
		return layerGruenEvalRangeGeneric(tL1, tR1, tL2, tR2, eqRem, start, end, half)
	}
	n := end - start
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		layerGruenEvalIFMAAsm(
			&tL1[start], &tL1[start+half],
			&tR1[start], &tR1[start+half],
			&tL2[start], &tL2[start+half],
			&tR2[start], &tR2[start+half],
			&eqRem[start], n8, &sum1, &sumInf,
		)
		if n > n8 {
			var t1, tInf fr.Element
			s := start + n8
			layerGruenEvalAsm(
				&tL1[s], &tL1[s+half],
				&tR1[s], &tR1[s+half],
				&tL2[s], &tL2[s+half],
				&tR2[s], &tR2[s+half],
				&eqRem[s], n-n8, &t1, &tInf,
			)
			sum1.Add(&sum1, &t1)
			sumInf.Add(&sumInf, &tInf)
		}

		return sum1, sumInf
	}
	layerGruenEvalAsm(
		&tL1[start], &tL1[start+half],
		&tR1[start], &tR1[start+half],
		&tL2[start], &tL2[start+half],
		&tR2[start], &tR2[start+half],
		&eqRem[start], n, &sum1, &sumInf,
	)

	return sum1, sumInf
}

func layerGruenEval12RangeKernel(tL1, tR1, tL2, tR2, eqRem []fr.Element, start, end, half int) (sum1, sum2 fr.Element) {
	n := end - start
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		layerGruenEval12IFMAAsm(
			&tL1[start], &tL1[start+half],
			&tR1[start], &tR1[start+half],
			&tL2[start], &tL2[start+half],
			&tR2[start], &tR2[start+half],
			&eqRem[start], n8, &sum1, &sum2,
		)
		if n > n8 {
			t1, t2 := layerGruenEval12RangeGeneric(tL1, tR1, tL2, tR2, eqRem, start+n8, end, half)
			sum1.Add(&sum1, &t1)
			sum2.Add(&sum2, &t2)
		}

		return sum1, sum2
	}

	return layerGruenEval12RangeGeneric(tL1, tR1, tL2, tR2, eqRem, start, end, half)
}

func logUpLayerGruenEvalRangeKernel(pL, pR, qL, qR, eqRem []fr.Element, lambda fr.Element, start, end, half int) (sum1, sumInf fr.Element) {
	if !hasAMD64ADX {
		return logUpLayerGruenEvalRangeGeneric(pL, pR, qL, qR, eqRem, lambda, start, end, half)
	}
	n := end - start
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		logUpLayerGruenEvalIFMAAsm(
			&pL[start], &pL[start+half],
			&pR[start], &pR[start+half],
			&qL[start], &qL[start+half],
			&qR[start], &qR[start+half],
			&eqRem[start], &lambda, n8, &sum1, &sumInf,
		)
		if n > n8 {
			var t1, tInf fr.Element
			s := start + n8
			logUpLayerGruenEvalAsm(
				&pL[s], &pL[s+half],
				&pR[s], &pR[s+half],
				&qL[s], &qL[s+half],
				&qR[s], &qR[s+half],
				&eqRem[s], &lambda, n-n8, &t1, &tInf,
			)
			sum1.Add(&sum1, &t1)
			sumInf.Add(&sumInf, &tInf)
		}

		return sum1, sumInf
	}
	logUpLayerGruenEvalAsm(
		&pL[start], &pL[start+half],
		&pR[start], &pR[start+half],
		&qL[start], &qL[start+half],
		&qR[start], &qR[start+half],
		&eqRem[start], &lambda, n, &sum1, &sumInf,
	)

	return sum1, sumInf
}

func gateGruenEvalRangeKernel(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, start, end, half int) (sum1, sum2, sumInf fr.Element) {
	if !hasAMD64ADX {
		return gateGruenEvalRangeGeneric(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, start, end, half)
	}
	n := end - start
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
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
			n:      n8,
			sum1:   &sum1,
			sum2:   &sum2,
			sumInf: &sumInf,
		}
		gateGruenEvalIFMAAsm(&args)
		if n > n8 {
			var t1, t2, tInf fr.Element
			s := start + n8
			tailArgs := gateGruenArgs{
				ql:     &tQL[s],
				qr:     &tQR[s],
				qm:     &tQM[s],
				qo:     &tQO[s],
				qcpi:   &tQCPi[s],
				a:      &tA[s],
				b:      &tB[s],
				c:      &tC[s],
				eq:     &eqRem[s],
				stride: half * fr.Bytes,
				n:      n - n8,
				sum1:   &t1,
				sum2:   &t2,
				sumInf: &tInf,
			}
			gateGruenEvalAsm(&tailArgs)
			sum1.Add(&sum1, &t1)
			sum2.Add(&sum2, &t2)
			sumInf.Add(&sumInf, &tInf)
		}

		return sum1, sum2, sumInf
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
		n:      n,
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
	n := len(a)
	var out fr.Element
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		innerProdIFMAAsm(&a[0], &b[0], n8, &out)
		if n > n8 {
			var tail fr.Element
			innerProdAsm(&a[n8], &b[n8], n-n8, &tail)
			out.Add(&out, &tail)
		}

		return out
	}
	innerProdAsm(&a[0], &b[0], n, &out)

	return out
}

func innerProdMaskedColsKernel(t, eq []fr.Element, mask uint8) [4]fr.Element {
	n := len(eq)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		var out [4]fr.Element
		innerProdMaskedColsIFMAAsm(&t[0], &eq[0], n8, uint64(mask), &out)
		if n > n8 {
			for col := range 4 {
				if mask&(1<<col) == 0 {
					continue
				}
				var tail fr.Element
				innerProdStrided4Asm(&t[4*n8+col], &eq[n8], n-n8, &tail)
				out[col].Add(&out[col], &tail)
			}
		}

		return out
	}

	var out [4]fr.Element
	for col := range 4 {
		if mask&(1<<col) != 0 {
			out[col] = innerProdStrided4Kernel(t, eq, col)
		}
	}

	return out
}

func innerProdStrided4Kernel(t, eq []fr.Element, col int) fr.Element {
	if !hasAMD64ADX {
		return innerProdStrided4Generic(t, eq, col)
	}
	n := len(eq)
	var out fr.Element
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		innerProdStrided4IFMAAsm(&t[col], &eq[0], n8, &out)
		if n > n8 {
			var tail fr.Element
			innerProdStrided4Asm(&t[4*n8+col], &eq[n8], n-n8, &tail)
			out.Add(&out, &tail)
		}

		return out
	}
	innerProdStrided4Asm(&t[col], &eq[0], n, &out)

	return out
}

func addScaledStrided4Kernel(w, eq []fr.Element, scalar *fr.Element, col int) {
	if !hasAMD64ADX {
		addScaledStrided4Generic(w, eq, scalar, col)

		return
	}
	n := len(eq)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		addScaledStrided4IFMAAsm(&w[col], &eq[0], scalar, n8)
		if n > n8 {
			addScaledStrided4Asm(&w[4*n8+col], &eq[n8], scalar, n-n8)
		}

		return
	}
	addScaledStrided4Asm(&w[col], &eq[0], scalar, n)
}

func mulPairsKernel(dst, src []fr.Element) {
	if !hasAMD64ADX {
		mulPairsGeneric(dst, src)

		return
	}
	n := len(dst)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		mulPairsIFMAAsm(&dst[0], &src[0], n8)
		if n > n8 {
			mulPairsAsm(&dst[n8], &src[2*n8], n-n8)
		}

		return
	}
	mulPairsAsm(&dst[0], &src[0], n)
}

func mulByConstKernel(a []fr.Element, c *fr.Element) {
	if !hasAMD64ADX {
		mulByConstGeneric(a, c)

		return
	}
	n := len(a)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		mulByConstIFMAAsm(&a[0], c, n8)
		if n > n8 {
			mulByConstAsm(&a[n8], c, n-n8)
		}

		return
	}
	mulByConstAsm(&a[0], c, n)
}

func halvesScaledKernel(l, r, v []fr.Element, scale *fr.Element) {
	if !hasAMD64ADX {
		halvesScaledGeneric(l, r, v, scale)

		return
	}
	n := len(l)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		halvesScaledIFMAAsm(&l[0], &r[0], &v[0], scale, n8)
		if n > n8 {
			halvesScaledAsm(&l[n8], &r[n8], &v[2*n8], scale, n-n8)
		}

		return
	}
	halvesScaledAsm(&l[0], &r[0], &v[0], scale, n)
}

func deinterleaveKernel(l, r, v []fr.Element) {
	deinterleaveGeneric(l, r, v)
}

func addScaledKernel(dst, src []fr.Element, scale *fr.Element) {
	n := len(dst)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		addScaledIFMAAsm(&dst[0], &src[0], scale, n8)
		if n > n8 {
			addScaledGeneric(dst[n8:], src[n8:], scale)
		}

		return
	}
	addScaledGeneric(dst, src, scale)
}

func eqLevelSplitRangeKernel(dstLo, dstHi, prev []fr.Element, pt *fr.Element) {
	n := len(prev)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		eqLevelSplitIFMAAsm(&dstLo[0], &dstHi[0], &prev[0], pt, n8)
		for i := n8; i < n; i++ {
			var hi fr.Element
			hi.Mul(&prev[i], pt)
			dstHi[i] = hi
			dstLo[i].Sub(&prev[i], &hi)
		}

		return
	}
	for i := range n {
		var hi fr.Element
		hi.Mul(&prev[i], pt)
		dstHi[i] = hi
		dstLo[i].Sub(&prev[i], &hi)
	}
}

func eqLevelSplitKernel(dst, prev []fr.Element, pt *fr.Element) {
	if !hasAMD64ADX {
		eqLevelSplitGeneric(dst, prev, pt)

		return
	}
	n := len(prev)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		eqLevelSplitIFMAAsm(&dst[0], &dst[n], &prev[0], pt, n8)
		for i := n8; i < n; i++ {
			var hi fr.Element
			hi.Mul(&prev[i], pt)
			dst[i+n] = hi
			dst[i].Sub(&prev[i], &hi)
		}

		return
	}
	eqLevelSplitAsm(&dst[0], &prev[0], pt, n)
}

func wiringLeavesKernel(num, den, w, sigma []fr.Element, beta, gamma, startID *fr.Element) {
	if !hasAMD64ADX {
		wiringLeavesGeneric(num, den, w, sigma, beta, gamma, startID)

		return
	}
	n := len(num)
	var one fr.Element
	one.SetOne()
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		var ids8 [8]fr.Element
		ids8[0] = *startID
		for k := 1; k < 8; k++ {
			ids8[k].Add(&ids8[k-1], &one)
		}
		var eight fr.Element
		eight.SetUint64(8)
		wiringLeavesIFMAAsm(&num[0], &den[0], &w[0], &sigma[0], beta, gamma, &ids8[0], &eight, n8)
		if n > n8 {
			var tailID, delta fr.Element
			delta.SetUint64(uint64(n8)) //nolint:gosec // n8 >= 0
			tailID.Add(startID, &delta)
			wiringLeavesAsm(&num[n8], &den[n8], &w[n8], &sigma[n8], beta, gamma, &tailID, &one, n-n8)
		}

		return
	}
	id := *startID
	wiringLeavesAsm(&num[0], &den[0], &w[0], &sigma[0], beta, gamma, &id, &one, n)
}

func logUpCombineLayerKernel(curP, curQ, nextP, nextQ []fr.Element) {
	if !hasAMD64ADX {
		logUpCombineLayerGeneric(curP, curQ, nextP, nextQ)

		return
	}
	n := len(curP)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		logUpCombineLayerIFMAAsm(&curP[0], &curQ[0], &nextP[0], &nextQ[0], n8)
		if n > n8 {
			logUpCombineLayerAsm(&curP[n8], &curQ[n8], &nextP[2*n8], &nextQ[2*n8], n-n8)
		}

		return
	}
	logUpCombineLayerAsm(&curP[0], &curQ[0], &nextP[0], &nextQ[0], n)
}

func logUpBuildLeavesKernel(dstQ, id, col1, col2 []fr.Element, beta, gamma *fr.Element) {
	if !hasAMD64ADX {
		logUpBuildLeavesGeneric(dstQ, id, col1, col2, beta, gamma)

		return
	}
	var beta2 fr.Element
	beta2.Square(beta)
	n := len(dstQ)
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		logUpBuildLeavesIFMAAsm(&dstQ[0], &id[0], &col1[0], &col2[0], beta, &beta2, gamma, n8)
		if n > n8 {
			logUpBuildLeavesAsm(&dstQ[n8], &id[n8], &col1[n8], &col2[n8], beta, &beta2, gamma, n-n8)
		}

		return
	}
	logUpBuildLeavesAsm(&dstQ[0], &id[0], &col1[0], &col2[0], beta, &beta2, gamma, n)
}

//go:noescape
func toSOA52IFMAAsm(dst *uint64, src *fr.Element, n int)

//go:noescape
func innerProdEq52IFMAAsm(a *fr.Element, eq52 *uint64, n int, out *fr.Element)

//go:noescape
func innerProdStrided4Eq52IFMAAsm(t *fr.Element, eq52 *uint64, n int, out *fr.Element)

func hasPreconvEq52Kernel() bool { return hasAVX512IFMA }

func toSOA52Kernel(dst []uint64, src []fr.Element, n8 int) {
	if hasAVX512IFMA && n8 > 0 {
		toSOA52IFMAAsm(&dst[0], &src[0], n8)
	}
}

func innerProdEq52Kernel(a []fr.Element, eq52 []uint64, eqOrig []fr.Element) fr.Element {
	n := len(a)
	if hasAVX512IFMA && n >= 8 && len(eq52) >= 5*(n&^7) {
		n8 := n &^ 7
		var out fr.Element
		innerProdEq52IFMAAsm(&a[0], &eq52[0], n8, &out)
		if n > n8 {
			var tail fr.Element
			innerProdAsm(&a[n8], &eqOrig[n8], n-n8, &tail)
			out.Add(&out, &tail)
		}

		return out
	}

	return innerProdKernel(a, eqOrig)
}

func innerProdStrided4Eq52Kernel(t []fr.Element, eq52 []uint64, eqOrig []fr.Element, col int) fr.Element {
	n := len(eqOrig)
	if hasAVX512IFMA && n >= 8 && len(eq52) >= 5*(n&^7) {
		n8 := n &^ 7
		var out fr.Element
		innerProdStrided4Eq52IFMAAsm(&t[col], &eq52[0], n8, &out)
		if n > n8 {
			var tail fr.Element
			innerProdStrided4Asm(&t[4*n8+col], &eqOrig[n8], n-n8, &tail)
			out.Add(&out, &tail)
		}

		return out
	}

	return innerProdStrided4Kernel(t, eqOrig, col)
}

//go:noescape
func memclrNTAsm(ptr *fr.Element, n int)

func clearKernel(s []fr.Element) {
	// Use non-temporal streaming stores (VMOVNTDQ + SFENCE) for buffers >= 2 MiB
	// (65536 fr.Elements) so zeroing large codewords/wire slabs never evicts
	// hot preprocessed tables from L2/L3 or triggers DRAM RFO reads.
	if hasAVX512IFMA && len(s) >= 65536 {
		memclrNTAsm(&s[0], len(s))

		return
	}
	clear(s)
}
