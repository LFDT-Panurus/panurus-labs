//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import "golang.org/x/sys/cpu"

var (
	useAVX512IFMA = cpu.X86.HasAVX512F &&
		cpu.X86.HasAVX512IFMA &&
		cpu.X86.HasAVX512VL &&
		cpu.X86.HasAVX512BW &&
		cpu.X86.HasAVX512DQ

	useAVX512Core = cpu.X86.HasAVX512F &&
		cpu.X86.HasAVX512VL &&
		cpu.X86.HasAVX512BW &&
		cpu.X86.HasAVX512DQ
)

//go:noescape
func crtPolyMACIFMA(acc, a, b *[D]int64, p, pinvNeg52 uint64)

//go:noescape
func nttForwardIFMA(c *[D]int64, tbl *nttFwdTable52)

//go:noescape
func nttForwardFromPolyIFMA(dst *[D]int64, src *Poly, tbl *nttFwdTable52)

//go:noescape
func nttInverseScaledIFMA(out *[D]uint64, in *[D]int64, tbl *nttInvTable52, scaleConst uint64)

//go:noescape
func polyAddQAVX512(dst, a, b *Poly, q, qHalf int64)

//go:noescape
func polySubQAVX512(dst, a, b *Poly, q, qHalf int64)

//go:noescape
func polyDiv2QAVX512(dst, src *Poly, q int64)

//go:noescape
func crtCombineP2IFMA(dst *Poly, r0, r1, r2 *[D]uint64, args *crtP2CombineArgs)

//go:noescape
func szAcc4RowsFromBitsAVX512(acc0, acc1, acc2, acc3 *int64, pBits, nBits *byte, s0, s1, s2, s3 int64, nbytes int)

//go:noescape
func szAcc4RowsBlockAVX512(acc0, acc1, acc2, acc3 *int64, pBitsBase, nBitsBase *byte, rowStride int, s0, s1, s2, s3 *int64, nrows, nbytes int)

//go:noescape
func dotFromBitsAVX512(sFlat *int64, pBits, nBits *byte, nbytes int) int64

//go:noescape
func crtPolyDotIFMA(acc *[D]int64, aBase, bBase *int64, n int, p, pinvNeg52 uint64)

//go:noescape
func cdfScan155AVX512(hi, lo uint64, tblHi, tblLo *[24]uint64) int

func cdfScan155Dispatch(hi, lo uint64) int {
	if useAVX512Core {
		return cdfScan155AVX512(hi, lo, &cdf155Hi, &cdf155Lo)
	}

	return cdfScan155Generic(hi, lo)
}

func crtPolyMAC(acc, a, b *[D]int64, pi int) {
	if useAVX512IFMA {
		crtPolyMACIFMA(acc, a, b, moduliPU[pi], moduliMontPInvNeg52[pi])

		return
	}
	crtPolyMACGeneric(acc, a, b, moduliPU[pi], moduliMontPInvNeg[pi])
}

func crtPolyDotAdd(acc *CRTPoly, a, b []CRTPoly) {
	n := len(a)
	if n == 0 {
		return
	}
	if len(b) < n {
		panic("lnp: crtPolyDotAdd slice length mismatch")
	}
	if useAVX512IFMA {
		for pi := range 3 {
			crtPolyDotIFMA(&acc[pi], &a[0][pi][0], &b[0][pi][0], n, moduliPU[pi], moduliMontPInvNeg52[pi])
		}

		return
	}
	for i := range n {
		CRTMulAdd(acc, &a[i], &b[i])
	}
}

func crtPolyDotAdd2(acc *CRTPoly, a, b []CRTPoly) {
	n := len(a)
	if n == 0 {
		return
	}
	if len(b) < n {
		panic("lnp: crtPolyDotAdd2 slice length mismatch")
	}
	if useAVX512IFMA {
		crtPolyDotIFMA(&acc[0], &a[0][0][0], &b[0][0][0], n, moduliPU[0], moduliMontPInvNeg52[0])
		crtPolyDotIFMA(&acc[1], &a[0][1][0], &b[0][1][0], n, moduliPU[1], moduliMontPInvNeg52[1])

		return
	}
	for i := range n {
		crtPolyMAC(&acc[0], &a[i][0], &b[i][0], 0)
		crtPolyMAC(&acc[1], &a[i][1], &b[i][1], 1)
	}
}

func nttForwardDispatch(c *[D]int64, pi int) {
	if useAVX512IFMA {
		nttForwardIFMA(c, &nttFwdTables52[pi])

		return
	}
	nttForward(c, pi)
}

func nttInverseScaledDispatch(out *[D]uint64, in *[D]int64, pi int, scaleConst uint64) {
	if useAVX512IFMA {
		nttInverseScaledIFMA(out, in, &nttInvTables52[pi], scaleConst)

		return
	}
	nttInverseScaled(out, in, pi, scaleConst)
}

func szAcc4RowsFromBits(acc0, acc1, acc2, acc3 []int64, pBits, nBits []byte, s0, s1, s2, s3 int64) {
	nbytes := len(pBits)
	if nbytes == 0 {
		return
	}
	if useAVX512Core {
		ncols := nbytes * 8
		if len(nBits) < nbytes || len(acc0) < ncols || len(acc1) < ncols || len(acc2) < ncols || len(acc3) < ncols {
			panic("lnp: szAcc4RowsFromBits slice length mismatch")
		}
		szAcc4RowsFromBitsAVX512(&acc0[0], &acc1[0], &acc2[0], &acc3[0], &pBits[0], &nBits[0], s0, s1, s2, s3, nbytes)

		return
	}
	szAcc4RowsFromBitsGeneric(acc0, acc1, acc2, acc3, pBits, nBits, s0, s1, s2, s3)
}

func szAcc4RowsBlock(acc0, acc1, acc2, acc3 []int64, bitsBlock []byte, rowStride, halfBytes, byteOff, chunk int, s0, s1, s2, s3 []int64) {
	nrows := len(s0)
	if nrows == 0 || chunk == 0 {
		return
	}
	if useAVX512Core {
		ncols := chunk * 8
		if len(acc0) < ncols || len(acc1) < ncols || len(acc2) < ncols || len(acc3) < ncols ||
			len(s1) < nrows || len(s2) < nrows || len(s3) < nrows ||
			(nrows-1)*rowStride+halfBytes+byteOff+chunk > len(bitsBlock) {
			panic("lnp: szAcc4RowsBlock slice length mismatch")
		}
		szAcc4RowsBlockAVX512(
			&acc0[0], &acc1[0], &acc2[0], &acc3[0],
			&bitsBlock[byteOff], &bitsBlock[halfBytes+byteOff], rowStride,
			&s0[0], &s1[0], &s2[0], &s3[0], nrows, chunk,
		)

		return
	}
	for r := range nrows {
		row := bitsBlock[r*rowStride : (r+1)*rowStride]
		szAcc4RowsFromBitsGeneric(acc0, acc1, acc2, acc3, row[byteOff:byteOff+chunk], row[halfBytes+byteOff:halfBytes+byteOff+chunk], s0[r], s1[r], s2[r], s3[r])
	}
}

func dotFromBits(sFlat []int64, pBits, nBits []byte) int64 {
	nbytes := len(pBits)
	if nbytes == 0 {
		return 0
	}
	if useAVX512Core {
		if len(nBits) < nbytes || len(sFlat) < nbytes*8 {
			panic("lnp: dotFromBits slice length mismatch")
		}

		return dotFromBitsAVX512(&sFlat[0], &pBits[0], &nBits[0], nbytes)
	}

	return dotFromBitsGeneric(sFlat, pBits, nBits)
}

func polyToCRTDispatch(dst *CRTPoly, src *Poly) {
	if useAVX512IFMA {
		// nttForwardFromPolyIFMA's REDUCE_TO_P handles inputs in [-2*p, 3*p)
		// for each CRT modulus p. Check against the smallest modulus and fall
		// back to polyToCRTGeneric for arbitrary out-of-range int64 inputs.
		minP := min(ModuliP[0], min(ModuliP[1], ModuliP[2]))
		lo := -2 * minP
		hi := 3 * minP
		for j := range D {
			if src[j] < lo || src[j] >= hi {
				polyToCRTGeneric(dst, src)

				return
			}
		}
		for pi := range 3 {
			nttForwardFromPolyIFMA(&dst[pi], src, &nttFwdTables52[pi])
		}

		return
	}
	polyToCRTGeneric(dst, src)
}

func polyToCRT2Dispatch(dst *CRTPoly, src *Poly) {
	if useAVX512IFMA {
		minP := min(ModuliP[0], ModuliP[1])
		lo := -2 * minP
		hi := 3 * minP
		for j := range D {
			if src[j] < lo || src[j] >= hi {
				polyToCRT2Generic(dst, src)

				return
			}
		}
		nttForwardFromPolyIFMA(&dst[0], src, &nttFwdTables52[0])
		nttForwardFromPolyIFMA(&dst[1], src, &nttFwdTables52[1])

		return
	}
	polyToCRT2Generic(dst, src)
}

func diagToCRTDispatch(dst *CRTPoly, a, b int64) {
	if useAVX512IFMA {
		for pi := range 3 {
			ft := &nttFwdTables52[pi]
			p := ModuliP[pi]
			pu := ft.P
			pinv := moduliMontPInvNeg[pi]
			r2 := moduliMontR2[pi]
			// Convert a, b to 52-bit Montgomery domain without 64-bit division:
			// montMulU(x, R2_64, p, pinv) = x * 2^64 mod p; then multiplying by
			// (2^52 mod p) in 64-bit Mont domain yields x * 2^52 mod p.
			// Equivalently, montMulU(modPos(x, p), r2_52_64, p, pinv) where
			// r2_52_64 = (2^52 * 2^64) mod p, and similarly for w1*2^52.
			a64 := montMulU(modPos(a, p), r2, pu, pinv)
			b64 := montMulU(modPos(b, p), r2, pu, pinv)
			// r1_52 = (2^52) mod p; aM = (a*2^64) * r1_52 * 2^-64 = a*2^52 mod p.
			r1_52 := (uint64(1) << 52) - (pu << 2) // 2^52 mod p (since 2^50 - 2^13 < p < 2^50, 4*p < 2^52 < 5*p)
			aM := montMulU(a64, r1_52, pu, pinv)
			// ft.S1 = w1 * 2^52 mod p; t = (b*2^64) * (w1*2^52) * 2^-64 = b*w1*2^52 mod p.
			t := montMulU(b64, ft.S1, pu, pinv)
			u := int64(addMod(aM, t, pu)) //nolint:gosec // in [0, p)
			v := int64(subMod(aM, t, pu)) //nolint:gosec // in [0, p)
			d := &dst[pi]
			for row := 0; row < D; row += 8 {
				d[row+0] = u
				d[row+1] = u
				d[row+2] = u
				d[row+3] = u
				d[row+4] = v
				d[row+5] = v
				d[row+6] = v
				d[row+7] = v
			}
		}

		return
	}
	diagToCRTGeneric(dst, a, b)
}

func polyAddQDispatch(dst, a, b *Poly, q int64) {
	if useAVX512Core {
		polyAddQAVX512(dst, a, b, q, (q-1)>>1)

		return
	}
	polyAddQGeneric(dst, a, b, q)
}

func polySubQDispatch(dst, a, b *Poly, q int64) {
	if useAVX512Core {
		polySubQAVX512(dst, a, b, q, (q-1)>>1)

		return
	}
	polySubQGeneric(dst, a, b, q)
}

func polyDiv2QDispatch(dst, src *Poly, q int64) {
	if useAVX512Core {
		polyDiv2QAVX512(dst, src, q)

		return
	}
	polyDiv2QGeneric(dst, src, q)
}

func crtCombineP2Dispatch(dst *Poly, r0, r1, r2 *[D]uint64) {
	if useAVX512IFMA {
		crtCombineP2IFMA(dst, r0, r1, r2, &crtP2Args)

		return
	}
	crtCombineP2Generic(dst, r0, r1, r2)
}
