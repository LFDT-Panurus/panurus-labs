/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

package falcon512

func fft(f []fpr, logn uint) {
	n := 1 << logn
	hn := n >> 1
	t := hn
	for u, m := uint(1), 2; u < logn; u, m = u+1, m<<1 {
		ht := t >> 1
		hm := m >> 1
		for i1, j1 := 0, 0; i1 < hm; i1, j1 = i1+1, j1+t {
			j2 := j1 + ht
			sRe := fprGmTab[((m+i1)<<1)+0]
			sIm := fprGmTab[((m+i1)<<1)+1]
			for j := j1; j < j2; j++ {
				xRe := f[j]
				xIm := f[j+hn]
				yRe, yIm := fpcMul(f[j+ht], f[j+ht+hn], sRe, sIm)
				f[j], f[j+hn] = fpcAdd(xRe, xIm, yRe, yIm)
				f[j+ht], f[j+ht+hn] = fpcSub(xRe, xIm, yRe, yIm)
			}
		}
		t = ht
	}
}

func ifft(f []fpr, logn uint) {
	n := 1 << logn
	t := 1
	m := n
	hn := n >> 1
	for u := logn; u > 1; u-- {
		hm := m >> 1
		dt := t << 1
		for i1, j1 := 0, 0; j1 < hn; i1, j1 = i1+1, j1+dt {
			j2 := j1 + t
			sRe := fprGmTab[((hm+i1)<<1)+0]
			sIm := fprNeg(fprGmTab[((hm+i1)<<1)+1])
			for j := j1; j < j2; j++ {
				xRe := f[j]
				xIm := f[j+hn]
				yRe := f[j+t]
				yIm := f[j+t+hn]
				f[j], f[j+hn] = fpcAdd(xRe, xIm, yRe, yIm)
				xRe, xIm = fpcSub(xRe, xIm, yRe, yIm)
				f[j+t], f[j+t+hn] = fpcMul(xRe, xIm, sRe, sIm)
			}
		}
		t = dt
		m = hm
	}
	if logn > 0 {
		ni := fprP2Tab[logn]
		for u := range n {
			f[u] = fprMul(f[u], ni)
		}
	}
}

func polyAdd(a, b []fpr, logn uint) {
	n := 1 << logn
	for u := range n {
		a[u] = fprAdd(a[u], b[u])
	}
}

func polySub(a, b []fpr, logn uint) {
	n := 1 << logn
	for u := range n {
		a[u] = fprSub(a[u], b[u])
	}
}

func polyNeg(a []fpr, logn uint) {
	n := 1 << logn
	for u := range n {
		a[u] = fprNeg(a[u])
	}
}

func polyAdjFFT(a []fpr, logn uint) {
	n := 1 << logn
	for u := n >> 1; u < n; u++ {
		a[u] = fprNeg(a[u])
	}
}

func polyMulFFT(a, b []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		a[u], a[u+hn] = fpcMul(a[u], a[u+hn], b[u], b[u+hn])
	}
}

func polyMulAdjFFT(a, b []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		a[u], a[u+hn] = fpcMul(a[u], a[u+hn], b[u], fprNeg(b[u+hn]))
	}
}

func polyMulSelfAdjFFT(a []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		a[u] = fprAdd(fprSqr(a[u]), fprSqr(a[u+hn]))
		a[u+hn] = fprZero
	}
}

func polyMulConst(a []fpr, x fpr, logn uint) {
	n := 1 << logn
	for u := range n {
		a[u] = fprMul(a[u], x)
	}
}

func polyInvNorm2FFT(d, a, b []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		d[u] = fprInv(fprAdd(
			fprAdd(fprSqr(a[u]), fprSqr(a[u+hn])),
			fprAdd(fprSqr(b[u]), fprSqr(b[u+hn]))))
	}
}

func polyAddMulAdjFFT(d, F, G, f, g []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		aRe, aIm := fpcMul(F[u], F[u+hn], f[u], fprNeg(f[u+hn]))
		bRe, bIm := fpcMul(G[u], G[u+hn], g[u], fprNeg(g[u+hn]))
		d[u] = fprAdd(aRe, bRe)
		d[u+hn] = fprAdd(aIm, bIm)
	}
}

func polyMulAutoAdjFFT(a, b []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		a[u] = fprMul(a[u], b[u])
		a[u+hn] = fprMul(a[u+hn], b[u])
	}
}

func polyDivAutoAdjFFT(a, b []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		ib := fprInv(b[u])
		a[u] = fprMul(a[u], ib)
		a[u+hn] = fprMul(a[u+hn], ib)
	}
}

func polyLDLFFT(g00, g01, g11 []fpr, logn uint) {
	hn := 1 << (logn - 1)
	for u := range hn {
		g00Re, g00Im := g00[u], g00[u+hn]
		g01Re, g01Im := g01[u], g01[u+hn]
		g11Re, g11Im := g11[u], g11[u+hn]
		muRe, muIm := fpcDiv(g01Re, g01Im, g00Re, g00Im)
		pRe, pIm := fpcMul(muRe, muIm, g01Re, fprNeg(g01Im))
		g11[u], g11[u+hn] = fpcSub(g11Re, g11Im, pRe, pIm)
		g01[u] = muRe
		g01[u+hn] = fprNeg(muIm)
	}
}

func polySplitFFT(f0, f1, f []fpr, logn uint) {
	n := 1 << logn
	hn := n >> 1
	qn := hn >> 1

	// Handles logn == 1 (where qn == 0 and the loop is skipped).
	f0[0] = f[0]
	f1[0] = f[hn]

	for u := range qn {
		aRe, aIm := f[(u<<1)+0], f[(u<<1)+0+hn]
		bRe, bIm := f[(u<<1)+1], f[(u<<1)+1+hn]

		tRe, tIm := fpcAdd(aRe, aIm, bRe, bIm)
		f0[u] = fprHalf(tRe)
		f0[u+qn] = fprHalf(tIm)

		tRe, tIm = fpcSub(aRe, aIm, bRe, bIm)
		tRe, tIm = fpcMul(tRe, tIm,
			fprGmTab[((u+hn)<<1)+0],
			fprNeg(fprGmTab[((u+hn)<<1)+1]))
		f1[u] = fprHalf(tRe)
		f1[u+qn] = fprHalf(tIm)
	}
}

func polyMergeFFT(f, f0, f1 []fpr, logn uint) {
	n := 1 << logn
	hn := n >> 1
	qn := hn >> 1

	// Handles logn == 1 (where qn == 0 and the loop is skipped).
	f[0] = f0[0]
	f[hn] = f1[0]

	for u := range qn {
		aRe, aIm := f0[u], f0[u+qn]
		bRe, bIm := fpcMul(f1[u], f1[u+qn],
			fprGmTab[((u+hn)<<1)+0],
			fprGmTab[((u+hn)<<1)+1])
		tRe, tIm := fpcAdd(aRe, aIm, bRe, bIm)
		f[(u<<1)+0] = tRe
		f[(u<<1)+0+hn] = tIm
		tRe, tIm = fpcSub(aRe, aIm, bRe, bIm)
		f[(u<<1)+1] = tRe
		f[(u<<1)+1+hn] = tIm
	}
}
