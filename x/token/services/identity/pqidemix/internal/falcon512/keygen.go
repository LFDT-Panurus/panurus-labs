/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

//nolint:gosec // G115: bit-exact Falcon-512 NTRU keygen integer arithmetic
package falcon512

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"golang.org/x/crypto/sha3"
)

var (
	maxBLSmall = [11]int{1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209}
	maxBLLarge = [10]int{2, 2, 5, 7, 12, 21, 40, 78, 157, 308}
	bitLength  = [11]struct{ avg, std int }{
		{4, 0},
		{11, 1},
		{24, 1},
		{50, 1},
		{102, 1},
		{202, 2},
		{401, 4},
		{794, 5},
		{1577, 8},
		{3138, 13},
		{6308, 25},
	}
)

const depthIntFG = 4

func getShakeU64(rng sha3.ShakeHash) uint64 {
	var b [8]byte
	_, _ = rng.Read(b[:])
	v := binary.LittleEndian.Uint64(b[:])
	wipeSlice(b[:])

	return v
}

func mkgauss(rng sha3.ShakeHash, logn uint) int {
	g := 1 << (10 - logn)
	val := 0
	for range g {
		r := getShakeU64(rng)
		neg := uint32(r >> 63)
		r &= ^(uint64(1) << 63)
		f := uint32((r - gauss1024[0]) >> 63)

		var v uint32
		r = getShakeU64(rng)
		r &= ^(uint64(1) << 63)
		for k := uint32(1); k < uint32(len(gauss1024)); k++ {
			t := uint32((r-gauss1024[k])>>63) ^ 1
			v |= k & -(t & (f ^ 1))
			f |= t
		}
		v = (v ^ -neg) + neg
		val += int(int32(v))
	}

	return val
}

func polySmallMkgauss(rng sha3.ShakeHash, f []int8, logn uint) {
	n := 1 << logn
	var mod2 uint
	for u := range n {
		for {
			s := mkgauss(rng, logn)
			if s < -127 || s > 127 {
				continue
			}
			if u == n-1 {
				if (mod2 ^ uint(s&1)) == 0 {
					continue
				}
			} else {
				mod2 ^= uint(s & 1)
			}
			f[u] = int8(s)

			break
		}
	}
}

func polySmallSqnorm(f []int8, logn uint) uint32 {
	n := 1 << logn
	var s, ng uint32
	for u := range n {
		z := int32(f[u])
		s += uint32(z * z)
		ng |= s
	}

	return s | -(ng >> 31)
}

func makeFGStep(fs, gs []uint32, logn, depth uint, inNTT, outNTT bool) (fd, gd []uint32) {
	n := 1 << logn
	hn := n >> 1
	slen := maxBLSmall[depth]
	tlen := maxBLSmall[depth+1]

	fd = make([]uint32, hn*tlen)
	gd = make([]uint32, hn*tlen)
	gm := make([]uint32, max(n, slen))
	igm := make([]uint32, n)
	t1 := make([]uint32, n)
	defer func() {
		wipeSlice(gm)
		wipeSlice(igm)
		wipeSlice(t1)
	}()

	for u := range slen {
		p := primes[u].p
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)
		modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)

		for v := range n {
			t1[v] = fs[v*slen+u]
		}
		if !inNTT {
			modpNTT2(t1, gm, logn, p, p0i)
		}
		for v := range hn {
			w0 := t1[(v<<1)+0]
			w1 := t1[(v<<1)+1]
			fd[v*tlen+u] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i)
		}
		if inNTT {
			modpINTT2Ext(fs[u:], slen, igm, logn, p, p0i)
		}

		for v := range n {
			t1[v] = gs[v*slen+u]
		}
		if !inNTT {
			modpNTT2(t1, gm, logn, p, p0i)
		}
		for v := range hn {
			w0 := t1[(v<<1)+0]
			w1 := t1[(v<<1)+1]
			gd[v*tlen+u] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i)
		}
		if inNTT {
			modpINTT2Ext(gs[u:], slen, igm, logn, p, p0i)
		}

		if !outNTT {
			modpINTT2Ext(fd[u:], tlen, igm, logn-1, p, p0i)
			modpINTT2Ext(gd[u:], tlen, igm, logn-1, p, p0i)
		}
	}

	zintRebuildCRT(fs, slen, slen, n, true, gm)
	zintRebuildCRT(gs, slen, slen, n, true, gm)

	for u := slen; u < tlen; u++ {
		p := primes[u].p
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)
		Rx := modpRx(uint(slen), p, p0i, R2)
		modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)

		for v := range n {
			t1[v] = zintModSmallSigned(fs[v*slen:], slen, p, p0i, R2, Rx)
		}
		modpNTT2(t1, gm, logn, p, p0i)
		for v := range hn {
			w0 := t1[(v<<1)+0]
			w1 := t1[(v<<1)+1]
			fd[v*tlen+u] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i)
		}

		for v := range n {
			t1[v] = zintModSmallSigned(gs[v*slen:], slen, p, p0i, R2, Rx)
		}
		modpNTT2(t1, gm, logn, p, p0i)
		for v := range hn {
			w0 := t1[(v<<1)+0]
			w1 := t1[(v<<1)+1]
			gd[v*tlen+u] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i)
		}

		if !outNTT {
			modpINTT2Ext(fd[u:], tlen, igm, logn-1, p, p0i)
			modpINTT2Ext(gd[u:], tlen, igm, logn-1, p, p0i)
		}
	}

	return fd, gd
}

func makeFG(f, g []int8, logn, depth uint, outNTT bool) (ft, gt []uint32) {
	n := 1 << logn
	p0 := primes[0].p
	ft = make([]uint32, n)
	gt = make([]uint32, n)
	for u := range n {
		ft[u] = modpSet(int32(f[u]), p0)
		gt[u] = modpSet(int32(g[u]), p0)
	}
	if depth == 0 && outNTT {
		p0i := modpNinv31(p0)
		gm := make([]uint32, n)
		igm := make([]uint32, n)
		defer func() {
			wipeSlice(gm)
			wipeSlice(igm)
		}()
		modpMkgm2(gm, igm, logn, primes[0].g, p0, p0i)
		modpNTT2(ft, gm, logn, p0, p0i)
		modpNTT2(gt, gm, logn, p0, p0i)

		return ft, gt
	}
	for d := range depth {
		nextF, nextG := makeFGStep(ft, gt, logn-d, d, d != 0, (d+1) < depth || outNTT)
		wipeSlice(ft)
		wipeSlice(gt)
		ft, gt = nextF, nextG
	}

	return ft, gt
}

func solveNTRUDeepest(lognTop uint, f, g []int8) (Fp, Gp []uint32, ok bool) {
	length := maxBLSmall[lognTop]
	fp, gp := makeFG(f, g, lognTop, lognTop, false)
	defer func() {
		wipeSlice(fp)
		wipeSlice(gp)
	}()

	tmp := make([]uint32, length)
	defer wipeSlice(tmp)

	// Rebuild both resultants (nonnegative).
	both := make([]uint32, 2*length)
	defer wipeSlice(both)
	copy(both[:length], fp)
	copy(both[length:], gp)
	zintRebuildCRT(both, length, length, 2, false, tmp)

	Fp = make([]uint32, length)
	Gp = make([]uint32, length)
	if !zintBezout(Gp, Fp, both[:length], both[length:], length) {
		wipeSlice(Fp)
		wipeSlice(Gp)

		return nil, nil, false
	}
	if zintMulSmall(Fp, length, Q) != 0 || zintMulSmall(Gp, length, Q) != 0 {
		wipeSlice(Fp)
		wipeSlice(Gp)

		return nil, nil, false
	}

	return Fp, Gp, true
}

func solveNTRUIntermediate(lognTop uint, f, g []int8, depth uint, Fd, Gd []uint32) (outF, outG []uint32, ok bool) {
	logn := lognTop - depth
	n := 1 << logn
	hn := n >> 1
	slen := maxBLSmall[depth]
	dlen := maxBLSmall[depth+1]
	llen := maxBLLarge[depth]

	ft, gt := makeFG(f, g, lognTop, depth, true)
	defer func() {
		wipeSlice(ft)
		wipeSlice(gt)
	}()

	Ft := make([]uint32, n*llen)
	Gt := make([]uint32, n*llen)
	defer func() {
		wipeSlice(Ft)
		wipeSlice(Gt)
	}()

	for u := range llen {
		p := primes[u].p
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)
		Rx := modpRx(uint(dlen), p, p0i, R2)
		for v := range hn {
			Ft[v*llen+u] = zintModSmallSigned(Fd[v*dlen:], dlen, p, p0i, R2, Rx)
			Gt[v*llen+u] = zintModSmallSigned(Gd[v*dlen:], dlen, p, p0i, R2, Rx)
		}
	}

	gm := make([]uint32, n)
	igm := make([]uint32, n)
	fx := make([]uint32, n)
	gx := make([]uint32, n)
	Fp := make([]uint32, hn)
	Gp := make([]uint32, hn)
	crtTmp := make([]uint32, max(llen, slen))
	defer func() {
		wipeSlice(gm)
		wipeSlice(igm)
		wipeSlice(fx)
		wipeSlice(gx)
		wipeSlice(Fp)
		wipeSlice(Gp)
		wipeSlice(crtTmp)
	}()

	for u := range llen {
		p := primes[u].p
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)

		if u == slen {
			zintRebuildCRT(ft, slen, slen, n, true, crtTmp)
			zintRebuildCRT(gt, slen, slen, n, true, crtTmp)
		}

		modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)
		if u < slen {
			for v := range n {
				fx[v] = ft[v*slen+u]
				gx[v] = gt[v*slen+u]
			}
			modpINTT2Ext(ft[u:], slen, igm, logn, p, p0i)
			modpINTT2Ext(gt[u:], slen, igm, logn, p, p0i)
		} else {
			Rx := modpRx(uint(slen), p, p0i, R2)
			for v := range n {
				fx[v] = zintModSmallSigned(ft[v*slen:], slen, p, p0i, R2, Rx)
				gx[v] = zintModSmallSigned(gt[v*slen:], slen, p, p0i, R2, Rx)
			}
			modpNTT2(fx, gm, logn, p, p0i)
			modpNTT2(gx, gm, logn, p, p0i)
		}

		for v := range hn {
			Fp[v] = Ft[v*llen+u]
			Gp[v] = Gt[v*llen+u]
		}
		modpNTT2(Fp, gm, logn-1, p, p0i)
		modpNTT2(Gp, gm, logn-1, p, p0i)

		for v := range hn {
			ftA := fx[(v<<1)+0]
			ftB := fx[(v<<1)+1]
			gtA := gx[(v<<1)+0]
			gtB := gx[(v<<1)+1]
			mFp := modpMontymul(Fp[v], R2, p, p0i)
			mGp := modpMontymul(Gp[v], R2, p, p0i)
			base := (v << 1) * llen
			Ft[base+u] = modpMontymul(gtB, mFp, p, p0i)
			Ft[base+llen+u] = modpMontymul(gtA, mFp, p, p0i)
			Gt[base+u] = modpMontymul(ftB, mGp, p, p0i)
			Gt[base+llen+u] = modpMontymul(ftA, mGp, p, p0i)
		}
		modpINTT2Ext(Ft[u:], llen, igm, logn, p, p0i)
		modpINTT2Ext(Gt[u:], llen, igm, logn, p, p0i)
	}

	zintRebuildCRT(Ft, llen, llen, n, true, crtTmp)
	zintRebuildCRT(Gt, llen, llen, n, true, crtTmp)

	// Babai reduction.
	rt1 := make([]fpr, n)
	rt2 := make([]fpr, n)
	rt3 := make([]fpr, n)
	rt4 := make([]fpr, n)
	rt5 := make([]fpr, hn)
	k := make([]int32, n)
	defer func() {
		wipeSlice(rt1)
		wipeSlice(rt2)
		wipeSlice(rt3)
		wipeSlice(rt4)
		wipeSlice(rt5)
		wipeSlice(k)
	}()

	rlen := min(slen, 10)
	polyBigToFP(rt3, ft[slen-rlen:], rlen, slen, logn)
	polyBigToFP(rt4, gt[slen-rlen:], rlen, slen, logn)
	scaleFG := 31 * (slen - rlen)
	minblFG := bitLength[depth].avg - 6*bitLength[depth].std
	maxblFG := bitLength[depth].avg + 6*bitLength[depth].std

	fft(rt3, logn)
	fft(rt4, logn)
	polyInvNorm2FFT(rt5, rt3, rt4, logn)
	polyAdjFFT(rt3, logn)
	polyAdjFFT(rt4, logn)

	FGlen := llen
	maxblBigFG := 31 * llen
	scaleK := maxblBigFG - minblFG

	for {
		rlen = min(FGlen, 10)
		scaleBigFG := 31 * (FGlen - rlen)
		polyBigToFP(rt1, Ft[FGlen-rlen:], rlen, llen, logn)
		polyBigToFP(rt2, Gt[FGlen-rlen:], rlen, llen, logn)

		fft(rt1, logn)
		fft(rt2, logn)
		polyMulFFT(rt1, rt3, logn)
		polyMulFFT(rt2, rt4, logn)
		polyAdd(rt2, rt1, logn)
		polyMulAutoAdjFFT(rt2, rt5, logn)
		ifft(rt2, logn)

		dc := scaleK - scaleBigFG + scaleFG
		pt := fprOneHalf
		if dc < 0 {
			dc = -dc
			pt = fprTwo
		}
		pdc := fprOne
		for dc != 0 {
			if (dc & 1) != 0 {
				pdc = fprMul(pdc, pt)
			}
			dc >>= 1
			pt = fprSqr(pt)
		}

		for u := range n {
			xv := fprMul(rt2[u], pdc)
			if fprLt(fprMTwo31m1, xv) == 0 || fprLt(xv, fprPTwo31m1) == 0 {
				return nil, nil, false
			}
			k[u] = int32(fprRint(xv))
		}

		sch := uint32(scaleK / 31)
		scl := uint32(scaleK % 31)
		if depth <= depthIntFG {
			polySubScaledNTT(Ft, FGlen, llen, ft, slen, slen, k, sch, scl, logn)
			polySubScaledNTT(Gt, FGlen, llen, gt, slen, slen, k, sch, scl, logn)
		} else {
			polySubScaled(Ft, FGlen, llen, ft, slen, slen, k, sch, scl, logn)
			polySubScaled(Gt, FGlen, llen, gt, slen, slen, k, sch, scl, logn)
		}

		newMaxblFG := scaleK + maxblFG + 10
		if newMaxblFG < maxblBigFG {
			maxblBigFG = newMaxblFG
			if FGlen*31 >= maxblBigFG+31 {
				FGlen--
			}
		}

		if scaleK <= 0 {
			break
		}
		scaleK -= 25
		if scaleK < 0 {
			scaleK = 0
		}
	}

	if FGlen < slen {
		for u := range n {
			base := u * llen
			sw := (-(Ft[base+FGlen-1] >> 30)) >> 1
			for v := FGlen; v < slen; v++ {
				Ft[base+v] = sw
			}
			sw = (-(Gt[base+FGlen-1] >> 30)) >> 1
			for v := FGlen; v < slen; v++ {
				Gt[base+v] = sw
			}
		}
	}

	outF = make([]uint32, n*slen)
	outG = make([]uint32, n*slen)
	for u := range n {
		copy(outF[u*slen:(u+1)*slen], Ft[u*llen:u*llen+slen])
		copy(outG[u*slen:(u+1)*slen], Gt[u*llen:u*llen+slen])
	}

	return outF, outG, true
}

func solveNTRUBinaryDepth1(lognTop uint, f, g []int8, Fd, Gd []uint32) (outF, outG []uint32, ok bool) {
	const depth = 1
	nTop := 1 << lognTop
	logn := lognTop - depth
	n := 1 << logn
	hn := n >> 1
	slen := maxBLSmall[depth]
	dlen := maxBLSmall[depth+1]
	llen := maxBLLarge[depth]

	Ft := make([]uint32, n*llen)
	Gt := make([]uint32, n*llen)
	ft := make([]uint32, n*slen)
	gt := make([]uint32, n*slen)
	gm := make([]uint32, nTop)
	igm := make([]uint32, nTop)
	fx := make([]uint32, nTop)
	gx := make([]uint32, nTop)
	Fp := make([]uint32, hn)
	Gp := make([]uint32, hn)
	crtTmp := make([]uint32, max(llen, slen))
	defer func() {
		wipeSlice(Ft)
		wipeSlice(Gt)
		wipeSlice(ft)
		wipeSlice(gt)
		wipeSlice(gm)
		wipeSlice(igm)
		wipeSlice(fx)
		wipeSlice(gx)
		wipeSlice(Fp)
		wipeSlice(Gp)
		wipeSlice(crtTmp)
	}()

	for u := range llen {
		p := primes[u].p
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)
		Rx := modpRx(uint(dlen), p, p0i, R2)
		for v := range hn {
			Ft[v*llen+u] = zintModSmallSigned(Fd[v*dlen:], dlen, p, p0i, R2, Rx)
			Gt[v*llen+u] = zintModSmallSigned(Gd[v*dlen:], dlen, p, p0i, R2, Rx)
		}
	}

	for u := range llen {
		p := primes[u].p
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)
		modpMkgm2(gm, igm, lognTop, primes[u].g, p, p0i)

		for v := range nTop {
			fx[v] = modpSet(int32(f[v]), p)
			gx[v] = modpSet(int32(g[v]), p)
		}
		modpNTT2(fx, gm, lognTop, p, p0i)
		modpNTT2(gx, gm, lognTop, p, p0i)
		for e := lognTop; e > logn; e-- {
			modpPolyRecRes(fx, e, p, p0i, R2)
			modpPolyRecRes(gx, e, p, p0i, R2)
		}

		for v := range hn {
			Fp[v] = Ft[v*llen+u]
			Gp[v] = Gt[v*llen+u]
		}
		modpNTT2(Fp, gm, logn-1, p, p0i)
		modpNTT2(Gp, gm, logn-1, p, p0i)

		for v := range hn {
			ftA := fx[(v<<1)+0]
			ftB := fx[(v<<1)+1]
			gtA := gx[(v<<1)+0]
			gtB := gx[(v<<1)+1]
			mFp := modpMontymul(Fp[v], R2, p, p0i)
			mGp := modpMontymul(Gp[v], R2, p, p0i)
			base := (v << 1) * llen
			Ft[base+u] = modpMontymul(gtB, mFp, p, p0i)
			Ft[base+llen+u] = modpMontymul(gtA, mFp, p, p0i)
			Gt[base+u] = modpMontymul(ftB, mGp, p, p0i)
			Gt[base+llen+u] = modpMontymul(ftA, mGp, p, p0i)
		}
		modpINTT2Ext(Ft[u:], llen, igm, logn, p, p0i)
		modpINTT2Ext(Gt[u:], llen, igm, logn, p, p0i)

		if u < slen {
			modpINTT2(fx, igm, logn, p, p0i)
			modpINTT2(gx, igm, logn, p, p0i)
			for v := range n {
				ft[v*slen+u] = fx[v]
				gt[v*slen+u] = gx[v]
			}
		}
	}

	zintRebuildCRT(Ft, llen, llen, n, true, crtTmp)
	zintRebuildCRT(Gt, llen, llen, n, true, crtTmp)
	zintRebuildCRT(ft, slen, slen, n, true, crtTmp)
	zintRebuildCRT(gt, slen, slen, n, true, crtTmp)

	rt1 := make([]fpr, n)
	rt2 := make([]fpr, n)
	rt3 := make([]fpr, n)
	rt4 := make([]fpr, n)
	rt5 := make([]fpr, n)
	rt6 := make([]fpr, hn)
	defer func() {
		wipeSlice(rt1)
		wipeSlice(rt2)
		wipeSlice(rt3)
		wipeSlice(rt4)
		wipeSlice(rt5)
		wipeSlice(rt6)
	}()

	polyBigToFP(rt1, Ft, llen, llen, logn)
	polyBigToFP(rt2, Gt, llen, llen, logn)
	polyBigToFP(rt3, ft, slen, slen, logn)
	polyBigToFP(rt4, gt, slen, slen, logn)

	fft(rt1, logn)
	fft(rt2, logn)
	fft(rt3, logn)
	fft(rt4, logn)
	polyAddMulAdjFFT(rt5, rt1, rt2, rt3, rt4, logn)
	polyInvNorm2FFT(rt6, rt3, rt4, logn)
	polyMulAutoAdjFFT(rt5, rt6, logn)
	ifft(rt5, logn)

	for u := range n {
		z := rt5[u]
		if fprLt(z, fprPTwo63m1) == 0 || fprLt(fprMTwo63m1, z) == 0 {
			return nil, nil, false
		}
		rt5[u] = fprOf(fprRint(z))
	}
	fft(rt5, logn)

	polyMulFFT(rt3, rt5, logn)
	polyMulFFT(rt4, rt5, logn)
	polySub(rt1, rt3, logn)
	polySub(rt2, rt4, logn)
	ifft(rt1, logn)
	ifft(rt2, logn)

	outF = make([]uint32, n)
	outG = make([]uint32, n)
	for u := range n {
		outF[u] = uint32(fprRint(rt1[u]))
		outG[u] = uint32(fprRint(rt2[u]))
	}

	return outF, outG, true
}

func solveNTRUBinaryDepth0(logn uint, f, g []int8, Fd, Gd []uint32) (outF, outG []uint32) {
	n := 1 << logn
	hn := n >> 1
	p := primes[0].p
	p0i := modpNinv31(p)
	R2 := modpR2(p, p0i)

	gm := make([]uint32, n)
	igm := make([]uint32, n)
	Fp := make([]uint32, hn)
	Gp := make([]uint32, hn)
	ft := make([]uint32, n)
	gt := make([]uint32, n)
	t2 := make([]uint32, n)
	t3 := make([]uint32, n)
	t4 := make([]uint32, n)
	t5 := make([]uint32, n)
	rt2 := make([]fpr, hn)
	rt3 := make([]fpr, n)
	defer func() {
		wipeSlice(gm)
		wipeSlice(igm)
		wipeSlice(Fp)
		wipeSlice(Gp)
		wipeSlice(ft)
		wipeSlice(gt)
		wipeSlice(t2)
		wipeSlice(t3)
		wipeSlice(t4)
		wipeSlice(t5)
		wipeSlice(rt2)
		wipeSlice(rt3)
	}()

	modpMkgm2(gm, igm, logn, primes[0].g, p, p0i)
	for u := range hn {
		Fp[u] = modpSet(zintOneToPlain(Fd[u]), p)
		Gp[u] = modpSet(zintOneToPlain(Gd[u]), p)
	}
	modpNTT2(Fp, gm, logn-1, p, p0i)
	modpNTT2(Gp, gm, logn-1, p, p0i)

	for u := range n {
		ft[u] = modpSet(int32(f[u]), p)
		gt[u] = modpSet(int32(g[u]), p)
	}
	modpNTT2(ft, gm, logn, p, p0i)
	modpNTT2(gt, gm, logn, p, p0i)

	outF = make([]uint32, n)
	outG = make([]uint32, n)
	for u := 0; u < n; u += 2 {
		ftA := ft[u+0]
		ftB := ft[u+1]
		gtA := gt[u+0]
		gtB := gt[u+1]
		mFp := modpMontymul(Fp[u>>1], R2, p, p0i)
		mGp := modpMontymul(Gp[u>>1], R2, p, p0i)
		outF[u+0] = modpMontymul(gtB, mFp, p, p0i)
		outF[u+1] = modpMontymul(gtA, mFp, p, p0i)
		outG[u+0] = modpMontymul(ftB, mGp, p, p0i)
		outG[u+1] = modpMontymul(ftA, mGp, p, p0i)
	}
	// outF, outG are already in NTT representation mod p (identical to iNTT then NTT).
	// Compute F*adj(f)+G*adj(g) in t2, and f*adj(f)+g*adj(g) in t3.
	t4[0] = modpSet(int32(f[0]), p)
	t5[0] = t4[0]
	for u := 1; u < n; u++ {
		t4[u] = modpSet(int32(f[u]), p)
		t5[n-u] = modpSet(-int32(f[u]), p)
	}
	modpNTT2(t4, gm, logn, p, p0i)
	modpNTT2(t5, gm, logn, p, p0i)
	for u := range n {
		w := modpMontymul(t5[u], R2, p, p0i)
		t2[u] = modpMontymul(w, outF[u], p, p0i)
		t3[u] = modpMontymul(w, t4[u], p, p0i)
	}

	t4[0] = modpSet(int32(g[0]), p)
	t5[0] = t4[0]
	for u := 1; u < n; u++ {
		t4[u] = modpSet(int32(g[u]), p)
		t5[n-u] = modpSet(-int32(g[u]), p)
	}
	modpNTT2(t4, gm, logn, p, p0i)
	modpNTT2(t5, gm, logn, p, p0i)
	for u := range n {
		w := modpMontymul(t5[u], R2, p, p0i)
		t2[u] = modpAdd(t2[u], modpMontymul(w, outG[u], p, p0i), p)
		t3[u] = modpAdd(t3[u], modpMontymul(w, t4[u], p, p0i), p)
	}

	modpINTT2(t2, igm, logn, p, p0i)
	modpINTT2(t3, igm, logn, p, p0i)

	for u := range n {
		rt3[u] = fprOf(int64(modpNorm(t3[u], p)))
	}
	fft(rt3, logn)
	copy(rt2, rt3[:hn])

	for u := range n {
		rt3[u] = fprOf(int64(modpNorm(t2[u], p)))
	}
	fft(rt3, logn)
	polyDivAutoAdjFFT(rt3, rt2, logn)
	ifft(rt3, logn)

	for u := range n {
		t2[u] = modpSet(int32(fprRint(rt3[u])), p)
	}
	modpNTT2(t2, gm, logn, p, p0i)
	for u := range n {
		kw := modpMontymul(t2[u], R2, p, p0i)
		outF[u] = modpSub(outF[u], modpMontymul(kw, ft[u], p, p0i), p)
		outG[u] = modpSub(outG[u], modpMontymul(kw, gt[u], p, p0i), p)
	}
	modpINTT2(outF, igm, logn, p, p0i)
	modpINTT2(outG, igm, logn, p, p0i)
	for u := range n {
		outF[u] = uint32(modpNorm(outF[u], p))
		outG[u] = uint32(modpNorm(outG[u], p))
	}

	return outF, outG
}

// checkNTRUEquation verifies the exact integer NTRU equation f*G - g*F == Q in
// Z[X]/(X^512+1) via NTT mod primes[0].p = 2147473409. Since |f|,|g| <= 31 and
// |F|,|G| <= 127, every coefficient of f*G - g*F has magnitude <= 2*512*31*127
// (~4.03e6) << p/2 (~1.07e9), so equality mod p is exact over Z.
func checkNTRUEquation(f, g, F, G []int8) bool {
	p := primes[0].p
	p0i := modpNinv31(p)
	var ft, gt, Ft, Gt, gm, igm [N]uint32
	defer func() {
		wipeSlice(ft[:])
		wipeSlice(gt[:])
		wipeSlice(Ft[:])
		wipeSlice(Gt[:])
		wipeSlice(gm[:])
		wipeSlice(igm[:])
	}()

	modpMkgm2(gm[:], igm[:], LogN, primes[0].g, p, p0i)
	for u := range N {
		ft[u] = modpSet(int32(f[u]), p)
		gt[u] = modpSet(int32(g[u]), p)
		Ft[u] = modpSet(int32(F[u]), p)
		Gt[u] = modpSet(int32(G[u]), p)
	}
	modpNTT2(ft[:], gm[:], LogN, p, p0i)
	modpNTT2(gt[:], gm[:], LogN, p, p0i)
	modpNTT2(Ft[:], gm[:], LogN, p, p0i)
	modpNTT2(Gt[:], gm[:], LogN, p, p0i)

	r := modpMontymul(Q, 1, p, p0i)
	var diff uint32
	for u := range N {
		z := modpSub(
			modpMontymul(ft[u], Gt[u], p, p0i),
			modpMontymul(gt[u], Ft[u], p, p0i),
			p)
		diff |= z ^ r
	}

	return diff == 0
}

func solveNTRU(F, G, f, g []int8, lim int32) bool {
	Fd, Gd, ok := solveNTRUDeepest(LogN, f, g)
	if !ok {
		return false
	}
	defer func() {
		wipeSlice(Fd)
		wipeSlice(Gd)
	}()

	for depth := uint(LogN - 1); depth >= 2; depth-- {
		nextF, nextG, ok := solveNTRUIntermediate(LogN, f, g, depth, Fd, Gd)
		wipeSlice(Fd)
		wipeSlice(Gd)
		if !ok {
			return false
		}
		Fd, Gd = nextF, nextG
	}

	nextF, nextG, ok := solveNTRUBinaryDepth1(LogN, f, g, Fd, Gd)
	wipeSlice(Fd)
	wipeSlice(Gd)
	if !ok {
		return false
	}
	Fd, Gd = nextF, nextG

	finalF, finalG := solveNTRUBinaryDepth0(LogN, f, g, Fd, Gd)
	wipeSlice(Fd)
	wipeSlice(Gd)
	defer func() {
		wipeSlice(finalF)
		wipeSlice(finalG)
	}()

	if !polyBigToSmall(F, finalF, lim, LogN) || !polyBigToSmall(G, finalG, lim, LogN) {
		return false
	}

	return checkNTRUEquation(f, g, F, G)
}

// Keygen generates a fresh Falcon-512 issuer keypair (pk: 897 B, sk: 1281 B).
func Keygen() (pk, sk []byte, err error) {
	var seed [48]byte
	defer wipeSlice(seed[:])
	if _, err = rand.Read(seed[:]); err != nil {
		return nil, nil, errors.Wrap(err, "falcon512: reading OS randomness")
	}

	return keygenFromSeed(seed[:])
}

func keygenFromSeed(seed []byte) (pk, sk []byte, err error) {
	rng := sha3.NewShake256()
	defer rng.Reset()
	_, _ = rng.Write(seed)

	var f, g, F, G [N]int8
	var h [N]uint16
	var rt1, rt2 [N]fpr
	var rt3 [N / 2]fpr
	defer func() {
		wipeSlice(f[:])
		wipeSlice(g[:])
		wipeSlice(F[:])
		wipeSlice(G[:])
		wipeSlice(h[:])
		wipeSlice(rt1[:])
		wipeSlice(rt2[:])
		wipeSlice(rt3[:])
	}()

	for {
		polySmallMkgauss(rng, f[:], LogN)
		polySmallMkgauss(rng, g[:], LogN)

		lim := int8(1 << (maxFGBits - 1)) // 32
		inBounds := true
		for u := range N {
			if f[u] >= lim || f[u] <= -lim || g[u] >= lim || g[u] <= -lim {
				inBounds = false

				break
			}
		}
		if !inBounds {
			continue
		}

		normf := polySmallSqnorm(f[:], LogN)
		normg := polySmallSqnorm(g[:], LogN)
		norm := (normf + normg) | -((normf | normg) >> 31)
		if norm >= 16823 {
			continue
		}

		smallintsToFPR(rt1[:], f[:], LogN)
		smallintsToFPR(rt2[:], g[:], LogN)
		fft(rt1[:], LogN)
		fft(rt2[:], LogN)
		polyInvNorm2FFT(rt3[:], rt1[:], rt2[:], LogN)
		polyAdjFFT(rt1[:], LogN)
		polyAdjFFT(rt2[:], LogN)
		polyMulConst(rt1[:], fprQ, LogN)
		polyMulConst(rt2[:], fprQ, LogN)
		polyMulAutoAdjFFT(rt1[:], rt3[:], LogN)
		polyMulAutoAdjFFT(rt2[:], rt3[:], LogN)
		ifft(rt1[:], LogN)
		ifft(rt2[:], LogN)

		bnorm := fprZero
		for u := range N {
			bnorm = fprAdd(bnorm, fprSqr(rt1[u]))
			bnorm = fprAdd(bnorm, fprSqr(rt2[u]))
		}
		if fprLt(bnorm, fprBNormMax) == 0 {
			continue
		}

		if !computePublic(h[:], f[:], g[:]) {
			continue
		}

		bigLim := int32((1 << (maxBigFGBits - 1)) - 1) // 127
		if !solveNTRU(F[:], G[:], f[:], g[:], bigLim) {
			continue
		}

		break
	}

	pk = make([]byte, PubKeyLen)
	pk[0] = pkHeaderByte
	if modqEncode(pk[1:], h[:]) != PubKeyLen-1 {
		return nil, nil, errors.New("falcon512: failed to encode public key")
	}

	sk = make([]byte, PrivKeyLen)
	sk[0] = skHeaderByte
	u := 1
	v := trimI8Encode(sk[u:], f[:], maxFGBits)
	if v == 0 {
		wipeSlice(sk)

		return nil, nil, errors.New("falcon512: failed to encode f")
	}
	u += v
	v = trimI8Encode(sk[u:], g[:], maxFGBits)
	if v == 0 {
		wipeSlice(sk)

		return nil, nil, errors.New("falcon512: failed to encode g")
	}
	u += v
	v = trimI8Encode(sk[u:], F[:], maxBigFGBits)
	if v == 0 || u+v != PrivKeyLen {
		wipeSlice(sk)

		return nil, nil, errors.New("falcon512: failed to encode F")
	}

	return pk, sk, nil
}

// decodeAndVerifyPrivKey decodes (f, g, F) from sk, recovers G via
// completePrivate, and verifies the exact integer NTRU equation f*G - g*F == Q.
func decodeAndVerifyPrivKey(f, g, F, G *[N]int8, sk []byte) error {
	if len(sk) != PrivKeyLen || sk[0] != skHeaderByte {
		return errors.New("falcon512: malformed private key header or length")
	}
	u := 1
	v := trimI8Decode(f[:], maxFGBits, sk[u:])
	if v == 0 {
		return errors.New("falcon512: malformed private key f")
	}
	u += v
	v = trimI8Decode(g[:], maxFGBits, sk[u:])
	if v == 0 {
		return errors.New("falcon512: malformed private key g")
	}
	u += v
	v = trimI8Decode(F[:], maxBigFGBits, sk[u:])
	if v == 0 || u+v != PrivKeyLen {
		return errors.New("falcon512: malformed private key F")
	}
	if !completePrivate(G[:], f[:], g[:], F[:]) {
		return errors.New("falcon512: failed to complete private key G")
	}
	if !checkNTRUEquation(f[:], g[:], F[:], G[:]) {
		return errors.New("falcon512: private key fails integer NTRU equation f*G - g*F = q")
	}

	return nil
}

// CheckKeypair verifies that sk (1281 B) is a canonical Falcon-512 private key
// satisfying f*G - g*F == Q and that its derived public key matches pk (897 B).
func CheckKeypair(sk, pk []byte) error {
	if len(pk) != PubKeyLen || pk[0] != pkHeaderByte {
		return errors.New("falcon512: malformed public key header or length")
	}
	var hpk, h [N]uint16
	var f, g, F, G [N]int8
	var recomputedPK [PubKeyLen]byte
	defer func() {
		wipeSlice(hpk[:])
		wipeSlice(h[:])
		wipeSlice(f[:])
		wipeSlice(g[:])
		wipeSlice(F[:])
		wipeSlice(G[:])
		wipeSlice(recomputedPK[:])
	}()

	if modqDecode(hpk[:], pk[1:]) != PubKeyLen-1 {
		return errors.New("falcon512: malformed public key coefficients")
	}
	if err := decodeAndVerifyPrivKey(&f, &g, &F, &G, sk); err != nil {
		return err
	}
	if !computePublic(h[:], f[:], g[:]) {
		return errors.New("falcon512: failed to compute public key from private key")
	}
	recomputedPK[0] = pkHeaderByte
	if modqEncode(recomputedPK[1:], h[:]) != PubKeyLen-1 {
		return errors.New("falcon512: failed to encode recomputed public key")
	}
	if subtle.ConstantTimeCompare(recomputedPK[:], pk) != 1 {
		return errors.New("falcon512: public key does not match private key")
	}

	return nil
}
