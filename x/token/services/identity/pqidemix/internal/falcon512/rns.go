/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

//nolint:gosec // G115: bit-exact Falcon-512 31-bit RNS/bignum arithmetic
package falcon512

func modpSet(x int32, p uint32) uint32 {
	w := uint32(x)
	w += p & -(w >> 31)

	return w
}

func modpNorm(x, p uint32) int32 {
	return int32(x - (p & (((x - ((p + 1) >> 1)) >> 31) - 1)))
}

func modpNinv31(p uint32) uint32 {
	y := 2 - p
	y *= 2 - p*y
	y *= 2 - p*y
	y *= 2 - p*y
	y *= 2 - p*y

	return 0x7FFFFFFF & -y
}

func modpR(p uint32) uint32 {
	return (uint32(1) << 31) - p
}

func modpAdd(a, b, p uint32) uint32 {
	d := a + b - p
	d += p & -(d >> 31)

	return d
}

func modpSub(a, b, p uint32) uint32 {
	d := a - b
	d += p & -(d >> 31)

	return d
}

func modpMontymul(a, b, p, p0i uint32) uint32 {
	z := uint64(a) * uint64(b)
	w := ((z * uint64(p0i)) & 0x7FFFFFFF) * uint64(p)
	d := uint32((z+w)>>31) - p
	d += p & -(d >> 31)

	return d
}

func modpR2(p, p0i uint32) uint32 {
	z := modpR(p)
	z = modpAdd(z, z, p)
	z = modpMontymul(z, z, p, p0i)
	z = modpMontymul(z, z, p, p0i)
	z = modpMontymul(z, z, p, p0i)
	z = modpMontymul(z, z, p, p0i)
	z = modpMontymul(z, z, p, p0i)

	return (z + (p & -(z & 1))) >> 1
}

func modpRx(x uint, p, p0i, R2 uint32) uint32 {
	x--
	r := R2
	z := modpR(p)
	for i := uint(0); (uint(1) << i) <= x; i++ {
		if (x & (uint(1) << i)) != 0 {
			z = modpMontymul(z, r, p, p0i)
		}
		r = modpMontymul(r, r, p, p0i)
	}

	return z
}

func modpDiv(a, b, p, p0i, R uint32) uint32 {
	e := p - 2
	z := R
	for i := 30; i >= 0; i-- {
		z = modpMontymul(z, z, p, p0i)
		z2 := modpMontymul(z, b, p, p0i)
		z ^= (z ^ z2) & -((e >> uint(i)) & 1)
	}
	z = modpMontymul(z, 1, p, p0i)

	return modpMontymul(a, z, p, p0i)
}

func modpMkgm2(gm, igm []uint32, logn uint, g, p, p0i uint32) {
	n := 1 << logn
	R2 := modpR2(p, p0i)
	g = modpMontymul(g, R2, p, p0i)
	for k := logn; k < 10; k++ {
		g = modpMontymul(g, g, p, p0i)
	}
	ig := modpDiv(R2, g, p, p0i, modpR(p))
	k := 10 - logn
	x1 := modpR(p)
	x2 := x1
	for u := range n {
		v := rev10[u<<k]
		gm[v] = x1
		igm[v] = x2
		x1 = modpMontymul(x1, g, p, p0i)
		x2 = modpMontymul(x2, ig, p, p0i)
	}
}

func modpNTT2Ext(a []uint32, stride int, gm []uint32, logn uint, p, p0i uint32) {
	if logn == 0 {
		return
	}
	n := 1 << logn
	t := n
	for m := 1; m < n; m <<= 1 {
		ht := t >> 1
		for u, v1 := 0, 0; u < m; u, v1 = u+1, v1+t {
			s := gm[m+u]
			i1 := v1 * stride
			i2 := i1 + ht*stride
			for range ht {
				x := a[i1]
				y := modpMontymul(a[i2], s, p, p0i)
				a[i1] = modpAdd(x, y, p)
				a[i2] = modpSub(x, y, p)
				i1 += stride
				i2 += stride
			}
		}
		t = ht
	}
}

func modpINTT2Ext(a []uint32, stride int, igm []uint32, logn uint, p, p0i uint32) {
	if logn == 0 {
		return
	}
	n := 1 << logn
	t := 1
	for m := n; m > 1; m >>= 1 {
		hm := m >> 1
		dt := t << 1
		for u, v1 := 0, 0; u < hm; u, v1 = u+1, v1+dt {
			s := igm[hm+u]
			i1 := v1 * stride
			i2 := i1 + t*stride
			for range t {
				x := a[i1]
				y := a[i2]
				a[i1] = modpAdd(x, y, p)
				a[i2] = modpMontymul(modpSub(x, y, p), s, p, p0i)
				i1 += stride
				i2 += stride
			}
		}
		t = dt
	}
	ni := uint32(1) << (31 - logn)
	for k, idx := 0, 0; k < n; k, idx = k+1, idx+stride {
		a[idx] = modpMontymul(a[idx], ni, p, p0i)
	}
}

func modpNTT2(a, gm []uint32, logn uint, p, p0i uint32) {
	modpNTT2Ext(a, 1, gm, logn, p, p0i)
}

func modpINTT2(a, igm []uint32, logn uint, p, p0i uint32) {
	modpINTT2Ext(a, 1, igm, logn, p, p0i)
}

func modpPolyRecRes(f []uint32, logn uint, p, p0i, R2 uint32) {
	hn := 1 << (logn - 1)
	for u := range hn {
		w0 := f[(u<<1)+0]
		w1 := f[(u<<1)+1]
		f[u] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i)
	}
}

func zintSub(a, b []uint32, length int, ctl uint32) uint32 {
	var cc uint32
	m := -ctl
	for u := range length {
		aw := a[u]
		w := aw - b[u] - cc
		cc = w >> 31
		aw ^= ((w & 0x7FFFFFFF) ^ aw) & m
		a[u] = aw
	}

	return cc
}

func zintMulSmall(m []uint32, mlen int, x uint32) uint32 {
	var cc uint32
	for u := range mlen {
		z := uint64(m[u])*uint64(x) + uint64(cc)
		m[u] = uint32(z) & 0x7FFFFFFF
		cc = uint32(z >> 31)
	}

	return cc
}

func zintModSmallUnsigned(d []uint32, dlen int, p, p0i, R2 uint32) uint32 {
	var x uint32
	for u := dlen - 1; u >= 0; u-- {
		x = modpMontymul(x, R2, p, p0i)
		w := d[u] - p
		w += p & -(w >> 31)
		x = modpAdd(x, w, p)
	}

	return x
}

func zintModSmallSigned(d []uint32, dlen int, p, p0i, R2, Rx uint32) uint32 {
	if dlen == 0 {
		return 0
	}
	z := zintModSmallUnsigned(d, dlen, p, p0i, R2)

	return modpSub(z, Rx&-(d[dlen-1]>>30), p)
}

func zintAddMulSmall(x, y []uint32, length int, s uint32) {
	var cc uint32
	for u := range length {
		z := uint64(y[u])*uint64(s) + uint64(x[u]) + uint64(cc)
		x[u] = uint32(z) & 0x7FFFFFFF
		cc = uint32(z >> 31)
	}
	x[length] = cc
}

func zintNormZero(x, p []uint32, length int) {
	var r, bb uint32
	for u := length - 1; u >= 0; u-- {
		wx := x[u]
		wp := (p[u] >> 1) | (bb << 30)
		bb = p[u] & 1
		cc := wp - wx
		cc = ((-cc) >> 31) | -(cc >> 31)
		r |= cc & ((r & 1) - 1)
	}
	zintSub(x, p, length, r>>31)
}

func zintRebuildCRT(xx []uint32, xlen, xstride, num int, normalizeSigned bool, tmp []uint32) {
	tmp[0] = primes[0].p
	for u := 1; u < xlen; u++ {
		p := primes[u].p
		s := primes[u].s
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)

		for v := range num {
			x := xx[v*xstride:]
			xp := x[u]
			xq := zintModSmallUnsigned(x, u, p, p0i, R2)
			xr := modpMontymul(s, modpSub(xp, xq, p), p, p0i)
			zintAddMulSmall(x, tmp, u, xr)
		}
		tmp[u] = zintMulSmall(tmp, u, p)
	}

	if normalizeSigned {
		for u := range num {
			zintNormZero(xx[u*xstride:], tmp, xlen)
		}
	}
}

func zintNegate(a []uint32, length int, ctl uint32) {
	cc := ctl
	m := (-ctl) >> 1
	for u := range length {
		aw := (a[u] ^ m) + cc
		a[u] = aw & 0x7FFFFFFF
		cc = aw >> 31
	}
}

func zintCoReduce(a, b []uint32, length int, xa, xb, ya, yb int64) uint32 {
	var cca, ccb int64
	for u := range length {
		wa := uint64(a[u])
		wb := uint64(b[u])
		za := wa*uint64(xa) + wb*uint64(xb) + uint64(cca)
		zb := wa*uint64(ya) + wb*uint64(yb) + uint64(ccb)
		if u > 0 {
			a[u-1] = uint32(za) & 0x7FFFFFFF
			b[u-1] = uint32(zb) & 0x7FFFFFFF
		}
		cca = int64(za) >> 31
		ccb = int64(zb) >> 31
	}
	a[length-1] = uint32(cca)
	b[length-1] = uint32(ccb)

	nega := uint32(uint64(cca) >> 63)
	negb := uint32(uint64(ccb) >> 63)
	zintNegate(a, length, nega)
	zintNegate(b, length, negb)

	return nega | (negb << 1)
}

func zintFinishMod(a []uint32, length int, m []uint32, neg uint32) {
	var cc uint32
	for u := range length {
		cc = (a[u] - m[u] - cc) >> 31
	}
	xm := (-neg) >> 1
	ym := -(neg | (1 - cc))
	cc = neg
	for u := range length {
		aw := a[u]
		mw := (m[u] ^ xm) & ym
		aw = aw - mw - cc
		a[u] = aw & 0x7FFFFFFF
		cc = aw >> 31
	}
}

func zintCoReduceMod(a, b, m []uint32, length int, m0i uint32, xa, xb, ya, yb int64) {
	var cca, ccb int64
	fa := ((a[0]*uint32(xa) + b[0]*uint32(xb)) * m0i) & 0x7FFFFFFF
	fb := ((a[0]*uint32(ya) + b[0]*uint32(yb)) * m0i) & 0x7FFFFFFF
	for u := range length {
		wa := uint64(a[u])
		wb := uint64(b[u])
		za := wa*uint64(xa) + wb*uint64(xb) + uint64(m[u])*uint64(fa) + uint64(cca)
		zb := wa*uint64(ya) + wb*uint64(yb) + uint64(m[u])*uint64(fb) + uint64(ccb)
		if u > 0 {
			a[u-1] = uint32(za) & 0x7FFFFFFF
			b[u-1] = uint32(zb) & 0x7FFFFFFF
		}
		cca = int64(za) >> 31
		ccb = int64(zb) >> 31
	}
	a[length-1] = uint32(cca)
	b[length-1] = uint32(ccb)

	zintFinishMod(a, length, m, uint32(uint64(cca)>>63))
	zintFinishMod(b, length, m, uint32(uint64(ccb)>>63))
}

func zintBezout(u, v, x, y []uint32, length int) bool {
	if length == 0 {
		return false
	}
	u0 := u[:length]
	v0 := v[:length]
	tmp := make([]uint32, 4*length)
	defer wipeSlice(tmp)
	u1 := tmp[0:length]
	v1 := tmp[length : 2*length]
	a := tmp[2*length : 3*length]
	b := tmp[3*length : 4*length]

	x0i := modpNinv31(x[0])
	y0i := modpNinv31(y[0])

	copy(a, x[:length])
	copy(b, y[:length])
	u0[0] = 1
	clear(u0[1:])
	clear(v0)
	copy(u1, y[:length])
	copy(v1, x[:length])
	v1[0]--

	for num := uint32(62*length + 30); num >= 30; num -= 30 {
		c0 := ^uint32(0)
		c1 := ^uint32(0)
		var a0, a1, b0, b1 uint32
		for j := length - 1; j >= 0; j-- {
			aw := a[j]
			bw := b[j]
			a0 ^= (a0 ^ aw) & c0
			a1 ^= (a1 ^ aw) & c1
			b0 ^= (b0 ^ bw) & c0
			b1 ^= (b1 ^ bw) & c1
			c1 = c0
			c0 &= (((aw | bw) + 0x7FFFFFFF) >> 31) - 1
		}

		a1 |= a0 & c1
		a0 &= ^c1
		b1 |= b0 & c1
		b0 &= ^c1
		aHi := (uint64(a0) << 31) + uint64(a1)
		bHi := (uint64(b0) << 31) + uint64(b1)
		aLo := a[0]
		bLo := b[0]

		var pa, pb, qa, qb int64 = 1, 0, 0, 1
		for i := range uint(31) {
			rz := bHi - aHi
			rt := uint32((rz ^ ((aHi ^ bHi) & (aHi ^ rz))) >> 63)

			oa := (aLo >> i) & 1
			ob := (bLo >> i) & 1
			cAB := oa & ob & rt
			cBA := oa & ob & ^rt
			cA := cAB | (oa ^ 1)

			aLo -= bLo & -cAB
			aHi -= bHi & -uint64(cAB)
			pa -= qa & -int64(cAB)
			pb -= qb & -int64(cAB)
			bLo -= aLo & -cBA
			bHi -= aHi & -uint64(cBA)
			qa -= pa & -int64(cBA)
			qb -= pb & -int64(cBA)

			aLo += aLo & (cA - 1)
			pa += pa & (int64(cA) - 1)
			pb += pb & (int64(cA) - 1)
			aHi ^= (aHi ^ (aHi >> 1)) & -uint64(cA)
			bLo += bLo & -cA
			qa += qa & -int64(cA)
			qb += qb & -int64(cA)
			bHi ^= (bHi ^ (bHi >> 1)) & (uint64(cA) - 1)
		}

		r := zintCoReduce(a, b, length, pa, pb, qa, qb)
		pa -= (pa + pa) & -int64(r&1)
		pb -= (pb + pb) & -int64(r&1)
		qa -= (qa + qa) & -int64(r>>1)
		qb -= (qb + qb) & -int64(r>>1)
		zintCoReduceMod(u0, u1, y, length, y0i, pa, pb, qa, qb)
		zintCoReduceMod(v0, v1, x, length, x0i, pa, pb, qa, qb)
	}

	rc := a[0] ^ 1
	for j := 1; j < length; j++ {
		rc |= a[j]
	}

	return ((1 - ((rc | -rc) >> 31)) & x[0] & y[0]) != 0
}

func zintAddScaledMulSmall(x []uint32, xlen int, y []uint32, ylen int, k int32, sch, scl uint32) {
	if ylen == 0 {
		return
	}
	ysign := (-(y[ylen-1] >> 30)) >> 1
	var tw uint32
	var cc int32
	for u := int(sch); u < xlen; u++ {
		v := u - int(sch)
		wy := ysign
		if v < ylen {
			wy = y[v]
		}
		wys := ((wy << scl) & 0x7FFFFFFF) | tw
		tw = wy >> (31 - scl)

		z := uint64(int64(wys)*int64(k) + int64(x[u]) + int64(cc))
		x[u] = uint32(z) & 0x7FFFFFFF
		cc = int32(uint32(z >> 31))
	}
}

func zintSubScaled(x []uint32, xlen int, y []uint32, ylen int, sch, scl uint32) {
	if ylen == 0 {
		return
	}
	ysign := (-(y[ylen-1] >> 30)) >> 1
	var tw, cc uint32
	for u := int(sch); u < xlen; u++ {
		v := u - int(sch)
		wy := ysign
		if v < ylen {
			wy = y[v]
		}
		wys := ((wy << scl) & 0x7FFFFFFF) | tw
		tw = wy >> (31 - scl)

		w := x[u] - wys - cc
		x[u] = w & 0x7FFFFFFF
		cc = w >> 31
	}
}

func zintOneToPlain(w uint32) int32 {
	w |= (w & 0x40000000) << 1

	return int32(w)
}

func polyBigToFP(d []fpr, f []uint32, flen, fstride int, logn uint) {
	n := 1 << logn
	if flen == 0 {
		for u := range n {
			d[u] = fprZero
		}

		return
	}
	for u := range n {
		fu := f[u*fstride:]
		neg := -(fu[flen-1] >> 30)
		xm := neg >> 1
		cc := neg & 1
		x := fprZero
		fsc := fprOne
		for v := range flen {
			w := (fu[v] ^ xm) + cc
			cc = w >> 31
			w &= 0x7FFFFFFF
			w -= (w << 1) & neg
			x = fprAdd(x, fprMul(fprOf(int64(int32(w))), fsc))
			fsc = fprMul(fsc, fprPTwo31)
		}
		d[u] = x
	}
}

func polyBigToSmall(d []int8, s []uint32, lim int32, logn uint) bool {
	n := 1 << logn
	for u := range n {
		z := zintOneToPlain(s[u])
		if z < -lim || z > lim {
			return false
		}
		d[u] = int8(z)
	}

	return true
}

func polySubScaled(F []uint32, Flen, Fstride int, f []uint32, flen, fstride int, k []int32, sch, scl uint32, logn uint) {
	n := 1 << logn
	for u := range n {
		kf := -k[u]
		xIdx := u * Fstride
		yIdx := 0
		for v := range n {
			zintAddScaledMulSmall(F[xIdx:], Flen, f[yIdx:], flen, kf, sch, scl)
			if u+v == n-1 {
				xIdx = 0
				kf = -kf
			} else {
				xIdx += Fstride
			}
			yIdx += fstride
		}
	}
}

func polySubScaledNTT(F []uint32, Flen, Fstride int, f []uint32, flen, fstride int, k []int32, sch, scl uint32, logn uint) {
	n := 1 << logn
	tlen := flen + 1
	gm := make([]uint32, n)
	igm := make([]uint32, n)
	fk := make([]uint32, n*tlen)
	t1 := make([]uint32, max(n, tlen))
	defer func() {
		wipeSlice(gm)
		wipeSlice(igm)
		wipeSlice(fk)
		wipeSlice(t1)
	}()

	for u := range tlen {
		p := primes[u].p
		p0i := modpNinv31(p)
		R2 := modpR2(p, p0i)
		Rx := modpRx(uint(flen), p, p0i, R2)
		modpMkgm2(gm, igm, logn, primes[u].g, p, p0i)

		for v := range n {
			t1[v] = modpSet(k[v], p)
		}
		modpNTT2(t1, gm, logn, p, p0i)
		for v := range n {
			fk[v*tlen+u] = zintModSmallSigned(f[v*fstride:], flen, p, p0i, R2, Rx)
		}
		modpNTT2Ext(fk[u:], tlen, gm, logn, p, p0i)
		for v := range n {
			idx := v*tlen + u
			fk[idx] = modpMontymul(modpMontymul(t1[v], fk[idx], p, p0i), R2, p, p0i)
		}
		modpINTT2Ext(fk[u:], tlen, igm, logn, p, p0i)
	}

	zintRebuildCRT(fk, tlen, tlen, n, true, t1)

	for u := range n {
		zintSubScaled(F[u*Fstride:], Flen, fk[u*tlen:], tlen, sch, scl)
	}
}
