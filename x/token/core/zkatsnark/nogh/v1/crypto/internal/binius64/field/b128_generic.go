// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package field

import "math/bits"

// bmul64 computes the carryless 64x64 -> 128-bit product of x and y using 5-bit-spaced
// integer multiplication (max column sum is 13 < 2^5 = 32, so carries can never overflow
// into adjacent bit lanes for any 64-bit inputs, including all-ones).
func bmul64(x, y uint64) (lo, hi uint64) {
	const (
		m0 = uint64(0x1084210842108421) // bits 0, 5, 10, ..., 60
		m1 = uint64(0x2108421084210842) // bits 1, 6, 11, ..., 61
		m2 = uint64(0x4210842108421084) // bits 2, 7, 12, ..., 62
		m3 = uint64(0x8421084210842108) // bits 3, 8, 13, ..., 63
		m4 = uint64(0x0842108421084210) // bits 4, 9, 14, ..., 59
	)
	xs := [5]uint64{x & m0, x & m1, x & m2, x & m3, x & m4}
	ys := [5]uint64{y & m0, y & m1, y & m2, y & m3, y & m4}
	masks := [5]uint64{m0, m1, m2, m3, m4}

	var loAcc, hiAcc [5]uint64
	for i := range 5 {
		for j := range 5 {
			h, l := bits.Mul64(xs[i], ys[j])
			k := (i + j) % 5
			loAcc[k] ^= l
			hiAcc[k] ^= h
		}
	}
	// In lo (bits 0..63), lane k occupies masks[k].
	// In hi (bits 64..127), bit 64+j has (64+j) mod 5 == k iff j mod 5 == (k+1) mod 5.
	for k := range 5 {
		lo |= loAcc[k] & masks[k]
		hi |= hiAcc[k] & masks[(k+1)%5]
	}

	return lo, hi
}

// reduce64 reduces a 256-bit polynomial (v0, v1, v2, v3) modulo X^128 + X^7 + X^2 + X + 1.
func reduce64(v0, v1, v2, v3 uint64) B128 {
	v1 ^= v3 ^ (v3 << 1) ^ (v3 << 2) ^ (v3 << 7)
	v2 ^= (v3 >> 63) ^ (v3 >> 62) ^ (v3 >> 57)
	v0 ^= v2 ^ (v2 << 1) ^ (v2 << 2) ^ (v2 << 7)
	v1 ^= (v2 >> 63) ^ (v2 >> 62) ^ (v2 >> 57)

	return B128{Lo: v0, Hi: v1}
}

func mulB128Generic(a, b B128) B128 {
	p0L, p0H := bmul64(a.Lo, b.Lo)
	p2L, p2H := bmul64(a.Hi, b.Hi)
	pmL, pmH := bmul64(a.Lo^a.Hi, b.Lo^b.Hi)
	midL := pmL ^ p0L ^ p2L
	midH := pmH ^ p0H ^ p2H
	v0 := p0L
	v1 := p0H ^ midL
	v2 := p2L ^ midH
	v3 := p2H

	return reduce64(v0, v1, v2, v3)
}

func spreadBits32(x uint64) uint64 {
	x = (x | (x << 16)) & 0x0000ffff0000ffff
	x = (x | (x << 8)) & 0x00ff00ff00ff00ff
	x = (x | (x << 4)) & 0x0f0f0f0f0f0f0f0f
	x = (x | (x << 2)) & 0x3333333333333333
	x = (x | (x << 1)) & 0x5555555555555555

	return x
}

func squareB128Generic(a B128) B128 {
	v0 := spreadBits32(a.Lo & 0xffffffff)
	v1 := spreadBits32(a.Lo >> 32)
	v2 := spreadBits32(a.Hi & 0xffffffff)
	v3 := spreadBits32(a.Hi >> 32)

	return reduce64(v0, v1, v2, v3)
}

func nttButterflySliceGeneric(u, v []B128, twiddle B128) {
	for i := range u {
		t := mulB128Generic(v[i], twiddle)
		ui := u[i].Add(t)
		u[i] = ui
		v[i] = v[i].Add(ui)
	}
}

func nttInvButterflySliceGeneric(u, v []B128, twiddle B128) {
	for i := range u {
		vi := v[i].Add(u[i])
		v[i] = vi
		u[i] = u[i].Add(mulB128Generic(vi, twiddle))
	}
}

func nttXorSliceGeneric(u, v []B128) {
	for i := range u {
		v[i].Lo ^= u[i].Lo
		v[i].Hi ^= u[i].Hi
	}
}

func foldSliceGeneric(dst, lo, hi []B128, r B128) {
	for i := range dst {
		diff := hi[i].Add(lo[i])
		dst[i] = lo[i].Add(mulB128Generic(diff, r))
	}
}

func innerProdGeneric(a, b []B128) B128 {
	var acc B128
	for i := range a {
		acc = acc.Add(mulB128Generic(a[i], b[i]))
	}

	return acc
}

func mulAddSliceScalarGeneric(dst, src []B128, c B128) {
	for i := range dst {
		dst[i] = dst[i].Add(mulB128Generic(src[i], c))
	}
}

func sumcheckDeg2Generic(fLo, fHi, gLo, gHi []B128) (c0, p1, c2 B128) {
	for i := range fLo {
		f0, f1 := fLo[i], fHi[i]
		g0, g1 := gLo[i], gHi[i]
		c0 = c0.Add(f0.Mul(g0))
		p1 = p1.Add(f1.Mul(g1))
		c2 = c2.Add(f1.Add(f0).Mul(g1.Add(g0)))
	}

	return c0, p1, c2
}

func mulAddTripleGeneric(eq, a, b, c []B128) B128 {
	var acc B128
	for i := range eq {
		acc = acc.Add(eq[i].Mul(a[i].Mul(b[i]).Add(c[i])))
	}

	return acc
}

func eqIndStepGeneric(dst, src []B128, r B128) {
	for i := range src {
		v := src[i].Mul(r)
		dst[i] = v
		src[i] = src[i].Add(v)
	}
}

func friFoldLayerGeneric(dst, src, tw []B128, r B128) {
	for i := range dst {
		u := src[2*i]
		v := src[2*i+1].Add(u)
		u = u.Add(v.Mul(tw[i]))
		dst[i] = u.Add(v.Add(u).Mul(r))
	}
}

func sumcheckDeg2InterleavedGeneric(g, t []B128) (c0, p1, c2 B128) {
	half := len(g) >> 1
	for i := range half {
		g0, g1 := g[2*i], g[2*i+1]
		t0, t1 := t[2*i], t[2*i+1]
		c0 = c0.Add(g0.Mul(t0))
		p1 = p1.Add(g1.Mul(t1))
		c2 = c2.Add(g1.Add(g0).Mul(t1.Add(t0)))
	}

	return c0, p1, c2
}

func foldInterleavedGeneric(dst, src []B128, r B128) {
	for i := range dst {
		lo, hi := src[2*i], src[2*i+1]
		dst[i] = lo.Add(hi.Add(lo).Mul(r))
	}
}

func sumcheckDeg3RerandGeneric(eqLo, eqHi, aLo, aHi, bLo, bHi, cLo, cHi []B128) (c0, c1, c2 B128) {
	for i := range eqLo {
		e0, e1 := eqLo[i], eqHi[i]
		a0, a1 := aLo[i], aHi[i]
		b0, b1 := bLo[i], bHi[i]
		cc0, cc1 := cLo[i], cHi[i]
		de := e1.Add(e0)
		da := a1.Add(a0)
		db := b1.Add(b0)
		dc := cc1.Add(cc0)

		q0 := a0.Mul(b0).Add(cc0)
		q1 := a0.Mul(db).Add(da.Mul(b0)).Add(dc)
		q2 := da.Mul(db)

		c0 = c0.Add(e0.Mul(q0))
		c1 = c1.Add(e0.Mul(q1).Add(de.Mul(q0)))
		c2 = c2.Add(e0.Mul(q2).Add(de.Mul(q1)))
	}

	return c0, c1, c2
}
