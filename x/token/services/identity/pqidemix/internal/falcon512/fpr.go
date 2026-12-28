/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

// Package falcon512 implements pure-Go constant-time Falcon-512 (logn=9)
// issuer key generation, keypair verification, and arbitrary-target preimage
// sampling for pqidemix blind credential issuance.
//
// Floating-point operations use Pornin's emulated IEEE-754 binary64 arithmetic
// (FALCON_FPEMU) in uint64 to eliminate FPU timing side channels and guarantee
// bit-exact reproducibility across architectures. Note that Go's garbage
// collector and stack copying do not provide C mlock/explicit_bzero guarantees;
// secret buffers are explicitly wiped with clear + runtime.KeepAlive.
//
//nolint:gosec // G115: bit-exact constant-time FALCON_FPEMU integer arithmetic
package falcon512

import (
	"math/bits"
	"runtime"
)

// wipeSlice zeroes all elements of s and prevents dead-store elimination.
func wipeSlice[T any](s []T) {
	clear(s)
	runtime.KeepAlive(s)
}

// fpr is an IEEE-754 binary64 value stored in uint64 (FALCON_FPEMU).
type fpr uint64

const (
	fprQ             fpr = 4667981563525332992
	fprInverseOfQ    fpr = 4545632735260551042
	fprInv2SqrSigma0 fpr = 4594603506513722306
	fprLog2          fpr = 4604418534313441775
	fprInvLog2       fpr = 4609176140021203710
	fprBNormMax      fpr = 4670353323383631276
	fprZero          fpr = 0
	fprOne           fpr = 4607182418800017408
	fprTwo           fpr = 4611686018427387904
	fprOneHalf       fpr = 4602678819172646912
	fprInvSqrt2      fpr = 4604544271217802189
	fprInvSqrt8      fpr = 4600040671590431693
	fprPTwo31        fpr = 4746794007248502784
	fprPTwo31m1      fpr = 4746794007244308480
	fprMTwo31m1      fpr = 13970166044099084288
	fprPTwo63m1      fpr = 4890909195324358656
	fprMTwo63m1      fpr = 14114281232179134464
	fprPTwo63        fpr = 4890909195324358656
	fprInvSigma9     fpr = 4573606369665796042
	fprSigmaMin9     fpr = 4608433670533905013
)

// fprUrsh right-shifts x by n in [0..63] without secret-dependent branches.
func fprUrsh(x uint64, n int) uint64 {
	u := uint(n) & 63
	x ^= (x ^ (x >> 32)) & -uint64(u>>5)

	return x >> (u & 31)
}

// fprIrsh arithmetic-right-shifts x by n in [0..63].
func fprIrsh(x int64, n int) int64 {
	u := uint(n) & 63
	x ^= (x ^ (x >> 32)) & -int64(u>>5)

	return x >> (u & 31)
}

// fprUlsh left-shifts x by n in [0..63] without secret-dependent branches.
func fprUlsh(x uint64, n int) uint64 {
	u := uint(n) & 63
	x ^= (x ^ (x << 32)) & -uint64(u>>5)

	return x << (u & 31)
}

// fprPack packs sign s in {0,1}, unbiased exponent e, and mantissa m in
// [2^54, 2^55) (or m == 0) with round-to-nearest-even (matching FPR()).
func fprPack(s, e int, m uint64) fpr {
	e += 1076
	t := uint32(e) >> 31
	m &= uint64(t) - 1

	t = uint32(m >> 54)
	e &= -int(t)

	x := ((uint64(uint32(s)) << 63) | (m >> 2)) + (uint64(uint32(e)) << 52)
	f := uint(m) & 7
	x += uint64((0xC8 >> f) & 1)

	return fpr(x)
}

// fprNorm64 normalizes m into [2^63, 2^64) (if non-zero), adjusting e.
func fprNorm64(m uint64, e int) (uint64, int) {
	e -= 63

	nt := uint32(m >> 32)
	nt = (nt | -nt) >> 31
	m ^= (m ^ (m << 32)) & (uint64(nt) - 1)
	e += int(nt << 5)

	nt = uint32(m >> 48)
	nt = (nt | -nt) >> 31
	m ^= (m ^ (m << 16)) & (uint64(nt) - 1)
	e += int(nt << 4)

	nt = uint32(m >> 56)
	nt = (nt | -nt) >> 31
	m ^= (m ^ (m << 8)) & (uint64(nt) - 1)
	e += int(nt << 3)

	nt = uint32(m >> 60)
	nt = (nt | -nt) >> 31
	m ^= (m ^ (m << 4)) & (uint64(nt) - 1)
	e += int(nt << 2)

	nt = uint32(m >> 62)
	nt = (nt | -nt) >> 31
	m ^= (m ^ (m << 2)) & (uint64(nt) - 1)
	e += int(nt << 1)

	nt = uint32(m >> 63)
	m ^= (m ^ (m << 1)) & (uint64(nt) - 1)
	e += int(nt)

	return m, e
}

func fprScaled(i int64, sc int) fpr {
	s := int(uint64(i) >> 63)
	i ^= -int64(s)
	i += int64(s)

	m := uint64(i)
	e := 9 + sc
	m, e = fprNorm64(m, e)

	m |= uint64((uint32(m) & 0x1FF) + 0x1FF)
	m >>= 9

	t := uint32(uint64(i|-i) >> 63)
	m &= -uint64(t)
	e &= -int(t)

	return fprPack(s, e, m)
}

func fprOf(i int64) fpr {
	return fprScaled(i, 0)
}

func fprRint(x fpr) int64 {
	xu := uint64(x)
	m := ((xu << 10) | (uint64(1) << 62)) & ((uint64(1) << 63) - 1)
	e := 1085 - (int(xu>>52) & 0x7FF)

	m &= -uint64(uint32(e-64) >> 31)
	e &= 63

	d := fprUlsh(m, 63-e)
	dd := uint32(d) | (uint32(d>>32) & 0x1FFFFFFF)
	f := uint32(d>>61) | ((dd | -dd) >> 31)
	m = fprUrsh(m, e) + uint64((0xC8>>uint(f))&1)

	s := uint32(xu >> 63)

	return (int64(m) ^ -int64(s)) + int64(s)
}

func fprFloor(x fpr) int64 {
	xu := uint64(x)
	e := int(xu>>52) & 0x7FF
	t := xu >> 63
	xi := int64(((xu << 10) | (uint64(1) << 62)) & ((uint64(1) << 63) - 1))
	xi = (xi ^ -int64(t)) + int64(t)
	cc := 1085 - e

	xi = fprIrsh(xi, cc&63)
	xi ^= (xi ^ -int64(t)) & -int64(uint32(63-cc)>>31)

	return xi
}

func fprTrunc(x fpr) int64 {
	xu := uint64(x)
	e := int(xu>>52) & 0x7FF
	m := ((xu << 10) | (uint64(1) << 62)) & ((uint64(1) << 63) - 1)
	cc := 1085 - e
	m = fprUrsh(m, cc&63)
	m &= -uint64(uint32(cc-64) >> 31)

	t := xu >> 63
	m = (m ^ -t) + t

	return int64(m)
}

func fprAdd(x, y fpr) fpr {
	xu := uint64(x)
	yu := uint64(y)

	m := (uint64(1) << 63) - 1
	za := (xu & m) - (yu & m)
	cs := uint32(za>>63) | ((1 - uint32((-za)>>63)) & uint32(xu>>63))
	m = (xu ^ yu) & -uint64(cs)
	xu ^= m
	yu ^= m

	ex := int(xu >> 52)
	sx := ex >> 11
	ex &= 0x7FF
	m = uint64(uint32((ex+0x7FF)>>11)) << 52
	xm := ((xu & ((uint64(1) << 52) - 1)) | m) << 3
	ex -= 1078

	ey := int(yu >> 52)
	sy := ey >> 11
	ey &= 0x7FF
	m = uint64(uint32((ey+0x7FF)>>11)) << 52
	ym := ((yu & ((uint64(1) << 52) - 1)) | m) << 3
	ey -= 1078

	cc := ex - ey
	ym &= -uint64(uint32(cc-60) >> 31)
	cc &= 63

	m = fprUlsh(1, cc) - 1
	ym |= (ym & m) + m
	ym = fprUrsh(ym, cc)

	xm += ym - ((ym << 1) & -uint64(uint32(sx^sy)))

	xm, ex = fprNorm64(xm, ex)
	xm |= uint64((uint32(xm) & 0x1FF) + 0x1FF)
	xm >>= 9
	ex += 9

	return fprPack(sx, ex, xm)
}

func fprSub(x, y fpr) fpr {
	return fprAdd(x, y^(fpr(1)<<63))
}

func fprNeg(x fpr) fpr {
	return x ^ (fpr(1) << 63)
}

func fprHalf(x fpr) fpr {
	xu := uint64(x) - (uint64(1) << 52)
	t := ((uint32(xu>>52) & 0x7FF) + 1) >> 11
	xu &= uint64(t) - 1

	return fpr(xu)
}

func fprMul(x, y fpr) fpr {
	xu := (uint64(x) & ((uint64(1) << 52) - 1)) | (uint64(1) << 52)
	yu := (uint64(y) & ((uint64(1) << 52) - 1)) | (uint64(1) << 52)

	x0 := uint32(xu) & 0x01FFFFFF
	x1 := uint32(xu >> 25)
	y0 := uint32(yu) & 0x01FFFFFF
	y1 := uint32(yu >> 25)

	w := uint64(x0) * uint64(y0)
	z0 := uint32(w) & 0x01FFFFFF
	z1 := uint32(w >> 25)
	w = uint64(x0) * uint64(y1)
	z1 += uint32(w) & 0x01FFFFFF
	z2 := uint32(w >> 25)
	w = uint64(x1) * uint64(y0)
	z1 += uint32(w) & 0x01FFFFFF
	z2 += uint32(w >> 25)
	zu := uint64(x1) * uint64(y1)
	z2 += z1 >> 25
	z1 &= 0x01FFFFFF
	zu += uint64(z2)

	zu |= uint64(((z0 | z1) + 0x01FFFFFF) >> 25)

	zv := (zu >> 1) | (zu & 1)
	w = zu >> 55
	zu ^= (zu ^ zv) & -w

	ex := int((uint64(x) >> 52) & 0x7FF)
	ey := int((uint64(y) >> 52) & 0x7FF)
	e := ex + ey - 2100 + int(w)
	s := int((uint64(x) ^ uint64(y)) >> 63)

	d := ((ex + 0x7FF) & (ey + 0x7FF)) >> 11
	zu &= -uint64(uint32(d))

	return fprPack(s, e, zu)
}

func fprSqr(x fpr) fpr {
	return fprMul(x, x)
}

func fprInv(x fpr) fpr {
	return fprDiv(fprOne, x)
}

func fprDiv(x, y fpr) fpr {
	xu := (uint64(x) & ((uint64(1) << 52) - 1)) | (uint64(1) << 52)
	yu := (uint64(y) & ((uint64(1) << 52) - 1)) | (uint64(1) << 52)

	var q uint64
	for range 55 {
		b := ((xu - yu) >> 63) - 1
		xu -= b & yu
		q |= b & 1
		xu <<= 1
		q <<= 1
	}
	q |= (xu | -xu) >> 63

	q2 := (q >> 1) | (q & 1)
	w := q >> 55
	q ^= (q ^ q2) & -w

	ex := int((uint64(x) >> 52) & 0x7FF)
	ey := int((uint64(y) >> 52) & 0x7FF)
	e := ex - ey - 55 + int(w)
	s := int((uint64(x) ^ uint64(y)) >> 63)

	d := (ex + 0x7FF) >> 11
	s &= d
	e &= -d
	q &= -uint64(uint32(d))

	return fprPack(s, e, q)
}

func fprSqrt(x fpr) fpr {
	xu := (uint64(x) & ((uint64(1) << 52) - 1)) | (uint64(1) << 52)
	ex := int((uint64(x) >> 52) & 0x7FF)
	e := ex - 1023

	// If e is odd, double mantissa; arithmetic right shift halves e with floor semantics.
	xu += xu & -uint64(uint32(e&1))
	e >>= 1
	xu <<= 1

	var q, s uint64
	r := uint64(1) << 53
	for range 54 {
		t := s + r
		b := ((xu - t) >> 63) - 1
		s += (r << 1) & b
		xu -= t & b
		q += r & b
		xu <<= 1
		r >>= 1
	}

	q <<= 1
	q |= (xu | -xu) >> 63
	e -= 54
	q &= -uint64(uint32((ex + 0x7FF) >> 11))

	return fprPack(0, e, q)
}

// fprLt returns 1 if x < y, 0 otherwise, without secret-dependent branches.
func fprLt(x, y fpr) int {
	// Flip sign bit to map int64 order onto uint64 order; bits.Sub64 borrow
	// computes unsigned `<` branchlessly.
	const signBit = uint64(1) << 63
	ux := uint64(x) ^ signBit
	uy := uint64(y) ^ signBit
	_, cc0 := bits.Sub64(ux, uy, 0) // 1 iff int64(x) < int64(y)
	_, cc1 := bits.Sub64(uy, ux, 0) // 1 iff int64(x) > int64(y)
	bothNeg := (uint64(x) & uint64(y)) >> 63

	return int(cc0 ^ ((cc0 ^ cc1) & bothNeg))
}

// fprExpmP63 approximates ccs * exp(-x) * 2^63 for x in [0, ln(2)].
func fprExpmP63(x, ccs fpr) uint64 {
	var coeffs = [13]uint64{
		0x00000004741183A3,
		0x00000036548CFC06,
		0x0000024FDCBF140A,
		0x0000171D939DE045,
		0x0000D00CF58F6F84,
		0x000680681CF796E3,
		0x002D82D8305B0FEA,
		0x011111110E066FD0,
		0x0555555555070F00,
		0x155555555581FF00,
		0x400000000002B400,
		0x7FFFFFFFFFFF4800,
		0x8000000000000000,
	}

	y := coeffs[0]
	z := uint64(fprTrunc(fprMul(x, fprPTwo63))) << 1
	for u := 1; u < len(coeffs); u++ {
		hi, _ := bits.Mul64(z, y)
		y = coeffs[u] - hi
	}
	z = uint64(fprTrunc(fprMul(ccs, fprPTwo63))) << 1
	hi, _ := bits.Mul64(z, y)

	return hi
}

func fpcAdd(aRe, aIm, bRe, bIm fpr) (fpr, fpr) {
	return fprAdd(aRe, bRe), fprAdd(aIm, bIm)
}

func fpcSub(aRe, aIm, bRe, bIm fpr) (fpr, fpr) {
	return fprSub(aRe, bRe), fprSub(aIm, bIm)
}

func fpcMul(aRe, aIm, bRe, bIm fpr) (fpr, fpr) {
	return fprSub(fprMul(aRe, bRe), fprMul(aIm, bIm)),
		fprAdd(fprMul(aRe, bIm), fprMul(aIm, bRe))
}

func fpcDiv(aRe, aIm, bRe, bIm fpr) (fpr, fpr) {
	m := fprInv(fprAdd(fprSqr(bRe), fprSqr(bIm)))
	bRe = fprMul(bRe, m)
	bIm = fprMul(fprNeg(bIm), m)

	return fprSub(fprMul(aRe, bRe), fprMul(aIm, bIm)),
		fprAdd(fprMul(aRe, bIm), fprMul(aIm, bRe))
}
