/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon) and LaZer's
// falcon.patch (MIT license).

//nolint:gosec // G115: bit-exact Falcon-512 mod-12289 NTT/Montgomery arithmetic
package falcon512

const (
	mqQ   uint32 = 12289
	mqQ0I uint32 = 12287 // -1/Q mod 2^16
	mqR   uint32 = 4091  // 2^16 mod Q
	mqR2  uint32 = 10952 // 2^32 mod Q

	// L2SqrBoundCred is the inclusive squared l2-norm bound for Falcon-512
	// preimages (s1, s2): ||s1||^2 + ||s2||^2 <= 34034726.
	L2SqrBoundCred uint64 = 34034726
)

func mqAdd(x, y uint32) uint32 {
	d := x + y - mqQ
	d += mqQ & -(d >> 31)

	return d
}

func mqSub(x, y uint32) uint32 {
	d := x - y
	d += mqQ & -(d >> 31)

	return d
}

func mqRshift1(x uint32) uint32 {
	x += mqQ & -(x & 1)

	return x >> 1
}

func mqConvSmall(x int8) uint32 {
	y := uint32(int32(x))
	y += mqQ & -(y >> 31)

	return y
}

func mqMontymul(x, y uint32) uint32 {
	z := x * y
	w := ((z * mqQ0I) & 0xFFFF) * mqQ
	z = (z + w) >> 16
	z -= mqQ
	z += mqQ & -(z >> 31)

	return z
}

func mqMontysqr(x uint32) uint32 {
	return mqMontymul(x, x)
}

func mqDiv12289(x, y uint32) uint32 {
	y0 := mqMontymul(y, mqR2)
	y1 := mqMontysqr(y0)
	y2 := mqMontymul(y1, y0)
	y3 := mqMontymul(y2, y1)
	y4 := mqMontysqr(y3)
	y5 := mqMontysqr(y4)
	y6 := mqMontysqr(y5)
	y7 := mqMontysqr(y6)
	y8 := mqMontysqr(y7)
	y9 := mqMontymul(y8, y2)
	y10 := mqMontymul(y9, y8)
	y11 := mqMontysqr(y10)
	y12 := mqMontysqr(y11)
	y13 := mqMontymul(y12, y9)
	y14 := mqMontysqr(y13)
	y15 := mqMontysqr(y14)
	y16 := mqMontymul(y15, y10)
	y17 := mqMontysqr(y16)
	y18 := mqMontymul(y17, y0)

	return mqMontymul(y18, x)
}

func mqNTT(a []uint16, logn uint) {
	n := 1 << logn
	t := n
	for m := 1; m < n; m <<= 1 {
		ht := t >> 1
		for i, j1 := 0, 0; i < m; i, j1 = i+1, j1+t {
			s := uint32(modqGmTab[m+i])
			j2 := j1 + ht
			for j := j1; j < j2; j++ {
				u := uint32(a[j])
				v := mqMontymul(uint32(a[j+ht]), s)
				a[j] = uint16(mqAdd(u, v))
				a[j+ht] = uint16(mqSub(u, v))
			}
		}
		t = ht
	}
}

func mqINTT(a []uint16, logn uint) {
	n := 1 << logn
	t := 1
	m := n
	for m > 1 {
		hm := m >> 1
		dt := t << 1
		for i, j1 := 0, 0; i < hm; i, j1 = i+1, j1+dt {
			s := uint32(modqIGmTab[hm+i])
			j2 := j1 + t
			for j := j1; j < j2; j++ {
				u := uint32(a[j])
				v := uint32(a[j+t])
				a[j] = uint16(mqAdd(u, v))
				w := mqSub(u, v)
				a[j+t] = uint16(mqMontymul(w, s))
			}
		}
		t = dt
		m = hm
	}
	ni := mqR
	for mm := n; mm > 1; mm >>= 1 {
		ni = mqRshift1(ni)
	}
	for mm := range n {
		a[mm] = uint16(mqMontymul(uint32(a[mm]), ni))
	}
}

func mqPolyToMonty(f []uint16, logn uint) {
	n := 1 << logn
	for u := range n {
		f[u] = uint16(mqMontymul(uint32(f[u]), mqR2))
	}
}

func mqPolyMontymulNTT(f, g []uint16, logn uint) {
	n := 1 << logn
	for u := range n {
		f[u] = uint16(mqMontymul(uint32(f[u]), uint32(g[u])))
	}
}

func mqPolySub(f, g []uint16, logn uint) {
	n := 1 << logn
	for u := range n {
		f[u] = uint16(mqSub(uint32(f[u]), uint32(g[u])))
	}
}

func toNTTMonty(h []uint16, logn uint) {
	mqNTT(h, logn)
	mqPolyToMonty(h, logn)
}

// isShort reports whether ||s1||_2^2 + ||s2||_2^2 <= 34034726 (inclusive).
func isShort(s1, s2 []int16) bool {
	var sum uint64
	for u := range N {
		z1 := int64(s1[u])
		z2 := int64(s2[u])
		sum += uint64(z1*z1) + uint64(z2*z2)
	}

	return sum <= L2SqrBoundCred
}

// reconstructS1 computes s1 = c0 - s2*h mod (X^512+1, 12289) centered in
// [-6144, 6144] (matching LaZer's falcon.patch Zf(reconstruct_s1)) where hNTTMont
// is in NTT + Montgomery representation, and checks isShort(s1, s2).
func reconstructS1(s1 []int16, c0 []uint16, s2 []int16, hNTTMont []uint16) bool {
	var tt [N]uint16
	defer wipeSlice(tt[:])

	for u := range N {
		w := uint32(int32(s2[u]))
		w += mqQ & -(w >> 31)
		tt[u] = uint16(w)
	}
	mqNTT(tt[:], LogN)
	mqPolyMontymulNTT(tt[:], hNTTMont, LogN)
	mqINTT(tt[:], LogN)
	mqPolySub(tt[:], c0, LogN)

	for u := range N {
		w := int32(tt[u])
		w -= int32(mqQ & -(((mqQ >> 1) - uint32(w)) >> 31))
		s1[u] = -int16(w)
	}

	return isShort(s1, s2)
}

// computePublic computes h = g/f mod (X^512+1, 12289). Returns false if f is
// not invertible mod (X^512+1, 12289).
func computePublic(h []uint16, f, g []int8) bool {
	var tt [N]uint16
	defer wipeSlice(tt[:])

	for u := range N {
		tt[u] = uint16(mqConvSmall(f[u]))
		h[u] = uint16(mqConvSmall(g[u]))
	}
	mqNTT(h, LogN)
	mqNTT(tt[:], LogN)
	for u := range N {
		if tt[u] == 0 {
			return false
		}
		h[u] = uint16(mqDiv12289(uint32(h[u]), uint32(tt[u])))
	}
	mqINTT(h, LogN)

	return true
}

// completePrivate recovers G = (g*F)/f mod (X^512+1, 12289) and checks
// |G[u]| <= 127. Callers validating untrusted keys must also verify the exact
// integer NTRU equation f*G - g*F == Q (see checkNTRUEquation).
func completePrivate(G, f, g, F []int8) bool {
	var t1, t2 [N]uint16
	defer func() {
		wipeSlice(t1[:])
		wipeSlice(t2[:])
	}()

	for u := range N {
		t1[u] = uint16(mqConvSmall(g[u]))
		t2[u] = uint16(mqConvSmall(F[u]))
	}
	mqNTT(t1[:], LogN)
	mqNTT(t2[:], LogN)
	mqPolyToMonty(t1[:], LogN)
	mqPolyMontymulNTT(t1[:], t2[:], LogN)
	for u := range N {
		t2[u] = uint16(mqConvSmall(f[u]))
	}
	mqNTT(t2[:], LogN)
	for u := range N {
		if t2[u] == 0 {
			return false
		}
		t1[u] = uint16(mqDiv12289(uint32(t1[u]), uint32(t2[u])))
	}
	mqINTT(t1[:], LogN)
	for u := range N {
		w := uint32(t1[u])
		w -= mqQ & ^-((w - (mqQ >> 1)) >> 31)
		gi := int32(w)
		if gi < -127 || gi > 127 {
			return false
		}
		G[u] = int8(gi)
	}

	return true
}
