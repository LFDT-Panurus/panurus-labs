/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"math/bits"
	"sync"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark-crypto/field/goldilocks/fft"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/gvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// Cached primitive 2^k-th roots of unity and their inverses in Goldilocks F_p.
var (
	domainCacheMu sync.RWMutex
	domainCache   = make(map[int]*domainRoots)
)

type domainRoots struct {
	logN    int
	gen     fr.Element
	genInv  fr.Element
	tw      []fr.Element   // half-size twiddle table: tw[j] = gen^j for j in [0, N/2)
	stageTw [][]fr.Element // stageTw[s] has len 1<<s: stageTw[s][j] = tw[j * (N >> (s+1))] for stride-1 SIMD
}

func getDomainRoots(logN int) *domainRoots {
	domainCacheMu.RLock()
	dr := domainCache[logN]
	domainCacheMu.RUnlock()
	if dr != nil {
		return dr
	}
	domainCacheMu.Lock()
	defer domainCacheMu.Unlock()
	if dr = domainCache[logN]; dr != nil {
		return dr
	}
	n := uint64(1) << uint(logN)
	gen, err := fft.Generator(n)
	if err != nil {
		panic(err)
	}
	var genInv fr.Element
	genInv.Inverse(&gen)
	half := int(n >> 1)
	tw := make([]fr.Element, max(1, half))
	tw[0].SetOne()
	for i := 1; i < half; i++ {
		tw[i].Mul(&tw[i-1], &gen)
	}
	stageTw := make([][]fr.Element, logN)
	for s := range logN {
		sz := 1 << s
		if sz == half {
			stageTw[s] = tw

			continue
		}
		stride := half / sz
		st := make([]fr.Element, sz)
		for j := range sz {
			st[j] = tw[j*stride]
		}
		stageTw[s] = st
	}
	dr = &domainRoots{logN: logN, gen: gen, genInv: genInv, tw: tw, stageTw: stageTw}
	domainCache[logN] = dr

	return dr
}

// bitReverseBase permutes s in place by log2(len(s))-bit reversal.
func bitReverseBase(s []fr.Element) {
	n := len(s)
	logN := bits.TrailingZeros(uint(n))
	shift := uint(64 - logN)
	if n >= 1<<14 && par.Workers() > 1 {
		par.Range(n, max(2048, n/par.Workers()), func(start, end int) {
			for i := start; i < end; i++ {
				j := int(bits.Reverse64(uint64(i)) >> shift) //nolint:gosec // bounded
				if i < j {
					s[i], s[j] = s[j], s[i]
				}
			}
		})

		return
	}
	for i := range n {
		j := int(bits.Reverse64(uint64(i)) >> shift) //nolint:gosec // bounded
		if i < j {
			s[i], s[j] = s[j], s[i]
		}
	}
}

// bitReverseE4 permutes s in place by log2(len(s))-bit reversal.
func bitReverseE4(s []e4.E4) {
	n := len(s)
	logN := bits.TrailingZeros(uint(n))
	shift := uint(64 - logN)
	if n >= 1<<13 && par.Workers() > 1 {
		par.Range(n, max(1024, n/par.Workers()), func(start, end int) {
			for i := start; i < end; i++ {
				j := int(bits.Reverse64(uint64(i)) >> shift) //nolint:gosec // bounded
				if i < j {
					s[i], s[j] = s[j], s[i]
				}
			}
		})

		return
	}
	for i := range n {
		j := int(bits.Reverse64(uint64(i)) >> shift) //nolint:gosec // bounded
		if i < j {
			s[i], s[j] = s[j], s[i]
		}
	}
}

// multiLinToMonomialBase converts a multilinear table on {0,1}^m (big-endian
// variable order) into the coefficients of the univariate polynomial
// u(X) = f̂(X, X^2, ..., X^{2^{m-1}}) in place (zero extra allocations).
func multiLinToMonomialBase(c []fr.Element) {
	n := len(c)
	for half := n >> 1; half >= 1; half >>= 1 {
		step := half << 1
		numBlocks := n / step
		if numBlocks >= 4 && n >= 1<<14 && par.Workers() > 1 {
			par.Range(numBlocks, max(1, numBlocks/par.Workers()), func(b0, b1 int) {
				for blk := b0; blk < b1; blk++ {
					off := blk * step
					subVecBase(c[off+half:off+step], c[off:off+half])
				}
			})
		} else if half >= 4096 && par.Workers() > 1 {
			for off := 0; off < n; off += step {
				par.Range(half, max(2048, half/par.Workers()), func(i0, i1 int) {
					subVecBase(c[off+half+i0:off+half+i1], c[off+i0:off+i1])
				})
			}
		} else {
			for off := 0; off < n; off += step {
				subVecBase(c[off+half:off+step], c[off:off+half])
			}
		}
	}
}

// multiLinToMonomialE4 converts an E4 multilinear table into univariate
// smooth-RS monomial coefficients in place.
func multiLinToMonomialE4(c []e4.E4) {
	n := len(c)
	for half := n >> 1; half >= 1; half >>= 1 {
		step := half << 1
		numBlocks := n / step
		if numBlocks >= 4 && n >= 1<<13 && par.Workers() > 1 {
			par.Range(numBlocks, max(1, numBlocks/par.Workers()), func(b0, b1 int) {
				for blk := b0; blk < b1; blk++ {
					off := blk * step
					subVecE4(c[off+half:off+step], c[off:off+half])
				}
			})
		} else if half >= 2048 && par.Workers() > 1 {
			for off := 0; off < n; off += step {
				par.Range(half, max(1024, half/par.Workers()), func(i0, i1 int) {
					subVecE4(c[off+half+i0:off+half+i1], c[off+i0:off+i1])
				})
			}
		} else {
			for off := 0; off < n; off += step {
				subVecE4(c[off+half:off+step], c[off:off+half])
			}
		}
	}
}

// difFFTBase runs an in-place decimation-in-frequency FFT over Goldilocks F_p
// producing output in bit-reversed order.
func difFFTBase(a []fr.Element, dr *domainRoots) {
	n := len(a)
	for s := dr.logN - 1; s >= 0; s-- {
		half := 1 << s
		size := half << 1
		st := dr.stageTw[s]
		numBlocks := n / size
		if numBlocks >= 4 && n >= 1<<12 && par.Workers() > 1 {
			par.Range(numBlocks, max(1, numBlocks/par.Workers()), func(bStart, bEnd int) {
				for blk := bStart; blk < bEnd; blk++ {
					off := blk * size
					difFFTBaseButterflies(a[off:off+half], a[off+half:off+size], st)
				}
			})
		} else if half >= 2048 && par.Workers() > 1 {
			for off := 0; off < n; off += size {
				par.Range(half, max(1024, half/par.Workers()), func(jStart, jEnd int) {
					difFFTBaseButterflies(a[off+jStart:off+jEnd], a[off+half+jStart:off+half+jEnd], st[jStart:jEnd])
				})
			}
		} else {
			for off := 0; off < n; off += size {
				difFFTBaseButterflies(a[off:off+half], a[off+half:off+size], st)
			}
		}
	}
}

// difFFTE4 runs an in-place DIF FFT over F_{p^4} using base-field twiddles
// (8-wide AVX-512F on amd64), producing bit-reversed output.
func difFFTE4(a []e4.E4, dr *domainRoots) {
	n := len(a)
	for s := dr.logN - 1; s >= 0; s-- {
		half := 1 << s
		size := half << 1
		st := dr.stageTw[s]
		numBlocks := n / size
		if numBlocks >= 4 && n >= 1<<11 && par.Workers() > 1 {
			par.Range(numBlocks, max(1, numBlocks/par.Workers()), func(bStart, bEnd int) {
				for blk := bStart; blk < bEnd; blk++ {
					off := blk * size
					difFFTE4Butterflies(a[off:off+half], a[off+half:off+size], st)
				}
			})
		} else if half >= 1024 && par.Workers() > 1 {
			for off := 0; off < n; off += size {
				par.Range(half, max(512, half/par.Workers()), func(jStart, jEnd int) {
					difFFTE4Butterflies(a[off+jStart:off+jEnd], a[off+half+jStart:off+half+jEnd], st[jStart:jEnd])
				})
			}
		} else {
			for off := 0; off < n; off += size {
				difFFTE4Butterflies(a[off:off+half], a[off+half:off+size], st)
			}
		}
	}
}

// encodeBase encodes a base-field multilinear table (len = 2^m) onto the
// Reed-Solomon domain of size 2^logDomain, returning evaluations in natural
// order (entry i is u(gen^i)).
func encodeBase(table []fr.Element, logDomain int) []fr.Element {
	cw := getBaseSlab(logDomain)
	copy(cw, table)
	clear(cw[len(table):])
	multiLinToMonomialBase(cw[:len(table)])
	difFFTBase(cw, getDomainRoots(logDomain))
	bitReverseBase(cw)

	return cw
}

// encodeE4 encodes an E4 multilinear table (len = 2^m) onto the Reed-Solomon
// domain of size 2^logDomain in natural order.
func encodeE4(table []e4.E4, logDomain int) []e4.E4 {
	cw := getE4Slab(logDomain)
	copy(cw, table)
	clear(cw[len(table):])
	multiLinToMonomialE4(cw[:len(table)])
	difFFTE4(cw, getDomainRoots(logDomain))
	bitReverseE4(cw)

	return cw
}

// Pow returns [z, z^2, z^4, ..., z^{2^{m-1}}], the multilinear point
// corresponding to univariate evaluation u(z) = f̂(z, z^2, ..., z^{2^{m-1}}).
func Pow(z e4.E4, m int) []e4.E4 {
	out := make([]e4.E4, m)
	cur := z
	for i := range m {
		out[i] = cur
		cur.Square(&cur)
	}

	return out
}

// PowBase returns [z, z^2, z^4, ..., z^{2^{m-1}}] in the Goldilocks base field.
func PowBase(z fr.Element, m int) []fr.Element {
	out := make([]fr.Element, m)
	cur := z
	for i := range m {
		out[i] = cur
		cur.Square(&cur)
	}

	return out
}

// eqBase fills dst (len = 2^len(pt)) with eq(pt, x) in the Goldilocks base field.
func eqBase(dst []fr.Element, pt []fr.Element) {
	dst[0].SetOne()
	one := fr.One()
	size := 1
	var oneMinusR, v fr.Element
	for _, r := range pt {
		oneMinusR.Sub(&one, &r)
		for i := size - 1; i >= 0; i-- {
			v = dst[i]
			dst[i].Mul(&v, &oneMinusR)
			dst[i+size].Mul(&v, &r)
		}
		size <<= 1
	}
}

// EvalMultiLinBase evaluates base-field multilinear table t at E4 point pt
// using 2D-factorized L1-resident eq tables (eqLo × eqHi) and parallel chunks
// with zero O(N) temporary allocations.
func EvalMultiLinBase(t []fr.Element, pt []e4.E4) e4.E4 {
	m := len(pt)
	if m == 0 {
		return e4.FromBase(t[0])
	}
	if m <= 10 {
		eq := make([]e4.E4, 1<<m)
		gvec.Eq(eq, pt)

		return gvec.InnerProdBaseExt(t, eq)
	}
	mLo := m / 2
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi
	eqLo := make([]e4.E4, nLo)
	eqHi := make([]e4.E4, nHi)
	gvec.Eq(eqLo, pt[:mLo])
	gvec.Eq(eqHi, pt[mLo:])

	chunks := min(par.Workers(), max(1, nHi/8))
	if chunks <= 1 {
		var total, rowSum, prod e4.E4
		for hi := range nHi {
			base := hi * nLo
			rowSum = e4.E4{}
			for lo := range nLo {
				prod.MulByBase(&eqLo[lo], &t[base+lo])
				rowSum.Add(&rowSum, &prod)
			}
			prod.Mul(&rowSum, &eqHi[hi])
			total.Add(&total, &prod)
		}

		return total
	}
	partials := make([]e4.E4, chunks)
	par.Range(chunks, 1, func(cStart, cEnd int) {
		var local, rowSum, prod e4.E4
		for c := cStart; c < cEnd; c++ {
			h0 := c * nHi / chunks
			h1 := (c + 1) * nHi / chunks
			local = e4.E4{}
			for hi := h0; hi < h1; hi++ {
				base := hi * nLo
				rowSum = e4.E4{}
				for lo := range nLo {
					prod.MulByBase(&eqLo[lo], &t[base+lo])
					rowSum.Add(&rowSum, &prod)
				}
				prod.Mul(&rowSum, &eqHi[hi])
				local.Add(&local, &prod)
			}
			partials[c] = local
		}
	})
	var total e4.E4
	for i := range partials {
		total.Add(&total, &partials[i])
	}

	return total
}

// EvalMultiLinE4 evaluates E4 multilinear table t at E4 point pt using
// 2D-factorized L1-resident eq tables (eqLo × eqHi) and parallel chunks.
func EvalMultiLinE4(t []e4.E4, pt []e4.E4) e4.E4 {
	m := len(pt)
	if m == 0 {
		return t[0]
	}
	if m <= 10 {
		eq := make([]e4.E4, 1<<m)
		gvec.Eq(eq, pt)

		return gvec.InnerProd(t, eq)
	}
	mLo := m / 2
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi
	eqLo := make([]e4.E4, nLo)
	eqHi := make([]e4.E4, nHi)
	gvec.Eq(eqLo, pt[:mLo])
	gvec.Eq(eqHi, pt[mLo:])

	chunks := min(par.Workers(), max(1, nHi/8))
	if chunks <= 1 {
		var total, rowSum, prod e4.E4
		for hi := range nHi {
			base := hi * nLo
			rowSum = e4.E4{}
			for lo := range nLo {
				prod.Mul(&t[base+lo], &eqLo[lo])
				rowSum.Add(&rowSum, &prod)
			}
			prod.Mul(&rowSum, &eqHi[hi])
			total.Add(&total, &prod)
		}

		return total
	}
	partials := make([]e4.E4, chunks)
	par.Range(chunks, 1, func(cStart, cEnd int) {
		var local, rowSum, prod e4.E4
		for c := cStart; c < cEnd; c++ {
			h0 := c * nHi / chunks
			h1 := (c + 1) * nHi / chunks
			local = e4.E4{}
			for hi := h0; hi < h1; hi++ {
				base := hi * nLo
				rowSum = e4.E4{}
				for lo := range nLo {
					prod.Mul(&t[base+lo], &eqLo[lo])
					rowSum.Add(&rowSum, &prod)
				}
				prod.Mul(&rowSum, &eqHi[hi])
				local.Add(&local, &prod)
			}
			partials[c] = local
		}
	})
	var total e4.E4
	for i := range partials {
		total.Add(&total, &partials[i])
	}

	return total
}

// foldLeafE4Into folds a coset leaf into scratch buf (len >= len(leaf)) without allocating.
func foldLeafE4Into(cur, leaf []e4.E4, idx, logDomain, k int, alpha []e4.E4) e4.E4 {
	cur = cur[:len(leaf)]
	copy(cur, leaf)
	inv2 := fr.NewElement(2)
	inv2.Inverse(&inv2)

	// At step s (0..k-1), the coset lies in L_s of size 2^(logDomain - s).
	// Pairing (j, j + half) corresponds to (+x, -x) where x = gen_s^(idx + j*leaves).
	// f_even = (f(x) + f(-x)) / 2, f_odd = (f(x) - f(-x)) / (2*x),
	// f_folded = f_even + alpha[s] * (f_odd - f_even)... wait:
	// In smooth RS: u(X) = f̂(X, X^2, ...) = (1 - X)*g_0(X^2) + X*g_1(X^2)
	// => u(x) + u(-x) = 2*g_0(x^2)
	// => u(x) - u(-x) = 2*x*(g_1(x^2) - g_0(x^2))
	// => g(alpha, x^2) = g_0(x^2) + alpha*(g_1(x^2) - g_0(x^2))
	//                  = (u(x) + u(-x))/2 + alpha * (u(x) - u(-x))/(2*x).
	curIdx := idx
	for s := range k {
		curLogDom := logDomain - s
		dr := getDomainRoots(curLogDom)
		half := len(cur) / 2
		// Base x_0^{-1} = genInv^curIdx, step = genInv^(leaves) = genInv^(1 << (curLogDom - (k - s))).
		// Compute x_0^{-1} via binary exponentiation of dr.genInv.
		xInv := powFr(dr.genInv, uint64(curIdx)) //nolint:gosec // curIdx >= 0
		stepExp := uint64(1) << uint(curLogDom-(k-s))
		xInvStep := powFr(dr.genInv, stepExp)

		var sum, diff, even, odd, term e4.E4
		for j := range half {
			a, b := cur[j], cur[j+half]
			sum.Add(&a, &b)
			even.MulByBase(&sum, &inv2)

			diff.Sub(&a, &b)
			var scale fr.Element
			scale.Mul(&inv2, &xInv)
			odd.MulByBase(&diff, &scale)

			term.Mul(&alpha[s], &odd)
			cur[j].Add(&even, &term)

			xInv.Mul(&xInv, &xInvStep)
		}
		cur = cur[:half]
		// Next step squares x -> index stays curIdx mod (1 << (curLogDom - 1)).
		curIdx &= (1 << (curLogDom - 1)) - 1
	}

	return cur[0]
}

func powFr(base fr.Element, exp uint64) fr.Element {
	res := fr.One()
	cur := base
	for exp > 0 {
		if exp&1 != 0 {
			res.Mul(&res, &cur)
		}
		cur.Square(&cur)
		exp >>= 1
	}

	return res
}
