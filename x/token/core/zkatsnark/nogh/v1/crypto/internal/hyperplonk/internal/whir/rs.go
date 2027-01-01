/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"math/bits"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark-crypto/utils"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// Smooth Reed–Solomon codes (ePrint 2024/1586, Def. 4.2).
//
// A multilinear polynomial f̂ in m variables is encoded as the function
//
//	f : L → F,  f(x) = f̂(x, x², x⁴, …, x^(2^(m−1)))
//
// on L = ⟨ω⟩, the subgroup of order 2^logDomain. Equivalently f is the
// evaluation on L of the univariate polynomial whose coefficient of x^e is
// the coefficient of the monomial Π_{i : bit i−1 of e is set} X_i of f̂.
//
// f̂ is given by its table on the hypercube in gnark-crypto's layout (X₁ is the
// top bit of the index). Encoding therefore is: hypercube values → monomial
// coefficients (one subtraction pass per variable), reorder so that X₁ becomes
// the lowest bit (bit reversal), FFT.

// Pow returns (z, z², z⁴, …, z^(2^(m−1))): the point at which the multilinear
// polynomial of a codeword takes the value of its univariate form at z.
func Pow(z fr.Element, m int) []fr.Element { return pow(z, m) }

// pow returns (z, z², z⁴, …, z^(2^(m−1))).
func pow(z fr.Element, m int) []fr.Element {
	p := make([]fr.Element, m)
	for i := range p {
		p[i] = z
		z.Square(&z)
	}

	return p
}

// LeafPoints returns the 2^k points of the domain of a first-iteration
// oracle whose values form leaf i.
func LeafPoints(p Params, i int) []fr.Element {
	r := p.Rounds[0]
	out := make([]fr.Element, 1<<r.Fold)
	for j := range out {
		out[j] = domainElement(r.LogDomain, i+j*r.Leaves())
	}

	return out
}

// maxLogDomain is the 2-adicity of the bn254 scalar field: the largest
// logDomain with a subgroup of order 2^logDomain.
const maxLogDomain = 28

// generators[l] is the generator ω_l that fft.Generator picks for the
// subgroup of order 2^l, and invGenerators[l] its inverse. fft.Generator
// returns a consistent chain (ω_l² = ω_{l−1}), so ω_L^(2^(L−k)) = ω_k.
// Computing them once replaces an exponentiation per call.
var generators, invGenerators = func() (g, inv [maxLogDomain + 1]fr.Element) {
	for l := range g {
		var err error
		if g[l], err = fft.Generator(1 << l); err != nil {
			panic(err)
		}
		inv[l].Inverse(&g[l])
	}

	return
}()

// twoInv is 1/2, and twoInvPows[k] is (1/2)^k.
var twoInv = func() (x fr.Element) {
	x.SetUint64(2)
	x.Inverse(&x)

	return
}()

var twoInvPows = func() [16]fr.Element {
	var p [16]fr.Element
	p[0].SetOne()
	for i := 1; i < len(p); i++ {
		p[i].Mul(&p[i-1], &twoInv)
	}

	return p
}()

// twoInvPowsStdToMont[k] = M((1/2)^k * R) where R = 2^256 mod r is the
// Montgomery radix. Multiplying a standard-form (un-Montgomerized) field
// element x by twoInvPowsStdToMont[k] yields M(x * (1/2)^k) in one mul.
var twoInvPowsStdToMont = func() [16]fr.Element {
	var b [fr.Bytes + 1]byte
	b[0] = 1
	var rElem fr.Element
	rElem.SetBytes(b[:]) // M(R)
	var p [16]fr.Element
	for i := range p {
		p[i].Mul(&twoInvPows[i], &rElem)
	}

	return p
}()

// zetaInvPows[k][j] = invGenerators[k]^j for 1 ≤ k ≤ 4, 0 ≤ j < 8.
var zetaInvPows = func() [5][8]fr.Element {
	var tbl [5][8]fr.Element
	for k := 1; k <= 4; k++ {
		tbl[k][0].SetOne()
		for j := 1; j < 1<<(k-1); j++ {
			tbl[k][j].Mul(&tbl[k][j-1], &invGenerators[k])
		}
	}

	return tbl
}()

// powTable accelerates g^e for 0 ≤ e < 2^28 using radix-256 lookup tables.
type powTable struct {
	once sync.Once
	c0   [256]fr.Element // g^b
	c1   [256]fr.Element // g^(b<<8)
	c2   [256]fr.Element // g^(b<<16)
	c3   [16]fr.Element  // g^(b<<24)
}

func (pt *powTable) init(g fr.Element) {
	pt.once.Do(func() {
		pt.c0[0].SetOne()
		for i := 1; i < 256; i++ {
			pt.c0[i].Mul(&pt.c0[i-1], &g)
		}
		g8 := pt.c0[255]
		g8.Mul(&g8, &g) // g^256
		pt.c1[0].SetOne()
		for i := 1; i < 256; i++ {
			pt.c1[i].Mul(&pt.c1[i-1], &g8)
		}
		g16 := pt.c1[255]
		g16.Mul(&g16, &g8) // g^65536
		pt.c2[0].SetOne()
		for i := 1; i < 256; i++ {
			pt.c2[i].Mul(&pt.c2[i-1], &g16)
		}
		g24 := pt.c2[255]
		g24.Mul(&g24, &g16) // g^(1<<24)
		pt.c3[0].SetOne()
		for i := 1; i < 16; i++ {
			pt.c3[i].Mul(&pt.c3[i-1], &g24)
		}
	})
}

func (pt *powTable) pow(e int) fr.Element {
	u := uint64(e) //nolint:gosec // e ≥ 0
	if u < 256 {
		return pt.c0[u]
	}
	var res fr.Element
	res.Mul(&pt.c0[u&0xff], &pt.c1[(u>>8)&0xff])
	if u < 1<<16 {
		return res
	}
	res.Mul(&res, &pt.c2[(u>>16)&0xff])
	if u < 1<<24 {
		return res
	}
	res.Mul(&res, &pt.c3[(u>>24)&0xf])

	return res
}

var (
	genPowTables    [maxLogDomain + 1]powTable
	invGenPowTables [maxLogDomain + 1]powTable
)

// domainElement returns ω^i for the generator ω of the subgroup of order
// 2^logDomain.
func domainElement(logDomain int, i int) fr.Element {
	if logDomain >= 0 && logDomain <= maxLogDomain && i >= 0 && i < 1<<maxLogDomain {
		pt := &genPowTables[logDomain]
		pt.init(generators[logDomain])

		return pt.pow(i)
	}

	return powUint(generator(logDomain), i)
}

// invDomainElement returns ω^(−i) for the generator ω of the subgroup of order
// 2^logDomain.
func invDomainElement(logDomain int, i int) fr.Element {
	if logDomain >= 0 && logDomain <= maxLogDomain && i >= 0 && i < 1<<maxLogDomain {
		pt := &invGenPowTables[logDomain]
		pt.init(invGenerators[logDomain])

		return pt.pow(i)
	}

	return powUint(invGenerators[logDomain], i)
}

// powUint returns g^e for e ≥ 0 using binary exponentiation without allocating.
func powUint(g fr.Element, e int) fr.Element {
	var res fr.Element
	res.SetOne()
	u := uint64(e) //nolint:gosec // e ≥ 0
	for u > 0 {
		if u&1 != 0 {
			res.Mul(&res, &g)
		}
		u >>= 1
		if u > 0 {
			g.Square(&g)
		}
	}

	return res
}

// generator returns ω_logDomain; logDomain is bounded by NewParams, far
// below the 2-adicity.
func generator(logDomain int) fr.Element { return generators[logDomain] }

// domains caches FFT domains by log2(size) using sync.Once so concurrent
// callers never build duplicate domains (avoiding thundering-herd allocations).
type domainEntry struct {
	once sync.Once
	dom  *fft.Domain
}

var (
	domainCache  [maxLogDomain + 1]domainEntry
	domainFallbk sync.Map
)

func domain(size int) *fft.Domain {
	if size > 0 && size&(size-1) == 0 {
		l := 0
		for 1<<l < size {
			l++
		}
		if l <= maxLogDomain {
			e := &domainCache[l]
			e.once.Do(func() {
				e.dom = fft.NewDomain(uint64(size)) //nolint:gosec // size is a positive power of two
			})

			return e.dom
		}
	}
	if d, ok := domainFallbk.Load(size); ok {
		return d.(*fft.Domain)
	}
	d, _ := domainFallbk.LoadOrStore(size, fft.NewDomain(uint64(size))) //nolint:gosec // size is a positive power of two

	return d.(*fft.Domain)
}

// twiddlePrefixKey identifies a cached prefix [1, ω, ω², …, ω^(n-1)] of
// forward twiddle factors for the subgroup of order 2^logSize. Using this
// instead of fft.NewDomain(1<<logSize) avoids allocating full forward+inverse
// twiddle tables (gigabytes at logSize >= 24) when only the first n entries
// are needed by pruned DIF FFT or addPowEqsFFT.
type twiddlePrefixKey struct {
	logSize int
	n       int
}

type twiddlePrefixEntry struct {
	once sync.Once
	tw   []fr.Element
	tw52 []uint64
}

var twiddlePrefixCache sync.Map

func twiddlePrefixEntryFor(logSize, n int) *twiddlePrefixEntry {
	if n <= 0 || logSize < 0 || logSize > maxLogDomain {
		return nil
	}
	key := twiddlePrefixKey{logSize: logSize, n: n}
	v, ok := twiddlePrefixCache.Load(key)
	if !ok {
		v, _ = twiddlePrefixCache.LoadOrStore(key, &twiddlePrefixEntry{})
	}
	e := v.(*twiddlePrefixEntry)
	e.once.Do(func() {
		tw := make([]fr.Element, n)
		w := generator(logSize)
		par.Range(n, 4096, func(start, end int) {
			cur := domainElement(logSize, start)
			for i := start; i < end; i++ {
				tw[i] = cur
				cur.Mul(&cur, &w)
			}
		})
		e.tw = tw
		e.tw52 = buildTwiddlePrefix52(tw)
	})

	return e
}

func twiddlePrefix(logSize, n int) []fr.Element {
	if e := twiddlePrefixEntryFor(logSize, n); e != nil {
		return e.tw
	}

	return nil
}

func twiddlePrefixWith52(logSize, n int) ([]fr.Element, []uint64) {
	if e := twiddlePrefixEntryFor(logSize, n); e != nil {
		return e.tw, e.tw52
	}

	return nil, nil
}

// encode returns the codeword of the table in natural order: out[i] = f(ω^i).
//
//lint:ignore U1000 used by tests
func encode(table polynomial.MultiLin, logDomain int) []fr.Element {
	coeffs := encodeBitRev(table, logDomain)
	utils.BitReverse(coeffs)

	return coeffs
}

// stdOne is the un-Montgomerized integer 1. Multiplying a Montgomery-form
// element M(x) = x·R by stdOne computes M(x)·1·R⁻¹ = x (canonical standard form)
// using the assembly Montgomery multiplier.
var stdOne = fr.Element{1, 0, 0, 0}

// encodeBitRev returns the codeword of table in bit-reversed (DIF FFT output)
// order: out[bitRev(i)] = f(ω^i).
//
//lint:ignore U1000 used by tests
func encodeBitRev(table polynomial.MultiLin, logDomain int) []fr.Element {
	return encodeBitRevAndHash(table, logDomain, 0, nil, nil, false)
}

// encodeBitRevStd returns the codeword of table in bit-reversed (DIF FFT
// output) order with elements in canonical standard (non-Montgomery) form.
func encodeBitRevStd(table polynomial.MultiLin, logDomain int) []fr.Element {
	return encodeBitRevAndHash(table, logDomain, 0, nil, nil, true)
}

// encodeBitRevAndHash encodes table into bit-reversed DIF order and, when
// level != nil, fuses Merkle leaf hashing directly into each size-n FFT block
// while that block is still hot in L2 cache. When stdForm is true, coeffs[:n]
// is converted from Montgomery form to canonical standard form once before the
// expansion; linearity of butterflies and multiplication by Montgomery-form
// twiddles preserve standard form across all size output elements, avoiding
// FromMont on every codeword element during Merkle leaf hashing.
func encodeBitRevAndHash(table polynomial.MultiLin, logDomain, foldK int, level []Digest, saltBuf []byte, stdForm bool) []fr.Element {
	if coeffs, ok := gpuEncodeBitRevAndHash(table, logDomain, foldK, level, saltBuf, stdForm); ok {
		return coeffs
	}

	return encodeBitRevAndHashCPU(table, logDomain, foldK, level, saltBuf, stdForm)
}

func encodeBitRevAndHashWithRelease(table polynomial.MultiLin, logDomain, foldK int, level []Digest, saltBuf []byte, stdForm, saltBitRev bool) ([]fr.Element, func(), bool) {
	return encodeBitRevAndHashWithReleaseMode(table, logDomain, foldK, level, saltBuf, stdForm, saltBitRev, false)
}

func encodeBitRevAndHashWithReleaseMode(table polynomial.MultiLin, logDomain, foldK int, level []Digest, saltBuf []byte, stdForm, saltBitRev, serial bool) ([]fr.Element, func(), bool) {
	if !serial {
		if coeffs, rel, ok := gpuEncodeBitRevAndHashZeroCopy(table, logDomain, foldK, level, saltBuf, stdForm); ok {
			return coeffs, rel, false
		}
	}

	return encodeBitRevAndHashCPUSaltOrderMode(table, logDomain, foldK, level, saltBuf, stdForm, saltBitRev, serial), nil, saltBitRev
}

func encodeBitRevAndHashCPU(table polynomial.MultiLin, logDomain, foldK int, level []Digest, saltBuf []byte, stdForm bool) []fr.Element {
	return encodeBitRevAndHashCPUSaltOrderMode(table, logDomain, foldK, level, saltBuf, stdForm, false, false)
}

// subVec4Chunked applies two consecutive hypercube-to-monomial subtraction
// passes (strides 2*h and h) across the four quarters (q0, q1, q2, q3) of
// length h in a single streaming pass.
func subVec4Chunked(q0, q1, q2, q3 []fr.Element) {
	subVec4InPlace(q0, q1, q2, q3)
}

func encodeBitRevAndHashCPUSaltOrderMode(table polynomial.MultiLin, logDomain, foldK int, level []Digest, saltBuf []byte, stdForm, saltBitRev, serial bool) []fr.Element {
	n := len(table)
	size := 1 << logDomain
	coeffs := getFrSlice(size, false)
	c := coeffs[:n]
	// hypercube values → monomial coefficients: for each variable,
	// (value at 0, value at 1) → (constant term, slope).
	// Fuse the initial table copy with the top two (radix-4) subtraction
	// passes in L1D-sized chunks so each chunk is copied and subtracted
	// while hot in cache, then fuse pairs of intermediate passes (radix-4)
	// until block size <= 8192 (256 KiB, L2-resident), where all remaining
	// bottom passes run per independent block (1 barrier instead of 13).
	workers := 1
	if !serial {
		workers = par.Workers()
	}
	half := n / 2
	if half > 8192 {
		q := n / 4
		runCopySub4 := func(start, end int) {
			copySub4(
				c[start:end], c[q+start:q+end], c[2*q+start:2*q+end], c[3*q+start:3*q+end],
				table[start:end], table[q+start:q+end], table[2*q+start:2*q+end], table[3*q+start:3*q+end],
			)
		}
		if workers > 1 && q >= 2*2048 {
			minChunk := max(1024, min(4096, q/(2*workers)))
			par.Range(q, minChunk, runCopySub4)
		} else {
			runCopySub4(0, q)
		}
		half /= 4
	} else if half > 4096 {
		h := half
		runCopySub := func(start, end int) {
			const chunk = 1024
			for off := start; off < end; off += chunk {
				ce := min(off+chunk, end)
				copy(c[off:ce], table[off:ce])
				copy(c[h+off:h+ce], table[h+off:h+ce])
				subVecInPlace(c[h+off:h+ce], c[off:ce])
			}
		}
		if workers > 1 && h >= 2*4096 {
			minChunk := max(2048, min(4096, h/(2*workers)))
			par.Range(h, minChunk, runCopySub)
		} else {
			runCopySub(0, h)
		}
		half /= 2
	} else {
		copy(c, table)
	}
	for ; half > 8192; half /= 4 {
		q := half / 2
		nbBlocks := n / (4 * q)
		if workers > 1 && nbBlocks*q >= 2*4096 {
			if nbBlocks < 2*workers {
				minChunk := max(1024, min(4096, (nbBlocks*q)/(2*workers)))
				par.Range(nbBlocks*q, minChunk, func(start, end int) {
					for cur := start; cur < end; {
						blk := cur / q
						off := cur % q
						take := min(end-cur, q-off)
						base := blk * 4 * q
						subVec4Chunked(
							c[base+off:base+off+take],
							c[base+q+off:base+q+off+take],
							c[base+2*q+off:base+2*q+off+take],
							c[base+3*q+off:base+3*q+off+take],
						)
						cur += take
					}
				})

				continue
			}
			minChunk := max(1, 4096/q)
			if nbBlocks >= 2*minChunk {
				par.Range(nbBlocks, minChunk, func(first, last int) {
					for blk := first; blk < last; blk++ {
						base := blk * 4 * q
						subVec4Chunked(
							c[base:base+q],
							c[base+q:base+2*q],
							c[base+2*q:base+3*q],
							c[base+3*q:base+4*q],
						)
					}
				})

				continue
			}
		}
		for blk := range nbBlocks {
			base := blk * 4 * q
			subVec4Chunked(
				c[base:base+q],
				c[base+q:base+2*q],
				c[base+2*q:base+3*q],
				c[base+3*q:base+4*q],
			)
		}
	}
	for ; half > 4096; half /= 2 {
		h := half
		nbBlocks := n / (2 * h)
		if workers > 1 && nbBlocks*h >= 2*8192 {
			if nbBlocks < 2*workers {
				minChunk := max(2048, min(4096, (nbBlocks*h)/(2*workers)))
				par.Range(nbBlocks*h, minChunk, func(start, end int) {
					for cur := start; cur < end; {
						blk := cur / h
						off := cur % h
						take := min(end-cur, h-off)
						base := blk * 2 * h
						subVecInPlace(c[base+h+off:base+h+off+take], c[base+off:base+off+take])
						cur += take
					}
				})

				continue
			}
			minChunk := max(1, 8192/h)
			if nbBlocks >= 2*minChunk {
				par.Range(nbBlocks, minChunk, func(first, last int) {
					for blk := first; blk < last; blk++ {
						start := blk * 2 * h
						subVecInPlace(c[start+h:start+2*h], c[start:start+h])
					}
				})

				continue
			}
		}
		for blk := range nbBlocks {
			start := blk * 2 * h
			subVecInPlace(c[start+h:start+2*h], c[start:start+h])
		}
	}
	var subTwiddles [][]fr.Element
	usePruned := false
	if size > n && n >= 4 {
		if tw, err := domain(n).Twiddles(); err == nil {
			subTwiddles = tw
			usePruned = true
		}
	}
	fuseFromMontInBottom := stdForm && usePruned
	if half >= 1 {
		blkSize := 2 * half
		nbBlocks := n / blkSize
		runBottom := func(first, last int) {
			for b := first; b < last; b++ {
				sub := c[b*blkSize : (b+1)*blkSize]
				h := half
				for ; h >= 16; h /= 4 {
					q := h / 2
					for off := 0; off < blkSize; off += 4 * q {
						subVec4Chunked(
							sub[off:off+q],
							sub[off+q:off+2*q],
							sub[off+2*q:off+3*q],
							sub[off+3*q:off+4*q],
						)
					}
				}
				if h == 8 {
					for off := 0; off < blkSize; off += 16 {
						subVecInPlace(sub[off+8:off+16], sub[off:off+8])
					}
				}
				if half >= 4 {
					subBottom3Stages(sub)
				} else {
					for h := half; h >= 1; h /= 2 {
						for off := 0; off < blkSize; off += 2 * h {
							for i := off; i < off+h; i++ {
								sub[i+h].Sub(&sub[i+h], &sub[i])
							}
						}
					}
				}
				if fuseFromMontInBottom {
					fromMontLazy(sub)
				}
			}
		}
		if nbBlocks < 2 || workers <= 1 {
			runBottom(0, nbBlocks)
		} else {
			par.Range(nbBlocks, 1, runBottom)
		}
	}
	if n > 1 {
		bitReverseMode(c, serial) // X₁ from top bit to bit 0: index = exponent of x
	}
	// Pruned DIF FFT: coeffs[n:size] is all zeros, so the top k = log2(size/n)
	// DIF stages only touch the non-zero prefix [0, n) of each block (skipping
	// all zero butterflies and zero twiddle multiplications), leaving size/n
	// independent L2-resident size-n DIF FFTs.
	if usePruned {
		numBlocks := size / n
		k := 0
		for 1<<k < numBlocks {
			k++
		}
		subBlocks := numBlocks
		subSize := n
		subStage := 0
		if hasRadix4Range && k == 1 && n >= 1024 && (!stdForm || fuseFromMontInBottom) && len(subTwiddles) >= 2 {
			// Fuse k=1 coset expansion (coeffs[n:2n] = coeffs[0:n] * twTop)
			// with the top radix-4 DIF stage of both blocks in 128-butterfly
			// (32 KiB < 48 KiB L1D) tiles, eliminating 1 barrier and 32 MiB/commit
			// of DRAM round-trip traffic.
			q := n >> 2
			twTop := twiddlePrefix(logDomain, n)
			runFusedCosetStage0 := func(start, end int) {
				const tile = 128
				for off := start; off < end; off += tile {
					tEnd := min(off+tile, end)
					mulVecLazy(coeffs[n+off:n+tEnd], coeffs[off:tEnd], twTop[off:tEnd])
					mulVecLazy(coeffs[n+q+off:n+q+tEnd], coeffs[q+off:q+tEnd], twTop[q+off:q+tEnd])
					mulVecLazy(coeffs[n+2*q+off:n+2*q+tEnd], coeffs[2*q+off:2*q+tEnd], twTop[2*q+off:2*q+tEnd])
					mulVecLazy(coeffs[n+3*q+off:n+3*q+tEnd], coeffs[3*q+off:3*q+tEnd], twTop[3*q+off:3*q+tEnd])
					difStageRadix4LazyRangeStage(coeffs[0:n], subTwiddles, 0, off, tEnd-off)
					difStageRadix4LazyRangeStage(coeffs[n:2*n], subTwiddles, 0, off, tEnd-off)
				}
			}
			if serial || par.Workers() <= 1 || q < 2*1024 {
				runFusedCosetStage0(0, q)
			} else {
				par.Range(q, 1024, runFusedCosetStage0)
			}
			subBlocks = 8
			subSize = q
			subStage = 2
		} else if hasRadix4Range && k == 2 && n >= 1024 && (!stdForm || fuseFromMontInBottom) && len(subTwiddles) >= 2 {
			// Fuse k=2 coset expansion (blocks 0..3) with the top radix-4 DIF
			// stage of all 4 blocks in 128-butterfly L1D tiles using pre-converted
			// tw52, eliminating 1 barrier and 96 MiB/commit of DRAM traffic at rate=2.
			q := n >> 2
			tw0, tw0_52 := twiddlePrefixWith52(logDomain, n)
			tw1, tw1_52 := twiddlePrefixWith52(logDomain-1, n)
			runFusedCosetStage0K2 := func(start, end int) {
				const tile = 128
				for off := start; off < end; off += tile {
					tEnd := min(off+tile, end)
					for qr := range 4 {
						s := qr*q + off
						e := qr*q + tEnd
						b0 := coeffs[s:e]
						b1 := coeffs[n+s : n+e]
						b2 := coeffs[2*n+s : 2*n+e]
						b3 := coeffs[3*n+s : 3*n+e]
						if len(tw0_52) > 0 && s&7 == 0 {
							mulVecLazyTw52(b2, b0, tw0[s:e], tw0_52[5*s:5*e])
							mulVecLazyTw52(b1, b0, tw1[s:e], tw1_52[5*s:5*e])
							mulVecLazyTw52(b3, b2, tw1[s:e], tw1_52[5*s:5*e])
						} else {
							mulVecLazy(b2, b0, tw0[s:e])
							mulVecLazy(b1, b0, tw1[s:e])
							mulVecLazy(b3, b2, tw1[s:e])
						}
					}
					difStageRadix4LazyRangeStage(coeffs[0:n], subTwiddles, 0, off, tEnd-off)
					difStageRadix4LazyRangeStage(coeffs[n:2*n], subTwiddles, 0, off, tEnd-off)
					difStageRadix4LazyRangeStage(coeffs[2*n:3*n], subTwiddles, 0, off, tEnd-off)
					difStageRadix4LazyRangeStage(coeffs[3*n:4*n], subTwiddles, 0, off, tEnd-off)
				}
			}
			if serial || par.Workers() <= 1 || q < 2*1024 {
				runFusedCosetStage0K2(0, q)
			} else {
				par.Range(q, 1024, runFusedCosetStage0K2)
			}
			subBlocks = 16
			subSize = q
			subStage = 2
		} else {
			expandPrunedCosetsMode(coeffs, n, logDomain, k, stdForm && !fuseFromMontInBottom, serial)
		}
		// When numBlocks < 2*workers, peel 1-2 parallel radix-4 stages so all
		// cores participate in both the top butterflies and the L2-resident
		// sub-FFTs + fused L1D leaf hashing.
		if hasRadix4Range && !serial {
			if w := par.Workers(); w > 1 {
				minSubSize := max(fftMinPeeledSubSize(w), 1<<foldK)
				for subBlocks < 4*w && subSize >= 4*minSubSize && subStage+1 < len(subTwiddles) {
					q := subSize >> 2
					totalButterflies := subBlocks * q
					par.Range(totalButterflies, 2048, func(start, end int) {
						for cur := start; cur < end; {
							b := cur / q
							off := cur % q
							take := min(end-cur, q-off)
							difStageRadix4LazyRangeStage(coeffs[b*subSize:(b+1)*subSize], subTwiddles, subStage, off, take)
							cur += take
						}
					})
					subBlocks *= 4
					subSize = q
					subStage += 2
				}
			}
		}
		fuseHash := level != nil && subSize >= (1<<foldK)
		fuseInL2 := fuseHash && (1<<foldK) <= 4096
		leavesPerBlock := subSize >> foldK
		logNb := logDomain - foldK
		runSubBlocks := func(start, end int) {
			sc := getFFTScratch()
			defer putFFTScratch(sc)
			for b := start; b < end; b++ {
				var onLeaf func(blockOff, blockLen int)
				if fuseInL2 {
					blockBase := b * subSize
					onLeaf = func(blockOff, blockLen int) {
						lStart := (blockBase + blockOff) >> foldK
						lEnd := lStart + (blockLen >> foldK)
						hashBitRevBlockWithSaltOrder(level, coeffs, foldK, logNb, lStart, lEnd, saltBuf, stdForm, saltBitRev)
					}
				}
				difFFTLazyWithHash(coeffs[b*subSize:(b+1)*subSize], subTwiddles, subStage, sc, onLeaf)
				if fuseHash && !fuseInL2 {
					hashBitRevBlockWithSaltOrder(level, coeffs, foldK, logNb, b*leavesPerBlock, (b+1)*leavesPerBlock, saltBuf, stdForm, saltBitRev)
				}
			}
		}
		if serial || subBlocks < 2 || par.Workers() <= 1 {
			runSubBlocks(0, subBlocks)
		} else {
			par.Range(subBlocks, 1, runSubBlocks)
		}
		if level != nil && !fuseHash {
			hashBitRevBlockWithSaltOrder(level, coeffs, foldK, logNb, 0, size>>foldK, saltBuf, stdForm, saltBitRev)
		}

		return coeffs
	}

	if stdForm {
		for i := range c {
			c[i].Mul(&c[i], &stdOne)
		}
	}

	clear(coeffs[n:])
	extra := par.Claim(runtime.GOMAXPROCS(0) - 1)
	domain(size).FFT(coeffs, fft.DIF, fft.WithNbTasks(1+extra))
	par.Release(extra)
	if level != nil {
		nb := size >> foldK
		logNb := logDomain - foldK
		hashBitRevBlockWithSaltOrder(level, coeffs, foldK, logNb, 0, nb, saltBuf, stdForm, saltBitRev)
	}

	return coeffs
}

// expandPrunedCosets executes the top k = log2(size/n) pruned DIF stages on
// coeffs (length size = n<<k) whose non-zero input resides in coeffs[:n].
// When stdForm is true, coeffs[:n] is converted from Montgomery form to
// canonical standard form via fromMontLazy in the same L1D-tiled pass.
//
// Tiling over L1D-friendly chunks inside a single parallel range computes all
// (1<<k)-1 coset blocks while coeffs[off:end] stays hot in L1D, eliminating
// k-1 parallel barriers and k-1 full DRAM sweeps while still invoking the
// assembly-backed mulVecLazy and fromMontLazy kernels.
func expandPrunedCosetsMode(coeffs []fr.Element, n, logDomain, k int, stdForm, serial bool) {
	const tile = 1024 // 32 KB per tile (L1D-resident on arm64, L1D/L2-friendly on amd64)
	numBlocks := 1 << k

	var twBuf [8][]fr.Element
	var tws [][]fr.Element
	if k <= len(twBuf) {
		tws = twBuf[:k]
	} else {
		tws = make([][]fr.Element, k)
	}
	for s := range k {
		tws[s] = twiddlePrefix(logDomain-s, n)
	}

	expandTile := func(off, end int) {
		if stdForm {
			fromMontLazy(coeffs[off:end])
		}
		mulStart := off
		if off == 0 {
			c0 := coeffs[0]
			for m := 1; m < numBlocks; m++ {
				coeffs[m*n] = c0
			}
			mulStart = 1
		}
		if mulStart >= end {
			return
		}
		switch k {
		case 1:
			mulVecLazy(coeffs[n+mulStart:n+end], coeffs[mulStart:end], tws[0][mulStart:end])
		case 2:
			b0 := coeffs[mulStart:end]
			b1 := coeffs[n+mulStart : n+end]
			b2 := coeffs[2*n+mulStart : 2*n+end]
			b3 := coeffs[3*n+mulStart : 3*n+end]
			tw0 := tws[0][mulStart:end]
			tw1 := tws[1][mulStart:end]
			mulVecLazy(b2, b0, tw0)
			mulVecLazy(b1, b0, tw1)
			mulVecLazy(b3, b2, tw1)
		case 3:
			b0 := coeffs[mulStart:end]
			b1 := coeffs[n+mulStart : n+end]
			b2 := coeffs[2*n+mulStart : 2*n+end]
			b3 := coeffs[3*n+mulStart : 3*n+end]
			b4 := coeffs[4*n+mulStart : 4*n+end]
			b5 := coeffs[5*n+mulStart : 5*n+end]
			b6 := coeffs[6*n+mulStart : 6*n+end]
			b7 := coeffs[7*n+mulStart : 7*n+end]
			tw0 := tws[0][mulStart:end]
			tw1 := tws[1][mulStart:end]
			tw2 := tws[2][mulStart:end]
			// DFS order keeps peak live coset blocks to 3 (avoiding 8-way
			// power-of-two stride set conflicts) while reusing b0 and tw2 hot in L1D.
			mulVecLazy(b4, b0, tw0)
			mulVecLazy(b2, b0, tw1)
			mulVecLazy(b1, b0, tw2)
			mulVecLazy(b3, b2, tw2)
			mulVecLazy(b6, b4, tw1)
			mulVecLazy(b5, b4, tw2)
			mulVecLazy(b7, b6, tw2)
		default:
			length := end - mulStart
			for s := range k {
				step := numBlocks >> (s + 1)
				tw := tws[s][mulStart:end]
				for b := 0; b < numBlocks; b += 2 * step {
					dstOff := (b+step)*n + mulStart
					srcOff := b*n + mulStart
					mulVecLazy(coeffs[dstOff:dstOff+length], coeffs[srcOff:srcOff+length], tw)
				}
			}
		}
	}

	numTiles := (n + tile - 1) / tile
	if serial || par.Workers() <= 1 || numTiles < 2 || n*(numBlocks-1) < 2*4096 {
		for t := range numTiles {
			off := t * tile
			expandTile(off, min(off+tile, n))
		}

		return
	}
	minChunk := max(1, 4096/(tile*(numBlocks-1)))
	par.Range(numTiles, minChunk, func(first, last int) {
		for t := first; t < last; t++ {
			off := t * tile
			expandTile(off, min(off+tile, n))
		}
	})
}

// leaves groups a codeword on L (|L| = N) into N/2^k leaves. Leaf i holds
// f(x·ζ^j), j = 0..2^k−1, for x = ω^i and ζ = ω^(N/2^k): the 2^k points of L
// whose 2^k-th power is y = ω^(i·2^k). These are exactly the values needed to
// evaluate the k-fold folding at y.
//
//lint:ignore U1000 used by tests
func leaves(codeword []fr.Element, k int) [][]fr.Element {
	nb := len(codeword) >> k
	out := make([][]fr.Element, nb)
	flat := make([]fr.Element, len(codeword))
	par.Range(nb, 1024, func(start, end int) {
		for i := start; i < end; i++ {
			leaf := flat[i<<k : (i+1)<<k : (i+1)<<k] // capacity capped: appending to a leaf must not reach the next one
			for j := range leaf {
				leaf[j] = codeword[i+j*nb]
			}
			out[i] = leaf
		}
	})

	return out
}

// foldLeaf computes Fold(f, α)(y) from leaf i (ePrint 2024/1586, Def. 4.14):
//
//	Fold(f, α)(x²) = (f(x) + f(−x))/2 + α·(f(x) − f(−x))/(2x),
//
// applied once per element of α. After one step the leaf is a leaf of the
// folded function on the squared domain, with half the size.
//
//lint:ignore U1000 used by tests
func foldLeaf(leaf []fr.Element, alphas []fr.Element, logDomain, idx int) fr.Element {
	if len(leaf) <= 16 {
		var buf [16]fr.Element
		copy(buf[:len(leaf)], leaf)

		return foldLeafInPlace(buf[:len(leaf)], alphas, logDomain, idx, false)
	}
	cur := append([]fr.Element(nil), leaf...)

	return foldLeafInPlace(cur, alphas, logDomain, idx, false)
}

// foldLeafInPlace is foldLeaf mutating cur in place to avoid allocations.
// When stdForm is true, cur holds canonical standard-form (non-Montgomery)
// field elements; linearity of Butterfly/Add/Mul preserves standard form until
// the final scaling by twoInvPowsStdToMont[k], which converts back to
// Montgomery form in a single multiplication.
func foldLeafInPlace(cur []fr.Element, alphas []fr.Element, logDomain, idx int, stdForm bool) fr.Element {
	k := len(alphas)
	// 1/x = ω^(−idx), and ζ = ω^(2^(logDomain−k)) = ω_k has order 2^k: both
	// inverses come from the cached inverse generators, no field inversion.
	xInv := invDomainElement(logDomain, idx)

	for s := range k {
		half := len(cur) / 2
		ks := k - s
		var base fr.Element
		base.Mul(&xInv, &alphas[s]) // α_s · x⁻¹
		if ks <= 4 {
			zp := &zetaInvPows[ks]
			// j = 0: ζ^0 = 1
			fr.Butterfly(&cur[0], &cur[half])
			cur[half].Mul(&cur[half], &base)
			cur[0].Add(&cur[0], &cur[half])
			var scaledPInv fr.Element
			for j := 1; j < half; j++ {
				fr.Butterfly(&cur[j], &cur[j+half])
				scaledPInv.Mul(&base, &zp[j])
				cur[j+half].Mul(&cur[j+half], &scaledPInv)
				cur[j].Add(&cur[j], &cur[j+half])
			}
		} else {
			zetaInv := invGenerators[ks]
			scaledPInv := base
			for j := range half {
				fr.Butterfly(&cur[j], &cur[j+half])
				cur[j+half].Mul(&cur[j+half], &scaledPInv)
				cur[j].Add(&cur[j], &cur[j+half])
				if j+1 < half {
					scaledPInv.Mul(&scaledPInv, &zetaInv)
				}
			}
		}
		cur = cur[:half]
		if s+1 < k {
			xInv.Square(&xInv)
		}
	}
	if stdForm {
		if k < len(twoInvPowsStdToMont) {
			cur[0].Mul(&cur[0], &twoInvPowsStdToMont[k])
		} else {
			p := powUint(twoInv, k)
			p.Mul(&p, &twoInvPowsStdToMont[0])
			cur[0].Mul(&cur[0], &p)
		}
	} else {
		if k < len(twoInvPows) {
			cur[0].Mul(&cur[0], &twoInvPows[k])
		} else {
			p := powUint(twoInv, k)
			cur[0].Mul(&cur[0], &p)
		}
	}

	return cur[0]
}

// multiLinToUnivar converts a multilinear table on {0,1}^k into the univariate
// polynomial coefficients u such that u(z) = f̂(z, z², …, z^(2^(k-1))).
func multiLinToUnivar(dst []fr.Element, table polynomial.MultiLin) {
	n := len(table)
	copy(dst, table)
	for half := n / 2; half >= 1; half /= 2 {
		for blk := range n / (2 * half) {
			start := blk * 2 * half
			for i := start; i < start+half; i++ {
				dst[i+half].Sub(&dst[i+half], &dst[i])
			}
		}
	}
	if n > 1 {
		utils.BitReverse(dst[:n])
	}
}

// evalUnivar evaluates the univariate polynomial with coefficients u at z via Horner's method.
func evalUnivar(u []fr.Element, z fr.Element) fr.Element {
	if len(u) == 0 {
		return fr.Element{}
	}
	res := u[len(u)-1]
	for i := len(u) - 2; i >= 0; i-- {
		res.Mul(&res, &z).Add(&res, &u[i])
	}

	return res
}

// evalEqPrecomp computes eq(a, b) using precomputed twoBMinusOne[k] = 2*b[k]-1
// and oneMinusB[k] = 1-b[k], taking 1 multiplication and 1 addition per variable.
func evalEqPrecomp(a, twoBMinusOne, oneMinusB []fr.Element) fr.Element {
	var res, t fr.Element
	res.SetOne()
	for k := range a {
		t.Mul(&a[k], &twoBMinusOne[k])
		t.Add(&t, &oneMinusB[k])
		res.Mul(&res, &t)
	}

	return res
}

// evalEqPowPrecomp computes eq((z, z², …, z^(2^(n-1))), b) using precomputed
// twoBMinusOne and oneMinusB, and returns both the eq value and z^(2^n).
func evalEqPowPrecomp(z fr.Element, twoBMinusOne, oneMinusB []fr.Element) (fr.Element, fr.Element) {
	var res, t fr.Element
	res.SetOne()
	cur := z
	for k := range twoBMinusOne {
		t.Mul(&cur, &twoBMinusOne[k])
		t.Add(&t, &oneMinusB[k])
		res.Mul(&res, &t)
		cur.Square(&cur)
	}

	return res, cur
}

// EvalMultiLin evaluates table (length 2^m) at point (length m) without
// allocating or cloning table, using a two-level split eq(point[:mHi]) × eq(point[mHi:]).
func EvalMultiLin(table polynomial.MultiLin, point []fr.Element) fr.Element {
	return evalMultiLin(table, point)
}

// evalMultiLin evaluates table at point without allocating.
func evalMultiLin(table polynomial.MultiLin, point []fr.Element) fr.Element {
	m := len(point)
	if m == 0 {
		return table[0]
	}
	if len(table) <= 16 {
		var buf [16]fr.Element
		n := copy(buf[:], table)
		cur := buf[:n]
		var diff fr.Element
		for _, r := range point {
			half := len(cur) / 2
			for i := range half {
				diff.Sub(&cur[i+half], &cur[i])
				diff.Mul(&diff, &r)
				cur[i].Add(&cur[i], &diff)
			}
			cur = cur[:half]
		}

		return cur[0]
	}
	mLo := m / 2
	if m >= 14 {
		mLo = 10
	}
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi
	var eqLoBuf [1024]fr.Element
	var eqHiBuf [512]fr.Element
	var eqLo, eqHi polynomial.MultiLin
	if nLo <= len(eqLoBuf) {
		eqLo = eqLoBuf[:nLo]
	} else {
		eqLo = make(polynomial.MultiLin, nLo)
	}
	if nHi <= len(eqHiBuf) {
		eqHi = eqHiBuf[:nHi]
	} else {
		eqHi = make(polynomial.MultiLin, nHi)
	}
	eqLo[0].SetOne()
	frvec.Eq(eqLo, point[mHi:])
	eqHi[0].SetOne()
	frvec.Eq(eqHi, point[:mHi])

	use52 := frvec.HasPreconvEq52() && nLo >= 8
	var eqLo52Buf [5 * 1024]uint64
	var eqLo52 []uint64
	if use52 {
		if 5*nLo <= len(eqLo52Buf) {
			eqLo52 = eqLo52Buf[:5*nLo]
		} else {
			eqLo52 = make([]uint64, 5*nLo)
		}
		frvec.ToSOA52(eqLo52, eqLo)
	}

	if len(table) >= 1<<14 && par.Workers() > 1 {
		var mu sync.Mutex
		var res fr.Element
		par.Range(nHi, 16, func(start, end int) {
			var local, acc, tmp fr.Element
			for hi := start; hi < end; hi++ {
				row := table[hi*nLo : (hi+1)*nLo]
				if use52 {
					acc = frvec.InnerProdEq52(row, eqLo52, eqLo)
				} else {
					acc = innerProd(row, eqLo)
				}
				tmp.Mul(&acc, &eqHi[hi])
				local.Add(&local, &tmp)
			}
			mu.Lock()
			res.Add(&res, &local)
			mu.Unlock()
		})

		return res
	}
	var res, acc, tmp fr.Element
	for hi := range nHi {
		row := table[hi*nLo : (hi+1)*nLo]
		if use52 {
			acc = frvec.InnerProdEq52(row, eqLo52, eqLo)
		} else {
			acc = innerProd(row, eqLo)
		}
		tmp.Mul(&acc, &eqHi[hi])
		res.Add(&res, &tmp)
	}

	return res
}

// bitReversePar performs an in-place cache-tiled COBRA bit-reversal permutation
// on a (power-of-two length). Splitting the k-bit index into (hi:4, mid:k-8, lo:4)
// turns random element swaps across DRAM into 512-byte (8 cache-line) sequential
// reads/writes through two 8 KiB L1D-resident transpose buffers.
func bitReversePar(a []fr.Element) {
	bitReverseMode(a, false)
}

func bitReverseMode(a []fr.Element, serial bool) {
	n := len(a)
	k := bits.TrailingZeros(uint(n))
	if k < 10 {
		utils.BitReverse(a)

		return
	}
	const (
		q = 4
		B = 1 << q
	)
	rev4 := [B]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
	m := k - 2*q
	numMid := 1 << m
	topShift := uint(m + q)
	midShift := uint(64 - m)

	runMid := func(start, end int) {
		var buf1, buf2 [B * B]fr.Element
		for b := start; b < end; b++ {
			bRev := int(bits.Reverse64(uint64(b)) >> midShift) //nolint:gosec // b >= 0, bRev < numMid
			if b > bRev {
				continue
			}
			bOff := b << q
			if b == bRev {
				for hi := range B {
					base := (hi << topShift) | bOff
					src := a[base : base+B]
					rHi := rev4[hi]
					for lo := range B {
						buf1[rev4[lo]*B+rHi] = src[lo]
					}
				}
				for hi := range B {
					base := (hi << topShift) | bOff
					copy(a[base:base+B], buf1[hi*B:(hi+1)*B])
				}

				continue
			}
			bRevOff := bRev << q
			for hi := range B {
				base1 := (hi << topShift) | bOff
				base2 := (hi << topShift) | bRevOff
				src1 := a[base1 : base1+B]
				src2 := a[base2 : base2+B]
				rHi := rev4[hi]
				for lo := range B {
					idx := rev4[lo]*B + rHi
					buf1[idx] = src1[lo]
					buf2[idx] = src2[lo]
				}
			}
			for hi := range B {
				base1 := (hi << topShift) | bOff
				base2 := (hi << topShift) | bRevOff
				copy(a[base2:base2+B], buf1[hi*B:(hi+1)*B])
				copy(a[base1:base1+B], buf2[hi*B:(hi+1)*B])
			}
		}
	}

	if serial {
		runMid(0, numMid)

		return
	}
	if w := par.Workers(); w <= 1 || numMid < 16 {
		runMid(0, numMid)

		return
	} else {
		par.Range(numMid, max(4, numMid/(4*w)), runMid)
	}
}

// eqTable fills dst (length 1<<len(pt)) with scale * eq(pt, ·), tiling into
// 2048-element (64 KB) L1D-resident subtrees when len(pt) >= 14 so each subtree
// expands completely inside L1D cache (both serially and in parallel).
func eqTable(dst []fr.Element, pt []fr.Element, scale fr.Element) {
	if len(pt) == 0 {
		dst[0] = scale

		return
	}
	if len(pt) >= 14 {
		const leafVars = 11 // 2048 elements = 64 KB (L1D-resident)
		topVars := len(pt) - leafVars
		nbSub := 1 << topVars
		var rootsBuf [256]fr.Element
		var roots []fr.Element
		if nbSub <= len(rootsBuf) {
			roots = rootsBuf[:nbSub]
		} else {
			roots = getPublicFrSlice(nbSub, false)
			defer putPublicFrSlice(roots)
		}
		roots[0] = scale
		frvec.Eq(roots, pt[:topVars])
		const chunk = 1 << leafVars
		remPt := pt[topVars:]
		if par.Workers() > 1 {
			par.Range(nbSub, 1, func(start, end int) {
				for k := start; k < end; k++ {
					sub := dst[k*chunk : (k+1)*chunk]
					sub[0] = roots[k]
					frvec.Eq(sub, remPt)
				}
			})
		} else {
			for k := range nbSub {
				sub := dst[k*chunk : (k+1)*chunk]
				sub[0] = roots[k]
				frvec.Eq(sub, remPt)
			}
		}

		return
	}
	dst[0] = scale
	frvec.Eq(dst, pt)
}

// addEqInto adds coef·eq(pt, ·) into dst, reusing eqBuf (len >= len(dst)/2).
// Fuses the final level of MultiLin.Eq directly into dst to avoid a memory pass.
func addEqInto(dst, eqBuf []fr.Element, pt []fr.Element, coef fr.Element) {
	if len(pt) == 0 {
		dst[0].Add(&dst[0], &coef)

		return
	}
	half := len(dst) / 2
	sub := eqBuf[:half]
	eqTable(sub, pt[:len(pt)-1], coef)
	last := &pt[len(pt)-1]
	if half < 2*4096 || par.Workers() <= 1 {
		frvec.AddEqLastLevel(dst, sub, last)
	} else {
		par.Range(half, 4096, func(start, end int) {
			frvec.AddEqLastLevel(dst[2*start:2*end], sub[start:end], last)
		})
	}
}

// addEqs adds Σ_i coefs[i]·eq(points[i], ·) to the table w. The eq tables
// are built in parallel, each worker summing its share into a table of its
// own; the partial sums are then added to w.
func addEqs(w polynomial.MultiLin, points [][]fr.Element, coefs []fr.Element) {
	workers := min(par.Workers(), len(points))
	if len(w) < 1<<10 || workers <= 1 {
		eqBuf := getPublicFrSlice(max(1, len(w)/2), false)
		defer putPublicFrSlice(eqBuf)
		for i, pt := range points {
			addEqInto(w, eqBuf, pt, coefs[i])
		}

		return
	}
	partial := make([]polynomial.MultiLin, workers)
	par.Range(workers, 1, func(start, end int) {
		eqBuf := getPublicFrSlice(max(1, len(w)/2), false)
		defer putPublicFrSlice(eqBuf)
		for k := start; k < end; k++ {
			acc := polynomial.MultiLin(getPublicFrSlice(len(w), true))
			for i := k; i < len(points); i += workers {
				addEqInto(acc, eqBuf, points[i], coefs[i])
			}
			partial[k] = acc
		}
	})
	par.Range(len(w), 4096, func(start, end int) {
		for _, acc := range partial {
			for j := start; j < end; j++ {
				w[j].Add(&w[j], &acc[j])
			}
		}
	})
	for _, acc := range partial {
		putPublicFrSlice(acc)
	}
}

// addPowEqsFFT adds Σ_j coefs[j]·eq(pow(ω^idx[j]), ·) into dst (length N = 2^numVars),
// where ω is the generator of the subgroup of order 2^logLq (logLq > numVars).
//
// Because <g, eq(pow(y), ·)> = g_univar(y) = <M(g), [1, y, …, y^(N-1)]>,
// Σ_j c_j·eq(pow(y_j), ·) = M^T(V) where V[e] = Σ_j c_j·(ω^idx[j])^e for 0 ≤ e < N.
// Splitting idx = R·q + rem (R = 2^(logLq-numVars)) expresses V as R size-N DIT FFTs
// combined by Horner's rule in ω^e, followed by M^T = A_{N/2}^T · … · A_1^T · BitRev.
func addPowEqsFFT(dst polynomial.MultiLin, numVars, logLq int, idx []int, coefs []fr.Element) {
	n := 1 << numVars
	logR := logLq - numVars
	r := 1 << logR
	buckets := getPublicFrSlice(r*n, true)
	defer putPublicFrSlice(buckets)

	var nonEmptyBuf [64]bool
	var nonEmpty []bool
	if r <= len(nonEmptyBuf) {
		nonEmpty = nonEmptyBuf[:r]
	} else {
		nonEmpty = make([]bool, r)
	}

	rMask := r - 1
	subDom := domain(n)
	tw := twiddlePrefix(logLq, n)
	subTwiddles, subErr := subDom.Twiddles()
	useDIF := subErr == nil && n >= 4 && tw != nil

	if useDIF {
		for j, ix := range idx {
			rem := ix & rMask
			q := ix >> logR
			pos := rem*n + q
			buckets[pos].Add(&buckets[pos], &coefs[j])
			nonEmpty[rem] = true
		}
		if r < 2 || par.Workers() <= 1 {
			for rem := range r {
				if nonEmpty[rem] {
					difFFTLazy(buckets[rem*n:(rem+1)*n], subTwiddles, 0)
				}
			}
		} else {
			par.Range(r, 1, func(start, end int) {
				for rem := start; rem < end; rem++ {
					if nonEmpty[rem] {
						difFFTLazy(buckets[rem*n:(rem+1)*n], subTwiddles, 0)
					}
				}
			})
		}
		// difFFTLazy outputs in bit-reversed order: buckets[rem*n+k] = B_rem[bitRev(k)],
		// which directly produces BitRev(V) in place without a separate BitReverse pass.
		v := buckets[:n]
		workers := par.Workers()
		if n < 2048 || workers <= 1 {
			for k := range n {
				z := &tw[bitRevIdx(k, numVars)]
				acc := buckets[(r-1)*n+k]
				for rem := r - 2; rem >= 0; rem-- {
					acc.Mul(&acc, z).Add(&acc, &buckets[rem*n+k])
				}
				v[k] = acc
			}
		} else {
			par.Range(n, 512, func(start, end int) {
				for k := start; k < end; k++ {
					z := &tw[bitRevIdx(k, numVars)]
					acc := buckets[(r-1)*n+k]
					for rem := r - 2; rem >= 0; rem-- {
						acc.Mul(&acc, z).Add(&acc, &buckets[rem*n+k])
					}
					v[k] = acc
				}
			})
		}
		applyMTransposeAndAdd(dst, v, n, workers)

		return
	}

	for j, ix := range idx {
		rem := ix & rMask
		q := ix >> logR
		pos := rem*n + bitRevIdx(q, numVars)
		buckets[pos].Add(&buckets[pos], &coefs[j])
		nonEmpty[rem] = true
	}

	if r < 2 || par.Workers() <= 1 {
		for rem := range r {
			if nonEmpty[rem] {
				subDom.FFT(buckets[rem*n:(rem+1)*n], fft.DIT, fft.WithNbTasks(1))
			}
		}
	} else {
		par.Range(r, 1, func(start, end int) {
			for rem := start; rem < end; rem++ {
				if nonEmpty[rem] {
					subDom.FFT(buckets[rem*n:(rem+1)*n], fft.DIT, fft.WithNbTasks(1))
				}
			}
		})
	}

	// Combine V[e] = Σ_{rem=0}^{R-1} (ω^e)^rem · B_rem[e] into v = buckets[:n].
	v := buckets[:n]
	workers := par.Workers()
	if tw != nil {
		if n < 2048 || workers <= 1 {
			for e := range n {
				z := &tw[e]
				acc := buckets[(r-1)*n+e]
				for rem := r - 2; rem >= 0; rem-- {
					acc.Mul(&acc, z).Add(&acc, &buckets[rem*n+e])
				}
				v[e] = acc
			}
		} else {
			par.Range(n, 512, func(start, end int) {
				for e := start; e < end; e++ {
					z := &tw[e]
					acc := buckets[(r-1)*n+e]
					for rem := r - 2; rem >= 0; rem-- {
						acc.Mul(&acc, z).Add(&acc, &buckets[rem*n+e])
					}
					v[e] = acc
				}
			})
		}
	} else {
		w := generator(logLq)
		var z fr.Element
		z.SetOne()
		for e := range n {
			acc := buckets[(r-1)*n+e]
			for rem := r - 2; rem >= 0; rem-- {
				acc.Mul(&acc, &z).Add(&acc, &buckets[rem*n+e])
			}
			v[e] = acc
			z.Mul(&z, &w)
		}
	}

	// Apply M^T = A_{N/2}^T · … · A_1^T · BitRev.
	if n > 1 {
		bitReversePar(v)
	}
	applyMTransposeAndAdd(dst, v, n, workers)
}

// applyMTransposeAndAdd applies A_{n/2}^T · … · A_1^T to v in place and adds v
// into dst. Bottom passes (half <= 1024, block size <= 2048, L1D-resident) are
// fused per block; top passes and dst += v are parallelized when n >= 2048.
func applyMTransposeAndAdd(dst, v []fr.Element, n, workers int) {
	maxBottom := min(1024, n/2)
	if maxBottom >= 1 {
		blkSize := 2 * maxBottom
		nbBlocks := n / blkSize
		runBottom := func(first, last int) {
			for b := first; b < last; b++ {
				sub := v[b*blkSize : (b+1)*blkSize]
				for half := 1; half <= maxBottom; half *= 2 {
					if half >= 8 {
						for start := 0; start < blkSize; start += 2 * half {
							subVecInPlace(sub[start:start+half], sub[start+half:start+2*half])
						}
					} else {
						for start := 0; start < blkSize; start += 2 * half {
							for i := start; i < start+half; i++ {
								sub[i].Sub(&sub[i], &sub[i+half])
							}
						}
					}
				}
			}
		}
		if n < 2048 || nbBlocks < 2 || workers <= 1 {
			runBottom(0, nbBlocks)
		} else {
			par.Range(nbBlocks, 1, runBottom)
		}
	}
	for half := 2048; half < n; half *= 2 {
		h := half
		nbBlocks := n / (2 * h)
		if workers > 1 && n >= 2048 {
			if nbBlocks < 2*workers {
				par.Range(nbBlocks*h, 1024, func(start, end int) {
					for cur := start; cur < end; {
						blk := cur / h
						off := cur % h
						take := min(end-cur, h-off)
						base := blk * 2 * h
						subVecInPlace(v[base+off:base+off+take], v[base+h+off:base+h+off+take])
						cur += take
					}
				})

				continue
			}
			par.Range(nbBlocks, 1, func(first, last int) {
				for blk := first; blk < last; blk++ {
					start := blk * 2 * h
					subVecInPlace(v[start:start+h], v[start+h:start+2*h])
				}
			})

			continue
		}
		for blk := range nbBlocks {
			start := blk * 2 * h
			subVecInPlace(v[start:start+h], v[start+h:start+2*h])
		}
	}
	if n < 2048 || workers <= 1 {
		for i := range n {
			dst[i].Add(&dst[i], &v[i])
		}
	} else {
		par.Range(n, 1024, func(start, end int) {
			for i := start; i < end; i++ {
				dst[i].Add(&dst[i], &v[i])
			}
		})
	}
}
