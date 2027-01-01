//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"golang.org/x/sys/cpu"
)

// hasAMD64ADX reports whether the CPU supports ADX (ADCX/ADOX) and BMI2 (MULX)
// for dual-carry-chain 256-bit Montgomery butterflies in fft_amd64.s.
var hasAMD64ADX = cpu.X86.HasADX && cpu.X86.HasBMI2

// hasAVX512IFMA reports whether the CPU supports AVX-512F + AVX-512IFMA + AVX-512VL + AVX-512VBMI2
// for 8-way radix-2^52 BN254 FFT kernels in fft_ifma_amd64.s.
var hasAVX512IFMA = cpu.X86.HasAVX512F && cpu.X86.HasAVX512IFMA && cpu.X86.HasAVX512VL && cpu.X86.HasAVX512VBMI2

// hasRadix4Range reports whether difStageRadix4LazyRange is supported natively.
var hasRadix4Range = hasAMD64ADX

// BN254 scalar field modulus q and 2*q, referenced by fft_amd64.s.
var (
	//lint:ignore U1000 referenced from fft_amd64.s
	frModulus = fr.Element{
		0x43e1f593f0000001,
		0x2833e84879b97091,
		0xb85045b68181585d,
		0x30644e72e131a029,
	}
	//lint:ignore U1000 referenced from fft_amd64.s
	frModulus2 = fr.Element{
		0x87c3eb27e0000002,
		0x5067d090f372e122,
		0x70a08b6d0302b0ba,
		0x60c89ce5c2634053,
	}
)

//go:noescape
func mulVecLazyAsm(dst, src, tw *fr.Element, n int)

//go:noescape
func mulVecLazyIFMAAsm(dst, src, tw *fr.Element, n int)

//go:noescape
func mulVecLazyTw52IFMAAsm(dst, src *fr.Element, tw52 *uint64, n int)

//go:noescape
func fromMontLazyAsm(a *fr.Element, n int)

//go:noescape
func fromMontLazyIFMAAsm(a *fr.Element, n int)

//go:noescape
func difStageRadix4LazyRangeAsm(a, tw0, tw1 *fr.Element, strideBytes, start, count int)

//go:noescape
func difStageRadix4LazyRangeIFMAAsm(a, tw0, tw1 *fr.Element, strideBytes, start, count int)

//go:noescape
func difStageRadix4LazyBlocksAsm(a, tw0, tw1 *fr.Element, strideBytes, q, numBlocks int)

//go:noescape
func difStageRadix4LazyBlocksIFMAAsm(a, tw0, tw1 *fr.Element, strideBytes, q, numBlocks int)

//go:noescape
func difStageRadix4LazyBlocksQ4IFMAAsm(a, tw0, tw1 *fr.Element, numBlocks int)

//go:noescape
func difStage4LazyAsm(a, tw *fr.Element, n int)

//go:noescape
func difLastTwoStagesReduceAsm(a, w4 *fr.Element, n int)

//go:noescape
func difLastTwoStagesReduceIFMAAsm(a, w4 *fr.Element, n int)

//go:noescape
func subVecInPlaceAsm(dst, src *fr.Element, n int)

//go:noescape
func addScaledVecAsm(dst, src, scalar *fr.Element, n int)

//go:noescape
func addScaledVecIFMAAsm(dst, src, scalar *fr.Element, n int)

//go:noescape
func addScaledVec2Asm(dst, s0, c0, s1, c1 *fr.Element, n int)

//go:noescape
func addScaledVec2IFMAAsm(dst, s0, c0, s1, c1 *fr.Element, n int)

//go:noescape
func subBottom3StagesAsm(a *fr.Element, n int)

//go:noescape
func aosToSOA52Asm(dst *uint64, src *fr.Element, n int)

//go:noescape
func aosToSOA52Scaled16Asm(dst *uint64, src *fr.Element, n int)

//go:noescape
func difStageRadix4LazyRangeTw52IFMAAsm(a *fr.Element, tw0_52, tw1_52 *uint64, strideBytes, start, count int)

//go:noescape
func difStageRadix4SOAIFMAAsm(soa, tw0_52, tw1_52 *uint64, strideBytes52, q, numBlocks int)

//go:noescape
func difStageRadix4Q4SOAIFMAAsm(soa *uint64, tw0, tw1 *fr.Element, numBlocks int)

//go:noescape
func difStage4SOAIFMAAsm(soa *uint64, tw *fr.Element, n int)

//go:noescape
func difLastTwoStagesReduceFromSOAIFMAAsm(a *fr.Element, soa *uint64, w4 *fr.Element, n int)

const maxTw52LogDomain = 21

type tw52Entry struct {
	once sync.Once
	src0 *fr.Element
	tw   [][]uint64
}

var tw52Cache [maxTw52LogDomain + 1]tw52Entry

// getTwiddles52 returns pre-converted 16*twiddle AoSoA-8 tables for twiddles
// from domain(1<<len(twiddles)).Twiddles(), or nil if unsupported/unmatched.
func getTwiddles52(twiddles [][]fr.Element) [][]uint64 {
	logN := len(twiddles)
	if !hasAVX512IFMA || logN < 4 || logN > maxTw52LogDomain || len(twiddles[0]) == 0 {
		return nil
	}
	e := &tw52Cache[logN]
	e.once.Do(func() {
		out := make([][]uint64, logN)
		for s := range logN {
			l := len(twiddles[s]) &^ 7
			if l >= 8 {
				buf := make([]uint64, 5*l)
				aosToSOA52Scaled16Asm(&buf[0], &twiddles[s][0], l)
				out[s] = buf
			}
		}
		e.src0 = &twiddles[0][0]
		e.tw = out
	})
	if e.src0 != &twiddles[0][0] {
		return nil
	}

	return e.tw
}

func buildTwiddlePrefix52(tw []fr.Element) []uint64 {
	if !hasAVX512IFMA || len(tw) < 8 || (len(tw)&7) != 0 {
		return nil
	}
	buf := make([]uint64, len(tw)*5)
	aosToSOA52Scaled16Asm(&buf[0], &tw[0], len(tw))

	return buf
}

func mulVecLazyTw52(dst, src, tw []fr.Element, tw52 []uint64) {
	n := len(dst)
	if n > 0 && hasAVX512IFMA && len(tw52) >= 5*(n&^7) && n >= 8 {
		_ = src[n-1]
		n8 := n &^ 7
		mulVecLazyTw52IFMAAsm(&dst[0], &src[0], &tw52[0], n8)
		if n > n8 {
			mulVecLazyAsm(&dst[n8], &src[n8], &tw[n8], n-n8)
		}

		return
	}
	mulVecLazy(dst, src, tw)
}

func mulVecLazy(dst, src, tw []fr.Element) {
	if !hasAMD64ADX {
		mulVecLazyGeneric(dst, src, tw)

		return
	}
	n := len(dst)
	if n > 0 {
		_ = src[n-1]
		_ = tw[n-1]
		if hasAVX512IFMA && n >= 8 {
			n8 := n &^ 7
			mulVecLazyIFMAAsm(&dst[0], &src[0], &tw[0], n8)
			if n > n8 {
				mulVecLazyAsm(&dst[n8], &src[n8], &tw[n8], n-n8)
			}

			return
		}
		mulVecLazyAsm(&dst[0], &src[0], &tw[0], n)
	}
}

func fromMontLazy(a []fr.Element) {
	if !hasAMD64ADX {
		fromMontLazyGeneric(a)

		return
	}
	n := len(a)
	if n > 0 {
		if hasAVX512IFMA && n >= 8 {
			n8 := n &^ 7
			fromMontLazyIFMAAsm(&a[0], n8)
			if n > n8 {
				fromMontLazyAsm(&a[n8], n-n8)
			}

			return
		}
		fromMontLazyAsm(&a[0], n)
	}
}

func difStageRadix4LazyRange(a, tw0, tw1 []fr.Element, start, count int) {
	if count <= 0 || !hasAMD64ADX {
		return
	}
	q := len(a) >> 2
	if start < 0 || start+count > q {
		panic("whir: difStageRadix4LazyRange out of bounds")
	}
	_ = tw0[q+start+count-1]
	_ = tw1[start+count-1]
	if hasAVX512IFMA && count >= 8 {
		c8 := count &^ 7
		difStageRadix4LazyRangeIFMAAsm(&a[0], &tw0[0], &tw1[0], q<<5, start, c8)
		if count > c8 {
			difStageRadix4LazyRangeAsm(&a[0], &tw0[0], &tw1[0], q<<5, start+c8, count-c8)
		}

		return
	}
	difStageRadix4LazyRangeAsm(&a[0], &tw0[0], &tw1[0], q<<5, start, count)
}

func difStageRadix4LazyRangeStage(a []fr.Element, twiddles [][]fr.Element, stage, start, count int) {
	if count <= 0 || !hasAMD64ADX {
		return
	}
	if hasAVX512IFMA && count >= 8 {
		if tw52 := getTwiddles52(twiddles); tw52 != nil {
			q := len(a) >> 2
			if start < 0 || start+count > q {
				panic("whir: difStageRadix4LazyRangeStage out of bounds")
			}
			_ = twiddles[stage][q+start+count-1]
			_ = twiddles[stage+1][start+count-1]
			// Align start to an 8-element AoSoA-8 tw52 group boundary.
			if rem := (-start) & 7; rem > 0 {
				prefix := min(rem, count)
				difStageRadix4LazyRangeAsm(&a[0], &twiddles[stage][0], &twiddles[stage+1][0], q<<5, start, prefix)
				start += prefix
				count -= prefix
			}
			c8 := count &^ 7
			if c8 > 0 {
				difStageRadix4LazyRangeTw52IFMAAsm(&a[0], &tw52[stage][0], &tw52[stage+1][0], q<<5, start, c8)
			}
			if count > c8 {
				difStageRadix4LazyRangeAsm(&a[0], &twiddles[stage][0], &twiddles[stage+1][0], q<<5, start+c8, count-c8)
			}

			return
		}
	}
	difStageRadix4LazyRange(a, twiddles[stage], twiddles[stage+1], start, count)
}

const soaMaxElems = 4096

type fftScratch struct {
	soa     [5 * soaMaxElems]uint64
	maxUsed int
}

var soa4096Pool = sync.Pool{
	New: func() any {
		return new(fftScratch)
	},
}

func getFFTScratch() *fftScratch {
	if !hasAVX512IFMA {
		return nil
	}

	return soa4096Pool.Get().(*fftScratch)
}

func putFFTScratch(sc *fftScratch) {
	if sc == nil {
		return
	}
	if sc.maxUsed > 0 {
		clear(sc.soa[:5*sc.maxUsed])
		sc.maxUsed = 0
	}
	soa4096Pool.Put(sc)
}

func fftMinPeeledSubSize(_ int) int {
	return 4096
}

func difFFTLazy(a []fr.Element, twiddles [][]fr.Element, stage int) {
	difFFTLazyWithHash(a, twiddles, stage, nil, nil)
}

func difFFTLazyWithHash(a []fr.Element, twiddles [][]fr.Element, stage int, sc *fftScratch, onLeafBlock func(blockOff, blockLen int)) {
	if !hasAMD64ADX {
		difFFTLazyGeneric(a, twiddles, stage)
		if onLeafBlock != nil {
			onLeafBlock(0, len(a))
		}

		return
	}
	n := len(a)
	if n < 4 || n&(n-1) != 0 {
		panic("whir: difFFTLazy requires power-of-two length >= 4")
	}
	if hasAVX512IFMA && n >= 32 {
		if tw52 := getTwiddles52(twiddles); tw52 != nil {
			owned := false
			if sc == nil {
				sc = soa4096Pool.Get().(*fftScratch)
				owned = true
			}
			used := min(n, soaMaxElems)
			if used > sc.maxUsed {
				sc.maxUsed = used
			}
			difFFTLazySOARec(a, 0, twiddles, tw52, stage, &sc.soa, onLeafBlock)
			if owned {
				putFFTScratch(sc)
			}

			return
		}
	}
	difFFTLazyLegacy(a, twiddles, stage)
	if onLeafBlock != nil {
		onLeafBlock(0, len(a))
	}
}

func difFFTLazySOABase(a []fr.Element, soa []uint64, twiddles [][]fr.Element, tw52 [][]uint64, stage int) {
	n := len(a)
	s := stage
	blk := n
	for blk >= 16 {
		q := blk >> 2
		_ = twiddles[s][2*q-1]
		_ = twiddles[s+1][q-1]
		numBlocks := n / blk
		if q >= 8 {
			difStageRadix4SOAIFMAAsm(&soa[0], &tw52[s][0], &tw52[s+1][0], q*40, q, numBlocks)
		} else {
			// q == 4 (blk == 16); n >= 32 guarantees numBlocks >= 2 and even.
			difStageRadix4Q4SOAIFMAAsm(&soa[0], &twiddles[s][0], &twiddles[s+1][0], numBlocks)
		}
		blk >>= 2
		s += 2
	}
	if blk == 8 {
		_ = twiddles[s][3]
		difStage4SOAIFMAAsm(&soa[0], &twiddles[s][0], n)
		s++
	}
	_ = twiddles[s][1]
	difLastTwoStagesReduceFromSOAIFMAAsm(&a[0], &soa[0], &twiddles[s][1], n)
}

func difFFTLazySOARec(a []fr.Element, baseOff int, twiddles [][]fr.Element, tw52 [][]uint64, stage int, soa *[5 * soaMaxElems]uint64, onLeafBlock func(blockOff, blockLen int)) {
	n := len(a)
	if n > soaMaxElems {
		q := n >> 2
		_ = twiddles[stage][2*q-1]
		_ = twiddles[stage+1][q-1]
		difStageRadix4LazyRangeTw52IFMAAsm(&a[0], &tw52[stage][0], &tw52[stage+1][0], q<<5, 0, q)
		difFFTLazySOARec(a[0:q], baseOff, twiddles, tw52, stage+2, soa, onLeafBlock)
		difFFTLazySOARec(a[q:2*q], baseOff+q, twiddles, tw52, stage+2, soa, onLeafBlock)
		difFFTLazySOARec(a[2*q:3*q], baseOff+2*q, twiddles, tw52, stage+2, soa, onLeafBlock)
		difFFTLazySOARec(a[3*q:4*q], baseOff+3*q, twiddles, tw52, stage+2, soa, onLeafBlock)

		return
	}
	// n <= 4096 and n >= 32: convert AoS -> AoSoA-8 once into the 160 KiB
	// L2-resident SOA buffer, run top radix-4 stages down to blk <= 1024, then
	// finish each 1024-elem (40 KiB < 48 KiB L1D) sub-block depth-first.
	// Invoke onLeafBlock once for the entire n-element (<= 128 KiB) block while
	// it stays hot in private L2 so hashBitRevLeaves16AVX512 amortizes its
	// 18 KiB stack-frame initialization over 256 leaves instead of 16.
	aosToSOA52Asm(&soa[0], &a[0], n)
	s := stage
	blk := n
	for blk > 1024 {
		q := blk >> 2
		_ = twiddles[s][2*q-1]
		_ = twiddles[s+1][q-1]
		numBlocks := n / blk
		difStageRadix4SOAIFMAAsm(&soa[0], &tw52[s][0], &tw52[s+1][0], q*40, q, numBlocks)
		blk >>= 2
		s += 2
	}
	for bi := 0; bi < n; bi += blk {
		difFFTLazySOABase(a[bi:bi+blk], soa[bi*5:(bi+blk)*5], twiddles, tw52, s)
	}
	if onLeafBlock != nil {
		onLeafBlock(baseOff, n)
	}
}

func difFFTLazyLegacy(a []fr.Element, twiddles [][]fr.Element, stage int) {
	n := len(a)
	if n > 1024 {
		q := n >> 2
		_ = twiddles[stage][2*q-1]
		_ = twiddles[stage+1][q-1]
		if hasAVX512IFMA {
			difStageRadix4LazyRangeIFMAAsm(&a[0], &twiddles[stage][0], &twiddles[stage+1][0], q<<5, 0, q)
		} else {
			difStageRadix4LazyRangeAsm(&a[0], &twiddles[stage][0], &twiddles[stage+1][0], q<<5, 0, q)
		}
		difFFTLazyLegacy(a[0:q], twiddles, stage+2)
		difFFTLazyLegacy(a[q:2*q], twiddles, stage+2)
		difFFTLazyLegacy(a[2*q:3*q], twiddles, stage+2)
		difFFTLazyLegacy(a[3*q:4*q], twiddles, stage+2)

		return
	}
	s := stage
	blk := n
	for blk >= 16 {
		q := blk >> 2
		_ = twiddles[s][2*q-1]
		_ = twiddles[s+1][q-1]
		numBlocks := n / blk
		if hasAVX512IFMA && q >= 8 {
			difStageRadix4LazyBlocksIFMAAsm(&a[0], &twiddles[s][0], &twiddles[s+1][0], q<<5, q, numBlocks)
		} else if hasAVX512IFMA && q == 4 && numBlocks >= 2 {
			difStageRadix4LazyBlocksQ4IFMAAsm(&a[0], &twiddles[s][0], &twiddles[s+1][0], numBlocks)
		} else {
			difStageRadix4LazyBlocksAsm(&a[0], &twiddles[s][0], &twiddles[s+1][0], q<<5, q, numBlocks)
		}
		blk >>= 2
		s += 2
	}
	if blk == 8 {
		_ = twiddles[s][3]
		difStage4LazyAsm(&a[0], &twiddles[s][0], n)
		s++
	}
	_ = twiddles[s][1]
	if hasAVX512IFMA && n >= 32 {
		difLastTwoStagesReduceIFMAAsm(&a[0], &twiddles[s][1], n)
	} else {
		difLastTwoStagesReduceAsm(&a[0], &twiddles[s][1], n)
	}
}

//go:noescape
func subVec4InPlaceAsm(q0, q1, q2, q3 *fr.Element, n int)

//go:noescape
func subVec4InPlaceAVX512Asm(q0, q1, q2, q3 *fr.Element, n int)

//go:noescape
func copySub4Asm(c0, c1, c2, c3, t0, t1, t2, t3 *fr.Element, n int)

//go:noescape
func copySub4AVX512Asm(c0, c1, c2, c3, t0, t1, t2, t3 *fr.Element, n int)

func subVecInPlace(dst, src []fr.Element) {
	if len(dst) > 0 {
		_ = src[len(dst)-1]
		subVecInPlaceAsm(&dst[0], &src[0], len(dst))
	}
}

func subVec4InPlace(q0, q1, q2, q3 []fr.Element) {
	n := len(q0)
	if n > 0 {
		_ = q1[n-1]
		_ = q2[n-1]
		_ = q3[n-1]
		if hasAVX512IFMA && n >= 8 {
			n8 := n &^ 7
			subVec4InPlaceAVX512Asm(&q0[0], &q1[0], &q2[0], &q3[0], n8)
			if n > n8 {
				subVec4InPlaceAsm(&q0[n8], &q1[n8], &q2[n8], &q3[n8], n-n8)
			}

			return
		}
		subVec4InPlaceAsm(&q0[0], &q1[0], &q2[0], &q3[0], n)
	}
}

func copySub4(c0, c1, c2, c3, t0, t1, t2, t3 []fr.Element) {
	n := len(c0)
	if n > 0 {
		_ = c1[n-1]
		_ = c2[n-1]
		_ = c3[n-1]
		_ = t0[n-1]
		_ = t1[n-1]
		_ = t2[n-1]
		_ = t3[n-1]
		if hasAVX512IFMA && n >= 8 {
			n8 := n &^ 7
			copySub4AVX512Asm(&c0[0], &c1[0], &c2[0], &c3[0], &t0[0], &t1[0], &t2[0], &t3[0], n8)
			if n > n8 {
				copySub4Asm(&c0[n8], &c1[n8], &c2[n8], &c3[n8], &t0[n8], &t1[n8], &t2[n8], &t3[n8], n-n8)
			}

			return
		}
		copySub4Asm(&c0[0], &c1[0], &c2[0], &c3[0], &t0[0], &t1[0], &t2[0], &t3[0], n)
	}
}

func subBottom3Stages(a []fr.Element) {
	if len(a) >= 8 {
		subBottom3StagesAsm(&a[0], len(a)&^7)
	}
}

func addScaledVec(dst, src []fr.Element, scalar *fr.Element) {
	if !hasAMD64ADX {
		addScaledVecGeneric(dst, src, scalar)

		return
	}
	n := len(dst)
	if n == 0 {
		return
	}
	if len(src) < n {
		panic("whir: addScaledVec source slice too short")
	}
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		addScaledVecIFMAAsm(&dst[0], &src[0], scalar, n8)
		if n > n8 {
			addScaledVecAsm(&dst[n8], &src[n8], scalar, n-n8)
		}

		return
	}
	addScaledVecAsm(&dst[0], &src[0], scalar, n)
}

func addScaledVec2(dst, s0 []fr.Element, c0 *fr.Element, s1 []fr.Element, c1 *fr.Element) {
	if !hasAMD64ADX {
		addScaledVec2Generic(dst, s0, c0, s1, c1)

		return
	}
	n := len(dst)
	if n == 0 {
		return
	}
	if len(s0) < n || len(s1) < n {
		panic("whir: addScaledVec2 source slice too short")
	}
	if hasAVX512IFMA && n >= 8 {
		n8 := n &^ 7
		addScaledVec2IFMAAsm(&dst[0], &s0[0], c0, &s1[0], c1, n8)
		if n > n8 {
			addScaledVec2Asm(&dst[n8], &s0[n8], c0, &s1[n8], c1, n-n8)
		}

		return
	}
	addScaledVec2Asm(&dst[0], &s0[0], c0, &s1[0], c1, n)
}
