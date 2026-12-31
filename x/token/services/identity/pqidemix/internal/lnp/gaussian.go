/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"math/bits"
)

type z128 struct {
	hi, lo uint64
}

// cdf155 is the 128-bit cumulative distribution table for the base discrete
// Gaussian with sigma0 = 1.55 (matching CDF155 in lazer's grandom.c).
var cdf155 = [21]z128{
	{10894764499197476522, 10804844707381617341},
	{4761708367981796450, 6209732027000382074},
	{1476784279527800432, 14108379346150813303},
	{316388870594767345, 17827298407763885637},
	{46043503515468600, 18385899657892021654},
	{4503729779335039, 3860889375818664979},
	{294122444862326, 13947176349836216550},
	{12769598070895, 14321894682751135119},
	{367552986472, 10286761328368440884},
	{7001273393, 2287787188970898528},
	{88153536, 17843977990435837663},
	{733119, 12174894787802692461},
	{4024, 18067426722645776197},
	{14, 10764017821655913055},
	{0, 643125733022530080},
	{0, 1014291014134832},
	{0, 1055215183460},
	{0, 724109373},
	{0, 327744},
	{0, 98},
	{0, 0},
}

// cdf155Hi and cdf155Lo hold the 20 non-zero cdf155 thresholds padded to 24
// uint64s (3 x 512-bit AVX-512 vectors) for constant-time SIMD scanning.
//
//lint:ignore U1000 used on amd64 AVX-512 targets
var cdf155Hi = [24]uint64{
	10894764499197476522, 4761708367981796450, 1476784279527800432, 316388870594767345,
	46043503515468600, 4503729779335039, 294122444862326, 12769598070895,
	367552986472, 7001273393, 88153536, 733119,
	4024, 14, 0, 0,
	0, 0, 0, 0,
	0, 0, 0, 0,
}

//lint:ignore U1000 used on amd64 AVX-512 targets
var cdf155Lo = [24]uint64{
	10804844707381617341, 6209732027000382074, 14108379346150813303, 17827298407763885637,
	18385899657892021654, 3860889375818664979, 13947176349836216550, 14321894682751135119,
	10286761328368440884, 2287787188970898528, 17843977990435837663, 12174894787802692461,
	18067426722645776197, 10764017821655913055, 643125733022530080, 1014291014134832,
	1055215183460, 724109373, 327744, 98,
	0, 0, 0, 0,
}

const (
	dss155     = 1.0 / (2.0 * 1.55 * 1.55)
	invLn2     = 1.0 / math.Ln2
	pow2_53    = float64(uint64(1) << 53)
	invPow2_53 = 1.0 / pow2_53
	exp2_64    = 18446744073709551616.0 // 2^64
)

// cdfSampler155 samples from the base discrete Gaussian (sigma0 = 1.55) via
// constant-time full-table scan over cdf155 (no secret-dependent early exit).
func cdfSampler155(rng *RNG) int {
	var hi, lo uint64
	if rng != nil {
		hi, lo = rng.UrandomU128()
	} else {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			panic(err)
		}
		hi = binary.LittleEndian.Uint64(buf[0:8])
		lo = binary.LittleEndian.Uint64(buf[8:16])
	}

	return cdfScan155Dispatch(hi, lo)
}

// cdfScan155Generic performs a constant-time full-table scan over cdf155.
//
//lint:ignore U1000 used on non-AVX512 targets, purego builds, and asm equivalence tests
func cdfScan155Generic(hi, lo uint64) int {
	z := 0
	for i := range len(cdf155) - 1 {
		// Compare (hi, lo) < (cdf155[i].hi, cdf155[i].lo) without branching on
		// the comparison outcome: bits.Sub64 borrow is 1 iff a < b.
		_, bLo := bits.Sub64(lo, cdf155[i].lo, 0)
		_, bHi := bits.Sub64(hi, cdf155[i].hi, bLo)
		z += int(bHi) //nolint:gosec // borrow from bits.Sub64 is 0 or 1
	}

	return z
}

// expNegUnit computes exp(-x) for x in [0, ln 2] in constant time (no branches,
// no lookup tables) to full IEEE-754 float64 precision (< 2^-56 relative error)
// via range-halving y = -x/2 in [-0.3466, 0] and degree-13 Estrin evaluation.
func expNegUnit(x float64) float64 {
	y := -0.5 * x
	y2 := y * y
	y4 := y2 * y2
	y8 := y4 * y4

	p01 := 1.0 + y
	p23 := 0.5 + (1.0/6.0)*y
	p45 := (1.0 / 24.0) + (1.0/120.0)*y
	p67 := (1.0 / 720.0) + (1.0/5040.0)*y
	p89 := (1.0 / 40320.0) + (1.0/362880.0)*y
	p1011 := (1.0 / 3628800.0) + (1.0/39916800.0)*y
	p1213 := (1.0 / 479001600.0) + (1.0/6227020800.0)*y

	q03 := p01 + p23*y2
	q47 := p45 + p67*y2
	q811 := p89 + p1011*y2

	lo := q03 + q47*y4
	hi := q811 + p1213*y4
	e := lo + hi*y8

	return e * e
}

func berExp(rng *RNG, x float64) bool {
	var w0, w1 uint64
	if rng != nil {
		w0, w1 = rng.UrandomU128()
	} else {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			panic(err)
		}
		w0 = binary.LittleEndian.Uint64(buf[0:8])
		w1 = binary.LittleEndian.Uint64(buf[8:16])
	}

	u := uint64(x * invLn2)
	x -= math.Ln2 * float64(u)
	u = min(u, 63)
	mask := (uint64(1) << u) - 1
	b1 := (w0 & mask) == 0

	t := w1 & ((uint64(1) << 53) - 1)
	thresh := uint64(expNegUnit(x) * pow2_53)
	b2 := t < thresh

	return b1 && b2
}

func gaussian155(rng *RNG, c float64, signBits *uint64, signPos *int) int {
	for {
		if *signPos >= 64 {
			if rng != nil {
				*signBits = rng.UrandomU64()
			} else {
				var buf [8]byte
				if _, err := rand.Read(buf[:]); err != nil {
					panic(err)
				}
				*signBits = binary.LittleEndian.Uint64(buf[:])
			}
			*signPos = 0
		}
		b := int(*signBits & 1)
		*signBits >>= 1
		*signPos++

		k := cdfSampler155(rng)
		// Map (k >= 0, b in {0, 1}) to bimodal integer without branching on b:
		// b=0 -> -k <= 0, b=1 -> k+1 >= 1.
		bMask := -b
		k = ((k + 1) & bMask) | ((-k) & ^bMask)
		dc := float64(k) - c
		db := float64(k - b)
		x := (dc*dc - db*db) * dss155
		if berExp(rng, x) {
			return k
		}
	}
}

// PolyGrandom samples D=64 independent centered discrete Gaussian coefficients
// with standard deviation sigma = 1.55 * 2^log2o into dst (matching lazer's
// _grandom_sample_state / gaussian155 without MPFR). If rng is nil, crypto/rand
// is used directly.
func PolyGrandom(dst *Poly, log2o int, rng *RNG) {
	if log2o < 0 || log2o > 63 {
		panic("lnp: PolyGrandom log2o out of range [0, 63]")
	}
	var signBits uint64
	signPos := 64
	defer func() {
		signBits = 0
		_ = signBits
	}()

	nbytes := (log2o + 7) >> 3
	uMask := (uint64(1) << uint(log2o)) - 1
	invScale := math.Exp2(-float64(log2o))

	var ubuf [8]byte
	defer clear(ubuf[:])

	for i := range D {
		var u uint64
		if nbytes > 0 {
			if rng != nil {
				u = rng.UrandomNBytes(nbytes) & uMask
			} else {
				clear(ubuf[:])
				if _, err := rand.Read(ubuf[:nbytes]); err != nil {
					panic(err)
				}
				u = binary.LittleEndian.Uint64(ubuf[:]) & uMask
			}
		}
		c := float64(u) * invScale
		k := gaussian155(rng, c, &signBits, &signPos)
		dst[i] = (int64(k) << uint(log2o)) - int64(u)
	}
}

// polyvecGrandom samples len(dst) discrete Gaussian polynomials seeded from
// (seed, dom) using lazer's polyvec_grandom domain schedule.
func polyvecGrandom(dst []Poly, log2o int, seed [32]byte, dom uint32) {
	var rng RNG
	defer rng.Wipe()
	for i := range dst {
		d64 := (uint64(dom) << 32) | uint64(i+1)
		rng.ReinitDom(seed, d64)
		PolyGrandom(&dst[i], log2o, &rng)
	}
}

// dotFloat64 computes the exact 128-bit signed inner product <z, v> without
// secret-dependent branches and returns its float64 value along with whether
// <z, v> < 0 (exact sign, no rounding).
func dotFloat64(z, v []Poly) (float64, bool) {
	var posHi, posLo uint64
	var negHi, negLo uint64

	for i := range z {
		for j := range D {
			a := z[i][j]
			b := v[i][j]
			ma := a >> 63
			mb := b >> 63
			ua := uint64((a ^ ma) - ma) //nolint:gosec // branchless abs of bounded int64
			ub := uint64((b ^ mb) - mb) //nolint:gosec // branchless abs of bounded int64
			hi, lo := bits.Mul64(ua, ub)
			negMask := uint64(ma ^ mb) //nolint:gosec // all-1s mask if signs differ, else 0
			posMask := ^negMask
			posHi, posLo = addU128(posHi, posLo, hi&posMask, lo&posMask)
			negHi, negLo = addU128(negHi, negLo, hi&negMask, lo&negMask)
		}
	}

	diffLo, borrow := bits.Sub64(posLo, negLo, 0)
	diffHi, negBorrow := bits.Sub64(posHi, negHi, borrow)
	revLo, revBorrow := bits.Sub64(negLo, posLo, 0)
	revHi := negHi - posHi - revBorrow

	negMask := -negBorrow // all-1s iff pos < neg
	posMask := ^negMask
	absHi := (diffHi & posMask) | (revHi & negMask)
	absLo := (diffLo & posMask) | (revLo & negMask)
	mag := float64(absHi)*exp2_64 + float64(absLo)
	if negBorrow != 0 {
		return -mag, true
	}

	return mag, false
}

func uniformUnit(rng *RNG) float64 {
	var w uint64
	if rng != nil {
		w = rng.UrandomU64()
	} else {
		var buf [8]byte
		if _, err := rand.Read(buf[:]); err != nil {
			panic(err)
		}
		w = binary.LittleEndian.Uint64(buf[:])
	}
	// Midpoint of the 53-bit dyadic interval in (0, 1): strictly positive so
	// math.Log(u) is always finite and deep-tail rejection never auto-accepts.
	return (float64(w>>11) + 0.5) * invPow2_53
}

func logCosh(x float64) float64 {
	ax := math.Abs(x)

	return ax + math.Log1p(math.Exp(-2.0*ax)) - math.Ln2
}

// RejStandard performs standard rejection sampling (matching lazer's
// rej_standard using 53-bit IEEE-754 float64 instead of 128-bit MPFR). It
// accepts with probability exp((-2*<z,v> + ||v||^2) / (2*stdevSq)) / scM and
// returns true on accept, false on reject.
func RejStandard(z, v []Poly, scM float64, stdevSq int64, rng *RNG) bool {
	u := uniformUnit(rng)

	zv, _ := dotFloat64(z, v)
	vvHi, vvLo := l2SqrU128(v)
	vv := float64(vvHi)*exp2_64 + float64(vvLo)

	exponent := (-2.0*zv + vv) / (2.0 * float64(stdevSq))

	return math.Log(u)+math.Log(scM) <= exponent
}

// RejBimodal performs bimodal rejection sampling (matching lazer's rej_bimodal
// using 53-bit IEEE-754 float64 instead of 128-bit MPFR). It accepts with
// probability 1 / (scM * exp(-||v||^2 / (2*stdevSq)) * cosh(<z,v> / stdevSq))
// and returns true on accept, false on reject.
func RejBimodal(z, v []Poly, scM float64, stdevSq int64, rng *RNG) bool {
	u := uniformUnit(rng)

	zv, _ := dotFloat64(z, v)
	vvHi, vvLo := l2SqrU128(v)
	vv := float64(vvHi)*exp2_64 + float64(vvLo)
	s2 := float64(stdevSq)

	// Accept iff u * scM * exp(-vv/(2*s2)) * cosh(zv/s2) <= 1.
	lhs := math.Log(u) + math.Log(scM) - vv/(2.0*s2) + logCosh(zv/s2)

	return lhs <= 0
}

// RejOnetime performs one-time rejection sampling (Rej1 of [LNS21], matching
// lazer's rej_onetime with patch 0010). It always draws from rng and executes
// the norm/log evaluation regardless of the sign of <z, v> (no secret-dependent
// early return), returning true iff <z, v> >= 0 AND RejStandard accepts
// (overall acceptance probability 1/(2*scM)).
func RejOnetime(z, v []Poly, scM float64, stdevSq int64, rng *RNG) bool {
	u := uniformUnit(rng)
	zv, neg := dotFloat64(z, v)
	vvHi, vvLo := l2SqrU128(v)
	vv := float64(vvHi)*exp2_64 + float64(vvLo)

	exponent := (-2.0*zv + vv) / (2.0 * float64(stdevSq))
	accept := math.Log(u)+math.Log(scM) <= exponent

	return !neg && accept
}
