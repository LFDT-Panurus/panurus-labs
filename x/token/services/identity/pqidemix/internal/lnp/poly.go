/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"encoding/binary"
	"math"
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// PolyRedP reduces each coefficient of src mod m into [0, m) and writes to dst.
func PolyRedP(dst, src *Poly, m int64) {
	for i := range D {
		dst[i] = int64(modPos(src[i], m)) //nolint:gosec // bounded modular residue < 2^50
	}
}

// PolyRedC reduces each coefficient of src mod m into [-(m-1)/2, (m-1)/2] for
// odd m > 0 and writes to dst.
func PolyRedC(dst, src *Poly, m int64) {
	for i := range D {
		dst[i] = redC(src[i], m)
	}
}

// PolyAuto computes the cyclotomic automorphism sigma_{-1}(src) in
// Z[X]/(X^64+1) and writes to dst. Safe when dst == src.
func PolyAuto(dst, src *Poly) {
	dst[0] = src[0]
	dst[D/2] = -src[D/2]
	for i := 1; i < D/2; i++ {
		a := src[i]
		b := src[D-i]
		dst[i] = -b
		dst[D-i] = -a
	}
}

// urandomI64 samples len(dst) uniform integers in [0, mod) using rejection
// sampling with log2mod bits per sample (matching lazer's _urandom_i64).
func urandomI64(dst []int64, mod int64, log2mod int, seed [32]byte, dom uint64) {
	var rng RNG
	rng.Init(seed, dom)
	defer rng.Wipe()

	nelems := len(dst)
	k := 0
	var stackBuf [2048]byte
	maxUsed := 0
	defer func() {
		clear(stackBuf[:maxUsed])
	}()
	mask := (uint64(1) << uint(log2mod)) - 1
	modU := uint64(mod)     //nolint:gosec // mod > 0
	fast64 := log2mod <= 57 // bitOff <= 7 => bitOff + log2mod <= 64

	for k < nelems {
		l := nelems - k
		outlen := (log2mod*l + 7) >> 3
		var raw []byte
		if outlen+8 <= len(stackBuf) {
			raw = stackBuf[:outlen+8]
			if outlen+8 > maxUsed {
				maxUsed = outlen + 8
			}
		} else {
			raw = make([]byte, outlen+8)
		}
		rng.Urandom(raw[:outlen])

		byteOff := 0
		bitOff := uint(0)
		if fast64 {
			for range l {
				w := binary.LittleEndian.Uint64(raw[byteOff:])
				tmp := (w >> bitOff) & mask
				bitOff += uint(log2mod)
				byteOff += int(bitOff >> 3)
				bitOff &= 7
				if tmp < modU {
					dst[k] = int64(tmp) //nolint:gosec // tmp < uint64(mod) <= MaxInt64
					k++
				}
			}
		} else {
			for range l {
				var tmp uint64
				rem := uint(log2mod)
				var shift uint
				for rem > 0 {
					avail := 8 - bitOff
					take := min(rem, avail)
					chunk := (uint64(raw[byteOff]) >> bitOff) & ((uint64(1) << take) - 1)
					tmp |= chunk << shift
					shift += take
					rem -= take
					bitOff += take
					if bitOff == 8 {
						bitOff = 0
						byteOff++
					}
				}
				if tmp < modU {
					dst[k] = int64(tmp)
					k++
				}
			}
		}
	}
}

// PolyUrandom samples a polynomial with uniform coefficients in [0, mod)
// (matching lazer's _poly_urandom).
func PolyUrandom(dst *Poly, mod int64, log2mod int, seed [32]byte, dom uint64) {
	urandomI64(dst[:], mod, log2mod, seed, dom)
}

// PolyUrandomBnd samples a polynomial with uniform coefficients in [lo, hi]
// (matching lazer's _poly_urandom_bnd).
func PolyUrandomBnd(dst *Poly, lo, hi int64, seed [32]byte, dom uint64) {
	var one [1]Poly
	PolyvecUrandomBnd(one[:], lo, hi, seed, dom)
	*dst = one[0]
	clear(one[:])
}

// PolyvecUrandomBnd samples len(dst) polynomials with uniform coefficients in
// [lo, hi] using domains domStart..domStart+len(dst)-1, expanding the AES-256
// key schedule only once across all polynomials.
func PolyvecUrandomBnd(dst []Poly, lo, hi int64, seed [32]byte, domStart uint64) {
	if len(dst) == 0 {
		return
	}
	span := uint64(hi - lo) //nolint:gosec // bounded modular residue < 2^50
	if span == 0 {
		for k := range dst {
			for i := range D {
				dst[k][i] = lo
			}
		}

		return
	}

	mask := ^uint64(0)
	nbits := 64
	for (mask>>1)&span == span {
		mask >>= 1
		nbits--
	}
	nbytes := (nbits + 7) >> 3

	var rng RNG
	defer rng.Wipe()

	for k := range dst {
		rng.ReinitDom(seed, domStart+uint64(k))
		for i := range D {
			for {
				val := rng.UrandomNBytes(nbytes) & mask
				if val <= span {
					dst[k][i] = lo + int64(val) //nolint:gosec // bounded modular residue < 2^50

					break
				}
			}
		}
	}
}

// PolyUrandomAutostable samples an automorphism-invariant challenge polynomial
// with coefficients in [-bnd, bnd] such that PolyAuto(dst) == dst
// (matching lazer's _poly_urandom_autostable).
func PolyUrandomAutostable(dst *Poly, bnd int64, log2 int, seed [32]byte, dom uint64) {
	var chal [D / 2]int64
	mod := 2*bnd + 1
	urandomI64(chal[:], mod, log2, seed, dom)

	for i := range D / 2 {
		c := chal[i] - bnd
		dst[i] = c
	}
	dst[D/2] = 0
	for i := D/2 + 1; i < D; i++ {
		dst[i] = -dst[D-i]
	}
}

// PolyL2Sqr returns the squared Euclidean norm sum_i a[i]^2 of a.
// Saturates at math.MaxUint64 on overflow.
func PolyL2Sqr(a *Poly) uint64 {
	var sumHi, sumLo uint64
	for i := range D {
		v := a[i]
		var u uint64
		if v < 0 {
			u = uint64(-v)
		} else {
			u = uint64(v)
		}
		hi, lo := bits.Mul64(u, u)
		var carry uint64
		sumLo, carry = bits.Add64(sumLo, lo, 0)
		var carry2 uint64
		sumHi, carry2 = bits.Add64(sumHi, hi, carry)
		if carry2 != 0 || sumHi != 0 {
			return math.MaxUint64
		}
	}

	return sumLo
}

// PolyLInf returns the infinity norm max_i |a[i]| of a, saturating at
// math.MaxInt64 if any coefficient equals math.MinInt64.
func PolyLInf(a *Poly) int64 {
	var maxVal int64
	for i := range D {
		v := a[i]
		if v == math.MinInt64 {
			return math.MaxInt64
		}
		if v < 0 {
			v = -v
		}
		if v > maxVal {
			maxVal = v
		}
	}

	return maxVal
}

// DCompressDecompose decomposes r into high bits r1 and centered low bits r0
// using the P2 compression parameters (matching lazer's dcompress_decompose).
func DCompressDecompose(r1, r0, r *Poly) {
	for i := range D {
		v := int64(modPos(r[i], Q)) //nolint:gosec // bounded modular residue < 2^50
		rem := v % Gamma
		if rem > GammaBy2 {
			rem -= Gamma
		}
		diff := v - rem
		if diff == QMinus1 {
			r1[i] = 0
			r0[i] = rem - 1
		} else {
			r1[i] = diff / Gamma
			r0[i] = rem
		}
	}
}

// DCompressPower2Round computes high bits by rounding modulo 2^DCompD
// (matching lazer's dcompress_power2round).
func DCompressPower2Round(dst, r *Poly) {
	const mask = Pow2D - 1
	for i := range D {
		v := int64(modPos(r[i], Q)) //nolint:gosec // bounded modular residue < 2^50
		r0 := v & mask
		if r0 > Pow2DBy2 {
			r0 -= Pow2D
		}
		dst[i] = (v - r0) >> DCompD
	}
}

// DCompressUseGhint applies hint y to the decomposition of r mod M into [0, M)
// (matching lazer's dcompress_use_ghint).
func DCompressUseGhint(dst, y, r *Poly) {
	var r0 Poly
	DCompressDecompose(dst, &r0, r)
	for i := range D {
		dst[i] = int64(modPos(dst[i]+y[i], M)) //nolint:gosec // bounded modular residue < 2^50
	}
}

func redc16(x int64) int64 {
	if x > 8 {
		return x - 16
	}
	if x < -7 {
		return x + 16
	}

	return x
}

// EncAttrs encodes len(dst) 32-byte attributes from attrs into polynomials
// with 64 base-16 centered coefficients in [-7, 8] (matching cbdc_encattrs).
func EncAttrs(dst []Poly, attrs []byte) {
	for i := range dst {
		base := i * AttrLen
		for j := range AttrLen {
			b := int64(attrs[base+j])
			dst[i][2*j] = redc16(b / 16)
			dst[i][2*j+1] = redc16(b % 16)
		}
	}
}

// DecVecModP decodes a vector of polynomials over R_p (p = 12289) from in
// into dst (centered mod ModP) and returns the number of bytes consumed
// (matching cbdc_dec_vec).
func DecVecModP(dst []Poly, in []byte) (int, error) {
	if len(in) == 0 {
		return 0, errors.New("empty input buffer")
	}
	dec := NewDecoder(in)
	for i := range dst {
		if err := dec.Urandom3(dst[i][:], ModP, LogModP); err != nil {
			return 0, errors.Wrapf(err, "decoding polynomial %d mod %d", i, ModP)
		}
	}
	if err := dec.End(); err != nil {
		return 0, errors.Wrap(err, "decoding vector end padding")
	}
	off := dec.Offset()
	if off%8 != 0 || off>>3 > len(in) {
		return 0, errors.Errorf("invalid decoded bit offset %d", off)
	}
	for i := range dst {
		PolyRedC(&dst[i], &dst[i], ModP)
	}

	return off >> 3, nil
}

// PolyMulModP computes dst = a * b in R_p = Z_12289[X]/(X^64+1) with centered
// coefficients in [-(ModP-1)/2, (ModP-1)/2]. Safe when dst aliases a or b.
func PolyMulModP(dst, a, b *Poly) {
	var t [2 * D]int64
	for i := range D {
		ai := a[i]
		if ai == 0 {
			continue
		}
		for j := range D {
			t[i+j] += ai * b[j]
		}
	}
	for i := range D {
		dst[i] = redC(t[i]-t[D+i], ModP)
	}
}

// polyLRot1 computes X * a mod (X^64+1), matching intvec_lrot(r, a, 1).
func polyLRot1(a *Poly) Poly {
	var r Poly
	r[0] = -a[D-1]
	copy(r[1:], a[:D-1])

	return r
}

// FalconDecodePK decodes an 897-byte Falcon-512 public key into the 8x8
// negacyclic block matrix B2 over R_p = Z_12289[X]/(X^64+1) with centered
// coefficients (matching cbdc_decode_pk + lin_toisoring in anoncreds.c).
func FalconDecodePK(pubkey []byte) ([8][8]Poly, error) {
	var b2 [8][8]Poly
	if len(pubkey) != 897 {
		return b2, errors.Errorf("invalid Falcon-512 pubkey length %d, want 897", len(pubkey))
	}
	// Header byte for Falcon-512 is 0x00 + log2(512) = 0x09.
	if pubkey[0] != 0x09 {
		return b2, errors.Errorf("invalid Falcon-512 pubkey header 0x%02x", pubkey[0])
	}

	// Decode 512 14-bit big-endian coefficients in [0, 12289) (Zf(modq_decode)).
	var h [512]int64
	var acc uint32
	accLen := 0
	u := 0
	pos := 1
	for u < 512 {
		if pos >= len(pubkey) {
			return b2, errors.New("truncated Falcon-512 pubkey")
		}
		acc = (acc << 8) | uint32(pubkey[pos])
		pos++
		accLen += 8
		if accLen >= 14 {
			accLen -= 14
			w := (acc >> uint(accLen)) & 0x3FFF
			if w >= uint32(ModP) {
				return b2, errors.Errorf("Falcon-512 pubkey coeff %d out of range: %d", u, w)
			}
			h[u] = int64(w)
			u++
		}
	}
	if accLen > 0 && (acc&((uint32(1)<<uint(accLen))-1)) != 0 {
		return b2, errors.New("non-zero padding bits in Falcon-512 pubkey")
	}

	// poly_toisoring: split degree-512 poly into k=8 degree-64 polys.
	var tmp [8]Poly
	var tmp2 [8]Poly
	for i := range 8 {
		for j := range D {
			tmp[i][j] = h[8*j+i]
		}
		tmp2[i] = polyLRot1(&tmp[i])
	}

	// lin_toisoring / quad_toisoring: build 8x8 negacyclic block matrix.
	for i := range 8 {
		for l := range 8 {
			idx := i - l
			if idx >= 0 {
				b2[i][l] = tmp[idx]
			} else {
				b2[i][l] = tmp2[8+idx] //nolint:gosec // idx in [-7, -1] so 8+idx in [1, 7] < len(tmp2)
			}
			PolyRedC(&b2[i][l], &b2[i][l], ModP)
		}
	}

	return b2, nil
}

// PolyToIsoRing splits a degree-512 polynomial over Z_12289[X]/(X^512+1) into
// 8 degree-64 polynomials over R_p = Z_12289[X]/(X^64+1) via dst[i][j] = src[8*j+i]
// (matching LaZer's poly_toisoring).
func PolyToIsoRing(dst *[8]Poly, src *[512]int16) {
	for i := range 8 {
		for j := range D {
			dst[i][j] = int64(src[8*j+i])
		}
	}
}

// PolyFromIsoRing combines 8 degree-64 polynomials over R_p into a degree-512
// polynomial over Z_12289[X]/(X^512+1) via dst[8*j+i] = int16(src[i][j])
// (matching LaZer's poly_fromisoring). Callers must ensure src coefficients
// are already reduced mod 12289 (e.g. centered in [-6144, 6144]).
func PolyFromIsoRing(dst *[512]int16, src *[8]Poly) {
	for i := range 8 {
		for j := range D {
			dst[8*j+i] = int16(src[i][j]) //nolint:gosec // coefficients are centered mod 12289 in [-6144, 6144]
		}
	}
}
