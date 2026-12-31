/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"encoding/binary"
	"math/bits"
	"runtime"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// P2 derived dimensions.
	nex       = 76                      // nbin(8) + sum(NVec)(59) + Z(9)
	loff3     = 256 / D                 // 4
	loff4     = 256 / D                 // 4
	loffTotal = loff3 + loff4           // 8
	quadEvalL = L + loffTotal + 1       // 9
	quadManyL = quadEvalL + Lambda/2    // 11
	nEval     = 2 * (M1Ext + quadEvalL) // 170
	nMany     = 2 * (M1Ext + quadManyL) // 174
	m2Prime   = M2 - KMSIS              // 51

	// Index offsets in the quadratic equation witness vector s (length nMany=174).
	idxS1      = 0
	idxUpsilon = M1 * 2                  // 134
	idxY3      = M1Ext * 2               // 152
	idxY4      = (M1Ext + loff3) * 2     // 160
	idxBeta    = (M1Ext + loffTotal) * 2 // 168
	idxG       = (M1Ext + quadEvalL) * 2 // 170

	// Schwartz-Zippel domain offsets matching lin-proofs.c.
	domBeta3   = 0
	domBeta4   = Lambda * (D - 1)                 // 252
	domUpsilon = Lambda * 2 * (D - 1)             // 504
	domBin     = Lambda * (2*(D-1) + 1)           // 508
	domL2      = Lambda * (2*(D-1) + 2)           // 512
	domZ4      = Lambda * (2*(D-1) + 2 + Z)       // 548
	domZ3      = Lambda * (2*(D-1) + 2 + Z + 256) // 1572
)

// StmtCache holds the precomputed, read-only linear statement cache for a fixed
// P2 statement matrix A (14 x 67 over R_p), matching lazer's lin_stmt_cache_t.
// Safe for concurrent read-only sharing across goroutines.
type StmtCache struct {
	Ds       [NPrime][M1]Poly
	DsCRT    *[NPrime][M1]CRTPoly // populated via NewProverStmtCache for prover
	ODs      [NPrime][M1]CRTPoly
	ODsT     [M1][NPrime]CRTPoly // transposed ODs for contiguous crtPolyDotAdd
	HStateDs *Shake128
}

// NewProverStmtCache builds a StmtCache with DsCRT also precomputed for
// ProveP2Cached.
func NewProverStmtCache(A [][]Poly) *StmtCache {
	c := NewStmtCache(A)
	var dsCRT [NPrime][M1]CRTPoly
	for i := range NPrime {
		for j := range M1 {
			PolyToCRT(&dsCRT[i][j], &c.Ds[i][j])
		}
	}
	c.DsCRT = &dsCRT

	return c
}

// NewStmtCache precomputes Ds (reduced to [0, Q)), its automorphism oDs in the
// 3-prime CRT/NTT domain, and the SHAKE128 sponge snapshot after absorbing Ds
// (matching lin_stmt_cache_init for p2_param).
func NewStmtCache(A [][]Poly) *StmtCache {
	c := &StmtCache{}

	// Ds = redc(PInv * A, Q), then redp(Q) to match __lnp_hash_statement_arp.
	for i := range NPrime {
		for j := range M1 {
			var src Poly
			if i < len(A) && j < len(A[i]) {
				src = A[i][j]
			}
			for k := range D {
				// Reduce src[k] mod ModP first so |PInv * src[k]| < 2^59 fits in int64.
				v := redC(PInv*redC(src[k], ModP), Q)
				c.Ds[i][j][k] = int64(modPos(v, Q)) //nolint:gosec // bounded modular residue < 2^50
			}
		}
	}

	// Absorb Ds into SHAKE128 using coder_enc_urandom4 (row-major, Log2Q bits/coeff).
	// Total bits = 14 * 67 * 64 * 51 = 3,061,632 (exact multiple of 8).
	const dsBytes = (NPrime * M1 * D * Log2Q) / 8
	buf := make([]byte, dsBytes+1)
	enc := NewEncoder(buf)
	for i := range NPrime {
		for j := range M1 {
			enc.Urandom3(c.Ds[i][j][:], Q, Log2Q)
		}
	}
	hs := NewShake128()
	hs.Absorb(buf[:enc.Offset()>>3])
	c.HStateDs = hs

	// Precompute oDs = CRT(auto(Ds)) and its transpose ODsT.
	var autoPoly Poly
	for i := range NPrime {
		for j := range M1 {
			PolyAuto(&autoPoly, &c.Ds[i][j])
			PolyToCRT(&c.ODs[i][j], &autoPoly)
			c.ODsT[j][i] = c.ODs[i][j]
		}
	}

	return c
}

// szAccum holds one sparse Schwartz-Zippel accumulator for P2.
// szAccum holds one sparse Schwartz-Zippel accumulator for P2.
// Off-diagonal beta columns (Z4 and Z3) are contracted directly against
// auto(z1) in VerifyP2 rather than materialized per-row.
type szAccum struct {
	diag [M1Ext]Poly // R2[(2*k, 2*k+1)] for k = 0..75 (constant before szAuto)
	r1   [nMany]Poly // r1[0..173]
	r0   Poly        // r0
}

// verifyScratch holds large per-call working buffers for VerifyP2, kept in a
// bounded free-list channel (never wiped by GC) to avoid ~1.2 MB/op of heap
// allocations and GC-induced latency spikes under parallel load.
// VerifyP2 operates solely on public inputs (zero secrets).
type verifyScratch struct {
	sz1         [Lambda / 2]szAccum
	sz2         [Lambda / 2]szAccum
	svRZ3       [Lambda][nex * D]int64
	zCRT        [nMany]CRTPoly
	z1CRT       [M1Ext]CRTPoly
	autoZ1CRT   [M1Ext]CRTPoly
	s3AutoZ1CRT [nex]CRTPoly
	scaledCRT   [nex]CRTPoly
	z21CRT      [m2Prime]CRTPoly
	zPairCRT    [M1Ext]CRTPoly
	b0Z4        [Lambda / 2]Poly
	b0Z3        [Lambda / 2]Poly
}

var verifyScratchCh = make(chan *verifyScratch, min(max(runtime.GOMAXPROCS(0), 1), 64))

func getVerifyScratch() *verifyScratch {
	select {
	case sc := <-verifyScratchCh:
		return sc
	default:
		return new(verifyScratch)
	}
}

func putVerifyScratch(sc *verifyScratch) {
	select {
	case verifyScratchCh <- sc:
	default:
	}
}

// mulModQ computes (a * b) mod Q in [0, Q) using 128-bit arithmetic.
func mulModQ(a, b int64) int64 {
	return int64(mulMod(modPos(a, Q), modPos(b, Q), uint64(Q))) //nolint:gosec // bounded modular residue < 2^50
}

// mulModQCentered computes (a * b) mod Q in centered range [-(Q-1)/2, (Q-1)/2].
func mulModQCentered(a, b int64) int64 {
	return redC(mulModQ(a, b), Q)
}

// addModQCentered computes (a + b) mod Q in centered range for |a|, |b| <= (Q-1)/2.
func addModQCentered(a, b int64) int64 {
	const qHalf = (Q - 1) >> 1
	r := a + b
	if r > qHalf {
		r -= Q
	} else if r < -qHalf {
		r += Q
	}

	return r
}

// polyDiv2Q computes dst = src * 2^-1 mod Q (centered) for |src[i]| < Q.
func polyDiv2Q(dst, src *Poly) {
	polyDiv2QDispatch(dst, src, Q)
}

// polyLRot32 computes X^(D/2) * src mod (X^D + 1) with D=64.
// For i < 32: dst[i] = -src[i+32]; for i >= 32: dst[i] = src[i-32].
func polyLRot32(dst, src *Poly) {
	var tmp Poly
	for i := range D / 2 {
		tmp[i] = -src[i+D/2]
		tmp[i+D/2] = src[i]
	}
	*dst = tmp
}

// polyAddScaleQ computes dst += scale * src (centered mod Q).
func polyAddScaleQ(dst *Poly, scale int64, src *Poly) {
	su := modPos(scale, Q)
	qu := uint64(Q)
	for i := range D {
		if src[i] == 0 {
			continue
		}
		prod := mulMod(su, modPos(src[i], Q), qu)
		dst[i] = redC(dst[i]+int64(prod), Q) //nolint:gosec // bounded modular residue < 2^50
	}
}

// polyAddQ computes dst = a + b (centered mod Q).
func polyAddQ(dst, a, b *Poly) {
	polyAddQDispatch(dst, a, b, Q)
}

// polySubQ computes dst = a - b (centered mod Q).
func polySubQ(dst, a, b *Poly) {
	polySubQDispatch(dst, a, b, Q)
}

// addU128 adds two 128-bit unsigned integers (aHi, aLo) + (bHi, bLo).
func addU128(aHi, aLo, bHi, bLo uint64) (uint64, uint64) {
	lo, c := bits.Add64(aLo, bLo, 0)
	hi := aHi + bHi + c

	return hi, lo
}

// l2SqrU128 computes the exact 128-bit squared Euclidean norm of a slice of polys.
func l2SqrU128(v []Poly) (uint64, uint64) {
	var sumHi, sumLo uint64
	for i := range v {
		for j := range D {
			x := v[i][j]
			var u uint64
			if x < 0 {
				u = uint64(-x)
			} else {
				u = uint64(x)
			}
			hi, lo := bits.Mul64(u, u)
			sumHi, sumLo = addU128(sumHi, sumLo, hi, lo)
		}
	}

	return sumHi, sumLo
}

// leU128 reports whether (aHi, aLo) <= (bHi, bLo).
func leU128(aHi, aLo, bHi, bLo uint64) bool {
	if aHi != bHi {
		return aHi < bHi
	}

	return aLo <= bLo
}

// VerifyP2 verifies a P2 LNP-tbox proof pres bound to context ctx against the
// cached statement matrix cache and target vector t (length NPrime=14 over R_p).
// It is bit-exact with lazer's lin_verifier_set_statement_cached +
// lin_verifier_verify_ctx_bnd (including exact proof consumption check and
// patches 0006-0012).
func VerifyP2(cache *StmtCache, t []Poly, pres, ctx []byte) error {
	if cache == nil || cache.HStateDs == nil {
		return errors.New("lnp: nil statement cache")
	}
	if len(t) != NPrime {
		return errors.Errorf("lnp: invalid target length %d, want %d", len(t), NPrime)
	}
	if len(pres) == 0 || len(pres) > MaxProofLen {
		return errors.Errorf("lnp: invalid proof length %d", len(pres))
	}

	pp := GetP2PublicParams()

	// Step 1: Build u = redp(redc(PInv * t, Q), Q) and compute hash_arp.
	var u [NPrime]Poly
	for i := range NPrime {
		for j := range D {
			v := redC(PInv*redC(t[i][j], ModP), Q)
			u[i][j] = int64(modPos(v, Q)) //nolint:gosec // bounded modular residue < 2^50
		}
	}

	const uBufLen = (NPrime*D*Log2Q+7)/8 + 1
	var uBuf [uBufLen]byte
	uEnc := NewEncoder(uBuf[:])
	for i := range NPrime {
		uEnc.Urandom3(u[i][:], Q, Log2Q)
	}
	uWritten := uEnc.End()
	if uWritten < 0 {
		return errors.New("lnp: encoding target vector u failed")
	}

	var hashArp [32]byte
	hsArp := cache.HStateDs.Clone()
	hsArp.Absorb(uBuf[:uWritten])
	hsArp.Squeeze(hashArp[:])

	// Step 2: Decode proof (lnp_tbox_decproof).
	var (
		tB   [L + LExt]Poly
		h    [Lambda / 2]Poly
		tA1  [KMSIS]Poly
		c    Poly
		hint [KMSIS]Poly
		z1   [M1Ext]Poly
		z21  [m2Prime]Poly
		z3   [loff3]Poly
		z4   [loff4]Poly
	)
	if err := decProofP2(pres, &tB, &h, &tA1, &c, &hint, &z1, &z21, &z3, &z4); err != nil {
		return err
	}

	// Reduce decoded inputs (centered mod Q).
	for i := range h {
		PolyRedC(&h[i], &h[i], Q)
	}
	PolyRedC(&c, &c, Q)
	for i := range z1 {
		PolyRedC(&z1[i], &z1[i], Q)
	}
	for i := range z21 {
		PolyRedC(&z21[i], &z21[i], Q)
	}
	for i := range z3 {
		PolyRedC(&z3[i], &z3[i], Q)
	}
	for i := range z4 {
		PolyRedC(&z4[i], &z4[i], Q)
	}

	// Step 3: __lnp_hash_pp_and_statement.
	var hash [32]byte
	hs := NewShake128()
	hs.Absorb(pp.PPSeed[:])
	hs.Absorb(hashArp[:])
	if len(ctx) > 0 {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(ctx)))
		hs.Absorb(lenBuf[:])
		hs.Absorb(ctx)
	}
	hs.Squeeze(hash[:])

	// Step 4: abdlop_hashcomm (m1 > 0, l == 0).
	const commLen = (KMSIS*D*(Log2Q-DCompD)+7)/8 + 1
	var commBuf [commLen]byte
	commEnc := NewEncoder(commBuf[:])
	const modTA1 = int64(1) << (Log2Q - DCompD)
	for i := range KMSIS {
		commEnc.Urandom3(tA1[i][:], modTA1, Log2Q-DCompD)
	}
	commWritten := commEnc.End()
	if commWritten < 0 {
		return errors.New("lnp: encoding commitment failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(commBuf[:commWritten])
	hs.Squeeze(hash[:])

	// Step 5: __lnp_tbox_check_z34.
	z3Hi, z3Lo := l2SqrU128(z3[:])
	if !leU128(z3Hi, z3Lo, 0, uint64(Bz3sqr)) {
		return errors.New("lnp: z3 norm bound check failed")
	}
	for i := range z4 {
		if PolyLInf(&z4[i]) > Bz4 {
			return errors.New("lnp: z4 norm bound check failed")
		}
	}

	// Encode ty3 (tB[0..3]), ty4 (tB[4..7]), tbeta (tB[8]) and update hash -> cseed.
	const tyBufLen = (9*D*Log2Q+7)/8 + 1
	var tyBuf [tyBufLen]byte
	tyEnc := NewEncoder(tyBuf[:])
	for i := range 9 {
		tyEnc.Urandom3(tB[i][:], Q, Log2Q)
	}
	tyWritten := tyEnc.End()
	if tyWritten < 0 {
		return errors.New("lnp: encoding ty/tbeta failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(tyBuf[:tyWritten])
	hs.Squeeze(hash[:])

	// Save rseed (hash before absorbing z3, z4) for JL matrices R, R'.
	hashr := hash

	// Step 6: __lnp_tbox_hash_z34.
	if err := hashZ34(&hash, &z3, &z4); err != nil {
		return err
	}

	// Step 7: Check h's coeffs 0 and d/2 are zero.
	for i := range h {
		if h[i][0] != 0 || h[i][D/2] != 0 {
			return errors.New("lnp: h constant or middle coefficient non-zero")
		}
	}

	// Step 8: Encode and hash tg = tB[9..10].
	const tgBufLen = ((Lambda/2)*D*Log2Q+7)/8 + 1
	var tgBuf [tgBufLen]byte
	tgEnc := NewEncoder(tgBuf[:])
	for i := range Lambda / 2 {
		tgEnc.Urandom3(tB[quadEvalL+i][:], Q, Log2Q)
	}
	tgWritten := tgEnc.End()
	if tgWritten < 0 {
		return errors.New("lnp: encoding tg failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(tgBuf[:tgWritten])
	hs.Squeeze(hash[:])

	// Early norm checks on z1 and hint before Schwartz-Zippel contractions:
	// rejects malformed proofs faster and guarantees |z1_i| < 2^30.5 so
	// contracted CRT products stay strictly below P/2 (~2^149).
	baseZ1 := uint64(2 * M1Ext * D * 962)
	const shiftZ1 = uint(2 * Log2Stdev1) // 46
	numHi := baseZ1 >> (64 - shiftZ1)
	numLo := baseZ1 << shiftZ1
	bnd1Hi := numHi / 400
	remHi := numHi % 400
	bnd1Lo, _ := bits.Div64(remHi, numLo, 400)

	z1Hi, z1Lo := l2SqrU128(z1[:])
	if !leU128(z1Hi, z1Lo, bnd1Hi, bnd1Lo) {
		return errors.New("lnp: z1 norm bound check failed")
	}
	z21Hi, z21Lo := l2SqrU128(z21[:])
	if !leU128(z21Hi, z21Lo, 0, Bsq) {
		return errors.New("lnp: z21 norm bound check failed")
	}
	for i := range KMSIS {
		if PolyLInf(&hint[i]) > M {
			return errors.New("lnp: hint norm bound check failed")
		}
	}

	// Step 9: Schwartz-Zippel accumulation into sz1[0..1] and sz2[0..1].
	sc := getVerifyScratch()
	defer putVerifyScratch(sc)
	sc.sz1 = [Lambda / 2]szAccum{}
	sc.sz2 = [Lambda / 2]szAccum{}

	// Precompute z1 and auto(z1) in CRT domain once for Z4/Z3 contractions and quadManyVerify.
	for i := range M1Ext {
		PolyToCRT(&sc.z1CRT[i], &z1[i])
		CRTAuto(&sc.autoZ1CRT[i], &sc.z1CRT[i])
	}

	szAccumulateBeta3(&sc.sz1, &sc.sz2, hash)
	szAccumulateBeta4(&sc.sz1, &sc.sz2, hash)
	szAccumulateUpsilon(&sc.sz1, &sc.sz2, hash)
	szAccumulateBin(&sc.sz1, &sc.sz2, hash)
	szAccumulateL2(&sc.sz1, &sc.sz2, hash)
	szAccumulateZ4(&sc.sz1, &sc.sz2, &sc.b0Z4, cache, &u, &z4, sc.autoZ1CRT[:M1], hash, hashr)
	szAccumulateZ3(&sc.sz1, &sc.sz2, &sc.b0Z3, sc, &z3, hash, hashr)

	// Merge accumulators with automorphism + X^(d/2) rotation.
	for i := range Lambda / 2 {
		szAuto(&sc.sz1[i], &sc.sz2[i])
	}

	// Finalize the 2 SZ quadratic equations: r0 -= h[i], r1[idxG + 2*i] = 1.
	for i := range Lambda / 2 {
		polySubQ(&sc.sz1[i].r0, &sc.sz1[i].r0, &h[i])
		sc.sz1[i].r1[idxG+2*i][0] = 1
	}

	// Step 10: __lnp_tbox_hash_h.
	if err := hashH(&hash, &h); err != nil {
		return err
	}

	// Step 11: lnp_quad_many_verify + lnp_quad_verify.
	return quadManyVerify(&hash, pp, sc, &c, &z1, &z21, &hint, &tA1, &tB)
}

func decProofP2(
	pres []byte,
	tB *[L + LExt]Poly,
	h *[Lambda / 2]Poly,
	tA1 *[KMSIS]Poly,
	c *Poly,
	hint *[KMSIS]Poly,
	z1 *[M1Ext]Poly,
	z21 *[m2Prime]Poly,
	z3 *[loff3]Poly,
	z4 *[loff4]Poly,
) error {
	dec := NewDecoder(pres)

	for i := range tB {
		if err := dec.Urandom3(tB[i][:], Q, Log2Q); err != nil {
			return errors.Wrap(err, "lnp: decoding tB")
		}
	}
	for i := range h {
		if err := dec.Urandom3(h[i][:], Q, Log2Q); err != nil {
			return errors.Wrap(err, "lnp: decoding h")
		}
	}

	const modTA1 = int64(1) << (Log2Q - DCompD)
	for i := range tA1 {
		if err := dec.Urandom3(tA1[i][:], modTA1, Log2Q-DCompD); err != nil {
			return errors.Wrap(err, "lnp: decoding tA1")
		}
	}

	const modC = 2*Omega + 1
	if err := dec.Urandom3(c[:], modC, OmegaBits); err != nil {
		return errors.Wrap(err, "lnp: decoding c")
	}
	PolyRedC(c, c, modC)

	for i := range hint {
		if err := dec.Ghint3(hint[i][:]); err != nil {
			return errors.Wrap(err, "lnp: decoding hint")
		}
	}
	for i := range z1 {
		if err := dec.Grandom3(z1[i][:], Log2Stdev1); err != nil {
			return errors.Wrap(err, "lnp: decoding z1")
		}
	}
	for i := range z21 {
		if err := dec.Grandom3(z21[i][:], Log2Stdev2); err != nil {
			return errors.Wrap(err, "lnp: decoding z21")
		}
	}
	for i := range z3 {
		if err := dec.Grandom3(z3[i][:], Log2Stdev3); err != nil {
			return errors.Wrap(err, "lnp: decoding z3")
		}
	}
	for i := range z4 {
		if err := dec.Grandom3(z4[i][:], Log2Stdev4); err != nil {
			return errors.Wrap(err, "lnp: decoding z4")
		}
	}

	if err := dec.End(); err != nil {
		return errors.Wrap(err, "lnp: decoding proof end")
	}
	off := dec.Offset()
	if off%8 != 0 || (off>>3) != len(pres) {
		return errors.Errorf("lnp: proof trailing bytes: consumed %d of %d", off>>3, len(pres))
	}

	return nil
}

func hashZ34(hash *[32]byte, z3 *[loff3]Poly, z4 *[loff4]Poly) error {
	nbits := 0
	for i := range z3 {
		nbits += Grandom3NBits(z3[i][:], Log2Stdev3)
	}
	for i := range z4 {
		nbits += Grandom3NBits(z4[i][:], Log2Stdev4)
	}
	need := nbits/8 + 2
	var stackBuf [4096]byte
	var buf []byte
	if need <= len(stackBuf) {
		buf = stackBuf[:need]
	} else {
		buf = make([]byte, need)
	}
	enc := NewEncoder(buf)
	for i := range z3 {
		enc.Grandom3(z3[i][:], Log2Stdev3)
	}
	for i := range z4 {
		enc.Grandom3(z4[i][:], Log2Stdev4)
	}
	written := enc.End()
	if written < 0 {
		return errors.New("lnp: encoding z3/z4 transcript failed")
	}
	hs := NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(buf[:written])
	hs.Squeeze(hash[:])

	return nil
}

func hashH(hash *[32]byte, h *[Lambda / 2]Poly) error {
	const hBufLen = ((Lambda/2)*D*Log2Q+7)/8 + 2
	var buf [hBufLen]byte
	var tmp Poly
	enc := NewEncoder(buf[:])
	for i := range h {
		PolyRedP(&tmp, &h[i], Q)
		enc.Urandom3(tmp[:], Q, Log2Q)
	}
	written := enc.End()
	if written < 0 {
		return errors.New("lnp: encoding h transcript failed")
	}
	hs := NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(buf[:written])
	hs.Squeeze(hash[:])

	return nil
}

func szAccumulateBeta3(sz1, sz2 *[Lambda / 2]szAccum, seed [32]byte) {
	var V [(D - 1) * Lambda]int64
	urandomI64(V[:], Q, Log2Q, seed, domBeta3)

	for i := 1; i < D; i++ {
		for j := range Lambda / 2 {
			c0 := div2ModQCentered(V[(i-1)*Lambda+2*j], Q)
			sz1[j].r1[idxBeta][i] = addModQCentered(sz1[j].r1[idxBeta][i], c0)
			sz1[j].r1[idxBeta+1][i] = addModQCentered(sz1[j].r1[idxBeta+1][i], c0)

			c1 := div2ModQCentered(V[(i-1)*Lambda+2*j+1], Q)
			sz2[j].r1[idxBeta][i] = addModQCentered(sz2[j].r1[idxBeta][i], c1)
			sz2[j].r1[idxBeta+1][i] = addModQCentered(sz2[j].r1[idxBeta+1][i], c1)
		}
	}
}

func szAccumulateBeta4(sz1, sz2 *[Lambda / 2]szAccum, seed [32]byte) {
	var V [(D - 1) * Lambda]int64
	urandomI64(V[:], Q, Log2Q, seed, domBeta4)

	for i := 1; i < D; i++ {
		var idx int
		if i < D/2 {
			idx = i + D/2
		} else {
			idx = i - D/2
		}
		for j := range Lambda / 2 {
			v0 := div2ModQCentered(V[(i-1)*Lambda+2*j], Q)
			v1 := div2ModQCentered(V[(i-1)*Lambda+2*j+1], Q)
			if i < D/2 {
				sz1[j].r1[idxBeta][idx] = addModQCentered(sz1[j].r1[idxBeta][idx], -v0)
				sz1[j].r1[idxBeta+1][idx] = addModQCentered(sz1[j].r1[idxBeta+1][idx], v0)
				sz2[j].r1[idxBeta][idx] = addModQCentered(sz2[j].r1[idxBeta][idx], -v1)
				sz2[j].r1[idxBeta+1][idx] = addModQCentered(sz2[j].r1[idxBeta+1][idx], v1)
			} else {
				sz1[j].r1[idxBeta][idx] = addModQCentered(sz1[j].r1[idxBeta][idx], v0)
				sz1[j].r1[idxBeta+1][idx] = addModQCentered(sz1[j].r1[idxBeta+1][idx], -v0)
				sz2[j].r1[idxBeta][idx] = addModQCentered(sz2[j].r1[idxBeta][idx], v1)
				sz2[j].r1[idxBeta+1][idx] = addModQCentered(sz2[j].r1[idxBeta+1][idx], -v1)
			}
		}
	}
}

func szAccumulateUpsilon(sz1, sz2 *[Lambda / 2]szAccum, seed [32]byte) {
	var V [Lambda]int64
	urandomI64(V[:], Q, Log2Q, seed, domUpsilon)

	for j := range Lambda / 2 {
		v0 := redC(V[2*j], Q)
		v1 := redC(V[2*j+1], Q)
		for u := range Z {
			k := M1 + u
			sz1[j].diag[k][0] = addModQCentered(sz1[j].diag[k][0], v0)
			sz2[j].diag[k][0] = addModQCentered(sz2[j].diag[k][0], v1)
			r1Idx := 2*k + 1
			for c := range D {
				sz1[j].r1[r1Idx][c] = addModQCentered(sz1[j].r1[r1Idx][c], -v0)
				sz2[j].r1[r1Idx][c] = addModQCentered(sz2[j].r1[r1Idx][c], -v1)
			}
		}
	}
}

func szAccumulateBin(sz1, sz2 *[Lambda / 2]szAccum, seed [32]byte) {
	var V [Lambda]int64
	urandomI64(V[:], Q, Log2Q, seed, domBin)

	for j := range Lambda / 2 {
		v0 := redC(V[2*j], Q)
		v1 := redC(V[2*j+1], Q)
		for _, k := range Ps {
			sz1[j].diag[k][0] = addModQCentered(sz1[j].diag[k][0], v0)
			sz2[j].diag[k][0] = addModQCentered(sz2[j].diag[k][0], v1)
			r1Idx := 2*k + 1
			for c := range D {
				sz1[j].r1[r1Idx][c] = addModQCentered(sz1[j].r1[r1Idx][c], -v0)
				sz2[j].r1[r1Idx][c] = addModQCentered(sz2[j].r1[r1Idx][c], -v1)
			}
		}
	}
}

func szAccumulateL2(sz1, sz2 *[Lambda / 2]szAccum, seed [32]byte) {
	var V [Lambda]int64
	var powB Poly

	for i := range Z {
		urandomI64(V[:], Q, Log2Q, seed, uint64(domL2+i))

		// int_binexp(NULL, powB, L2Bsq[i]) then poly_auto_self(powB).
		powB = Poly{}
		B := L2Bsq[i]
		for b := range Log2Q {
			p2 := int64(1) << uint(b)
			if p2 <= B {
				powB[b] = p2
			}
		}
		PolyAuto(&powB, &powB)

		negB := redC(-B, Q)

		for j := range Lambda / 2 {
			v0 := redC(V[2*j], Q)
			v1 := redC(V[2*j+1], Q)

			for _, k := range Es[i] {
				sz1[j].diag[k][0] = addModQCentered(sz1[j].diag[k][0], v0)
				sz2[j].diag[k][0] = addModQCentered(sz2[j].diag[k][0], v1)
			}

			r1Idx := 2 * (M1 + i)
			polyAddScaleQ(&sz1[j].r1[r1Idx], v0, &powB)
			polyAddScaleQ(&sz2[j].r1[r1Idx], v1, &powB)

			sz1[j].r0[0] = addModQCentered(sz1[j].r0[0], mulModQCentered(v0, negB))
			sz2[j].r0[0] = addModQCentered(sz2[j].r0[0], mulModQCentered(v1, negB))
		}
	}
}

// remPosQ reduces any int64 x to [0, Q) without hardware division, exploiting
// Q = 2^50 + 565: since |x >> 50| <= 2^13 = 8192, |(x>>50)*565| <= 4,628,480 < Q,
// so (x & (2^50-1)) - (x>>50)*565 lies strictly in (-Q, 2*Q).
func remPosQ(x int64) int64 {
	const mask50 = (int64(1) << 50) - 1
	const qDelta = Q - (int64(1) << 50) // 565
	r := (x & mask50) - (x>>50)*qDelta
	if r < 0 {
		r += Q
	} else if r >= Q {
		r -= Q
	}

	return r
}

func szAccumulateZ4(
	sz1, sz2 *[Lambda / 2]szAccum,
	b0Z4 *[Lambda / 2]Poly,
	cache *StmtCache,
	u *[NPrime]Poly,
	z4 *[loff4]Poly,
	autoZ1CRT []CRTPoly,
	seed, rseed [32]byte,
) {
	// V is Lambda x 256 sampled via intmat_urandom(V, Q, Log2Q, seed, domZ4).
	var V [Lambda][256]int64
	for k := range Lambda {
		dom := (uint64(domZ4) << 32) | uint64(k*256)
		urandomI64(V[k][:], Q, Log2Q, seed, dom)
	}

	const ncols = NPrime * D // 896
	const halfBytes = ncols >> 3
	const rowStride = 2 * halfBytes
	const rowBlock = 16
	var svR [Lambda][ncols]int64
	var bitsBlock [rowBlock * rowStride]byte

	var rng RNG
	rng.Init(rseed, 256)
	for iBase := 0; iBase < 256; iBase += rowBlock {
		for b := range rowBlock {
			i := iBase + b
			if i > 0 {
				rng.ReinitDom(rseed, uint64(256+i))
			}
			rng.Urandom(bitsBlock[b*rowStride : (b+1)*rowStride])
		}
		szAcc4RowsBlock(
			svR[0][:], svR[1][:], svR[2][:], svR[3][:],
			bitsBlock[:], rowStride, halfBytes, 0, halfBytes,
			V[0][iBase:iBase+rowBlock], V[1][iBase:iBase+rowBlock], V[2][iBase:iBase+rowBlock], V[3][iBase:iBase+rowBlock],
		)
	}

	// Reduce vR_ mod Q and compute vRu[k] = dot(vR_[k], u_) mod Q.
	// Q = 2^50 + 565, so remPosQ(x) reduces any int64 to [0, Q) without division.
	var vR [Lambda][ncols]int64
	var vRu [Lambda]int64
	qu := uint64(Q)
	for k := range Lambda {
		var dot uint64
		for row := range NPrime {
			base := row * D
			for j := range D {
				vr := remPosQ(svR[k][base+j])
				vR[k][base+j] = vr
				prod := mulMod(uint64(vr), modPos(u[row][j], Q), qu) //nolint:gosec // vr in [0, Q)
				dot = addMod(dot, prod, qu)
			}
		}
		vRu[k] = int64(dot)
	}

	// Build vRpol with lrot(D/2) baked in (pulling inv2 out to b0Z4[m] at the end).
	var vRpolCRT [Lambda][NPrime]CRTPoly
	var tmpPoly Poly
	for k := range Lambda {
		for row := range NPrime {
			base := row * D
			for j := range D {
				val := vR[k][base+j]
				if j < D/2 {
					tmpPoly[j+D/2] = val //nolint:gosec // j < D/2 guarantees j+D/2 < D
				} else {
					tmpPoly[j-D/2] = -val //nolint:gosec // j >= D/2 guarantees j-D/2 >= 0
				}
			}
			PolyToCRT(&vRpolCRT[k][row], &tmpPoly)
		}
	}

	// Flatten z4 into 256 ints.
	var z4Flat [256]int64
	for i := range loff4 {
		copy(z4Flat[i*D:(i+1)*D], z4[i][:])
	}

	// Algebraic contraction of Z4 off-diagonal beta columns:
	//   oDsAZ1[row] = sum_{col=0..66} oDs[row][col] * auto(z1[col]) mod Q  (14 2-prime dots once)
	//   S(k)        = sum_{row=0..13} vRpol[k][row] * oDsAZ1[row]  mod Q  (4 3-prime dots of len 14)
	// |oDsAZ1| < 2^92.6 << (p0*p1-p0)/2 (~2^98.9), so 2-prime Garner is exact.
	var oDsAZ1CRT [NPrime]CRTPoly
	var accCRT CRTPoly
	for row := range NPrime {
		accCRT = CRTPoly{}
		crtPolyDotAdd2(&accCRT, cache.ODs[row][:], autoZ1CRT[:M1])
		CRTFromPoly2(&tmpPoly, &accCRT)
		PolyToCRT(&oDsAZ1CRT[row], &tmpPoly)
	}

	var sZ4 [Lambda]Poly
	for k := range Lambda {
		accCRT = CRTPoly{}
		crtPolyDotAdd(&accCRT, vRpolCRT[k][:], oDsAZ1CRT[:])
		CRTFromPoly(&sZ4[k], &accCRT)
	}

	// Merge Z4 beta-column contractions with szAuto (respecting auto(lrot32(f)) = -lrot32(auto(f))),
	// applying both pulled-out inv2 factors (inv4 total) once at the end:
	//   b0Z4[m] = inv4 * (auto(S(2m)) - S(2m) + lrot32(auto(S(2m+1))) - lrot32(S(2m+1)))
	var t1, t2, t3 Poly
	for m := range Lambda / 2 {
		PolyAuto(&t1, &sZ4[2*m])
		polySubQ(&t1, &t1, &sZ4[2*m])
		PolyAuto(&t2, &sZ4[2*m+1])
		polyLRot32(&t2, &t2)
		polyAddQ(&t1, &t1, &t2)
		polyLRot32(&t3, &sZ4[2*m+1])
		polySubQ(&t1, &t1, &t3)
		polyDiv2Q(&t1, &t1)
		polyDiv2Q(&b0Z4[m], &t1)
	}

	// Accumulate linear and constant terms into sz1 / sz2 for each k = 0..Lambda-1.
	for k := range Lambda {
		var dst *szAccum
		if k%2 == 0 {
			dst = &sz1[k/2]
		} else {
			dst = &sz2[k/2]
		}

		// r1 at iy4 + 1 + 2*i.
		for i := range loff4 {
			r1Idx := idxY4 + 1 + 2*i
			for j := range D {
				dst.r1[r1Idx][j] = addModQCentered(dst.r1[r1Idx][j], redC(V[k][i*D+j], Q))
			}
		}

		// r1 at ibeta and ibeta+1 (coeff D/2).
		vruScaled := div2ModQCentered(vRu[k], Q)
		dst.r1[idxBeta][D/2] = addModQCentered(dst.r1[idxBeta][D/2], -vruScaled)
		dst.r1[idxBeta+1][D/2] = addModQCentered(dst.r1[idxBeta+1][D/2], vruScaled)

		// r0[0] -= dot(z4_, V[k]) mod Q.
		var dotZ4 uint64
		for i := range 256 {
			prod := mulMod(modPos(z4Flat[i], Q), modPos(V[k][i], Q), qu)
			dotZ4 = addMod(dotZ4, prod, qu)
		}
		dst.r0[0] = addModQCentered(dst.r0[0], redC(-int64(dotZ4), Q))
	}
}

func szAccumulateZ3(
	sz1, sz2 *[Lambda / 2]szAccum,
	b0Z3 *[Lambda / 2]Poly,
	sc *verifyScratch,
	z3 *[loff3]Poly,
	seed, rseed [32]byte,
) {
	svR := &sc.svRZ3
	// V is Lambda x 256 sampled via intmat_urandom(V, Q, Log2Q, seed, domZ3).
	var V [Lambda][256]int64
	for k := range Lambda {
		dom := (uint64(domZ3) << 32) | uint64(k*256)
		urandomI64(V[k][:], Q, Log2Q, seed, dom)
	}

	const ncols = nex * D // 4864
	const halfBytes = ncols >> 3
	const rowStride = 2 * halfBytes
	const rowBlock = 16
	const tileBytes = 128 // 1024 cols -> 4 * 1024 * 8 = 32 KB (fits in L1D)
	*svR = [Lambda][ncols]int64{}
	var bitsBlock [rowBlock * rowStride]byte

	var rng RNG
	rng.Init(rseed, 0)
	for iBase := 0; iBase < 256; iBase += rowBlock {
		for b := range rowBlock {
			i := iBase + b
			if i > 0 {
				rng.ReinitDom(rseed, uint64(i))
			}
			rng.Urandom(bitsBlock[b*rowStride : (b+1)*rowStride])
		}
		for byteOff := 0; byteOff < halfBytes; byteOff += tileBytes {
			chunk := min(tileBytes, halfBytes-byteOff)
			colOff := byteOff << 3
			szAcc4RowsBlock(
				svR[0][colOff:], svR[1][colOff:], svR[2][colOff:], svR[3][colOff:],
				bitsBlock[:], rowStride, halfBytes, byteOff, chunk,
				V[0][iBase:iBase+rowBlock], V[1][iBase:iBase+rowBlock], V[2][iBase:iBase+rowBlock], V[3][iBase:iBase+rowBlock],
			)
		}
	}

	// Flatten z3 into 256 ints.
	var z3Flat [256]int64
	for i := range loff3 {
		copy(z3Flat[i*D:(i+1)*D], z3[i][:])
	}

	// Build mapping from s3 polynomial index [0..75] to s1/upsilon index [0..75].
	var s3ToS1 [nex]int
	copy(s3ToS1[:NBin], Ps[:])
	off := NBin
	for g := range Z {
		copy(s3ToS1[off:off+len(Es[g])], Es[g])
		off += len(Es[g])
	}
	for u := range Z {
		s3ToS1[off+u] = M1 + u
	}

	for p := range nex {
		sc.s3AutoZ1CRT[p] = sc.autoZ1CRT[s3ToS1[p]]
	}

	qu := uint64(Q)
	var scaled Poly
	var tZ3 [Lambda]Poly
	for k := range Lambda {
		var dst *szAccum
		if k%2 == 0 {
			dst = &sz1[k/2]
		} else {
			dst = &sz2[k/2]
		}

		// Contract vRpol[k][p] directly against auto(z1[s3ToS1[p]]) via 2-prime lazy IFMA dot
		// (pulling inv2 out to b0Z3[m]; |T(k)| < 76 * 64 * Q * 2^30.5 < 2^93.1 << p0*p1/2).
		for p := range nex {
			base := p * D
			for j := range D {
				scaled[j] = remPosQ(svR[k][base+j])
			}
			PolyToCRT2(&sc.scaledCRT[p], &scaled)
		}
		var accCRT CRTPoly
		crtPolyDotAdd2(&accCRT, sc.scaledCRT[:], sc.s3AutoZ1CRT[:])
		CRTFromPoly2(&tZ3[k], &accCRT)

		// r1 at iy3 + 1 + 2*i.
		for i := range loff3 {
			r1Idx := idxY3 + 1 + 2*i
			for j := range D {
				dst.r1[r1Idx][j] = addModQCentered(dst.r1[r1Idx][j], redC(V[k][i*D+j], Q))
			}
		}

		// r0[0] -= dot(z3_, V[k]) mod Q.
		var dotZ3 uint64
		for i := range 256 {
			prod := mulMod(modPos(z3Flat[i], Q), modPos(V[k][i], Q), qu)
			dotZ3 = addMod(dotZ3, prod, qu)
		}
		dst.r0[0] = addModQCentered(dst.r0[0], redC(-int64(dotZ3), Q))
	}

	// Merge Z3 beta-column contractions with szAuto (applying both pulled-out inv2 factors):
	//   b0Z3[m] = b1Z3[m] = inv4 * (auto(T(2m)) + T(2m) + lrot32(auto(T(2m+1))) + lrot32(T(2m+1)))
	var t1, t2, t3 Poly
	for m := range Lambda / 2 {
		PolyAuto(&t1, &tZ3[2*m])
		polyAddQ(&t1, &t1, &tZ3[2*m])
		PolyAuto(&t2, &tZ3[2*m+1])
		polyLRot32(&t2, &t2)
		polyAddQ(&t1, &t1, &t2)
		polyLRot32(&t3, &tZ3[2*m+1])
		polyAddQ(&t1, &t1, &t3)
		polyDiv2Q(&t1, &t1)
		polyDiv2Q(&b0Z3[m], &t1)
	}
}

// szAuto merges a2 into a1 matching ___schwartz_zippel_auto:
//
//	R2 <- inv2 * (R2 + U*auto(R2)*U + lrot(R2_2, d/2) + lrot(U*auto(R2_2)*U, d/2))
//	r1 <- inv2 * (r1 + U*auto(r1)   + lrot(r1_2, d/2) + lrot(U*auto(r1_2), d/2))
//	r0 <- inv2 * (r0 + auto(r0)     + lrot(r0_2, d/2) + lrot(auto(r0_2), d/2))
func szAuto(a1, a2 *szAccum) {
	var t1, t2, t3 Poly

	// Diagonal blocks only have constant coeff [0] before szAuto, so
	// inv2 * (c1 + auto(c1) + lrot32(c2) + lrot32(auto(c2))) = c1 + c2*X^32.
	for k := range M1Ext {
		a1.diag[k][D/2] = a2.diag[k][0]
	}

	// r1[0..nEval-1]: U*auto swaps pairs (2*k, 2*k+1).
	for k := range nEval / 2 {
		even := 2 * k
		odd := 2*k + 1

		e1 := a1.r1[even]
		o1 := a1.r1[odd]
		e2 := a2.r1[even]
		o2 := a2.r1[odd]

		// new even = inv2 * (e1 + auto(o1) + lrot(e2, 32) + lrot(auto(o2), 32))
		PolyAuto(&t1, &o1)
		polyAddQ(&t1, &e1, &t1)
		polyLRot32(&t2, &e2)
		polyAddQ(&t1, &t1, &t2)
		PolyAuto(&t3, &o2)
		polyLRot32(&t3, &t3)
		polyAddQ(&t1, &t1, &t3)
		polyDiv2Q(&a1.r1[even], &t1)

		// new odd = inv2 * (o1 + auto(e1) + lrot(o2, 32) + lrot(auto(e2), 32))
		PolyAuto(&t1, &e1)
		polyAddQ(&t1, &o1, &t1)
		polyLRot32(&t2, &o2)
		polyAddQ(&t1, &t1, &t2)
		PolyAuto(&t3, &e2)
		polyLRot32(&t3, &t3)
		polyAddQ(&t1, &t1, &t3)
		polyDiv2Q(&a1.r1[odd], &t1)
	}

	// r0 = inv2 * (r0_1 + auto(r0_1) + lrot(r0_2, 32) + lrot(auto(r0_2), 32)).
	PolyAuto(&t1, &a1.r0)
	polyAddQ(&t1, &a1.r0, &t1)
	polyLRot32(&t2, &a2.r0)
	polyAddQ(&t1, &t1, &t2)
	PolyAuto(&t3, &a2.r0)
	polyLRot32(&t3, &t3)
	polyAddQ(&t1, &t1, &t3)
	polyDiv2Q(&a1.r0, &t1)
}

// quadManyVerify implements lnp_quad_many_verify + lnp_quad_verify for P2.
func quadManyVerify(
	hash *[32]byte,
	pp *PublicParamsP2,
	sc *verifyScratch,
	c *Poly,
	z1 *[M1Ext]Poly,
	z21 *[m2Prime]Poly,
	hint *[KMSIS]Poly,
	tA1 *[KMSIS]Poly,
	tB *[L + LExt]Poly,
) error {
	sz := &sc.sz1
	const numEqs = Lambda/2 + 2 // 4

	// Sample mu[0..3] via polyvec_urandom(mu, Q, Log2Q, hash, 0).
	// polyvec_urandom uses dom64 = (0<<32) | (i+1) for i = 0..3.
	var mu [numEqs]Poly
	var muCRT [numEqs]CRTPoly
	for i := range numEqs {
		PolyUrandom(&mu[i], Q, Log2Q, *hash, uint64(i+1))
		PolyToCRT(&muCRT[i], &mu[i])
	}

	var tmpCRT CRTPoly
	var tmpPoly Poly
	var zeroPoly Poly

	// r0 = mu[0]*sz[0].r0 + mu[1]*sz[1].r0 - mu[2] - mu[3].
	var r0 Poly
	{
		var acc CRTPoly
		PolyToCRT(&tmpCRT, &sz[0].r0)
		CRTMulAdd(&acc, &muCRT[0], &tmpCRT)
		PolyToCRT(&tmpCRT, &sz[1].r0)
		CRTMulAdd(&acc, &muCRT[1], &tmpCRT)
		CRTFromPoly(&r0, &acc)
		polySubQ(&r0, &r0, &mu[2])
		polySubQ(&r0, &r0, &mu[3])
	}

	// Beta^2 - 1 equations (eq 2 and eq 3):
	var r2B00, r2B01 CRTPoly
	var b00Poly, b01Poly Poly
	for j := range D {
		diff := addModQCentered(mu[2][j], -mu[3][j])
		sum := addModQCentered(mu[2][j], mu[3][j])
		b00Poly[j] = div2ModQCentered(div2ModQCentered(diff, Q), Q)
		b01Poly[j] = div2ModQCentered(sum, Q)
	}
	PolyToCRT(&r2B00, &b00Poly)
	PolyToCRT(&r2B01, &b01Poly)

	// --- lnp_quad_verify ---
	// z1CRT and autoZ1CRT are already computed in sc; convert z21, c, c<<DCompD, tA1, tB.
	z1CRT := &sc.z1CRT
	z21CRT := &sc.z21CRT
	var (
		cCRT      CRTPoly
		cShiftCRT CRTPoly
		tA1CRT    [KMSIS]CRTPoly
		tBCRT     [L + LExt]CRTPoly
	)
	for i := range m2Prime {
		PolyToCRT2(&z21CRT[i], &z21[i])
	}
	PolyToCRT(&cCRT, c)
	var cShift Poly
	for j := range D {
		cShift[j] = c[j] << DCompD
	}
	PolyToCRT2(&cShiftCRT, &cShift)
	for i := range KMSIS {
		PolyToCRT2(&tA1CRT[i], &tA1[i])
	}
	for i := range L + LExt {
		PolyToCRT2(&tBCRT[i], &tB[i])
	}

	// 1. Recover w1: tmp1 = A1*z1 + A2prime*z21 - (c << D)*tA1 (exact in 2-prime CRT).
	var tmp1 [KMSIS]Poly
	var w1 [KMSIS]Poly
	for i := range KMSIS {
		var acc CRTPoly
		crtPolyDotAdd2PrimeMajor(&acc, pp.A1[0][i][:M1Ext], pp.A1[1][i][:M1Ext], z1CRT[:])
		crtPolyDotAdd2PrimeMajor(&acc, pp.A2Prime[0][i][:m2Prime], pp.A2Prime[1][i][:m2Prime], z21CRT[:])
		var ct CRTPoly
		crtPolyMAC(&ct[0], &cShiftCRT[0], &tA1CRT[i][0], 0)
		crtPolyMAC(&ct[1], &cShiftCRT[1], &tA1CRT[i][1], 1)
		for pi := range 2 {
			pu := moduliPU[pi]
			for j := range D {
				acc[pi][j] = int64(subMod(uint64(acc[pi][j]), uint64(ct[pi][j]), pu)) //nolint:gosec // in [0, p)
			}
		}
		CRTFromPoly2(&tmp1[i], &acc)
		DCompressUseGhint(&w1[i], &hint[i], &tmp1[i])
	}

	// 2. Recover f = c*tB[11] - Bprime[11]*z21 (exact in 2-prime CRT).
	var fPoly Poly
	{
		var acc, bz CRTPoly
		crtPolyMAC(&acc[0], &cCRT[0], &tBCRT[quadManyL][0], 0)
		crtPolyMAC(&acc[1], &cCRT[1], &tBCRT[quadManyL][1], 1)
		crtPolyDotAdd2PrimeMajor(&bz, pp.BPrime[0][quadManyL][:m2Prime], pp.BPrime[1][quadManyL][:m2Prime], z21CRT[:])
		for pi := range 2 {
			pu := moduliPU[pi]
			for j := range D {
				acc[pi][j] = int64(subMod(uint64(acc[pi][j]), uint64(bz[pi][j]), pu)) //nolint:gosec // in [0, p)
			}
		}
		CRTFromPoly2(&fPoly, &acc)
	}

	// 3. Build z (length nMany=174) in CRT domain.
	zCRT := &sc.zCRT
	for i := range M1Ext {
		zCRT[2*i] = z1CRT[i]
		zCRT[2*i+1] = sc.autoZ1CRT[i]
	}
	for i := range quadManyL {
		var acc, bz CRTPoly
		crtPolyMAC(&acc[0], &cCRT[0], &tBCRT[i][0], 0)
		crtPolyMAC(&acc[1], &cCRT[1], &tBCRT[i][1], 1)
		crtPolyDotAdd2PrimeMajor(&bz, pp.BPrime[0][i][:m2Prime], pp.BPrime[1][i][:m2Prime], z21CRT[:])
		for pi := range 2 {
			pu := moduliPU[pi]
			for j := range D {
				acc[pi][j] = int64(subMod(uint64(acc[pi][j]), uint64(bz[pi][j]), pu)) //nolint:gosec // in [0, p)
			}
		}
		CRTFromPoly2(&tmpPoly, &acc)
		PolyToCRT(&zCRT[2*(M1Ext+i)], &tmpPoly)
		CRTAuto(&zCRT[2*(M1Ext+i)+1], &zCRT[2*(M1Ext+i)])
	}
	var zBetaDiffCRT, zBetaSumCRT CRTPoly
	CRTSub(&zBetaDiffCRT, &zCRT[2*(M1Ext+loffTotal)], &zCRT[2*(M1Ext+loffTotal)+1])
	CRTAdd(&zBetaSumCRT, &zCRT[2*(M1Ext+loffTotal)], &zCRT[2*(M1Ext+loffTotal)+1])

	// 4. Compute v = z^T*R2*z + c*(r1*z + c*r0) - f using exact algebraic
	// factorization over R_Q = Z_Q[X]/(X^64+1):
	//   r1*z   = mu[0]*(sz[0].r1*z) + mu[1]*(sz[1].r1*z)
	//   z^T*R2*z = mu[0]*(z^T*sz[0].R2*z) + mu[1]*(z^T*sz[1].R2*z) + z^T*R2_beta*z
	//
	// Step 4a: t1 = mu[0]*(sz[0].r1*z) + mu[1]*(sz[1].r1*z) + c*r0.
	var vPoly Poly
	{
		var r0CRT, t1Acc CRTPoly
		PolyToCRT(&r0CRT, &r0)
		CRTMulAdd(&t1Acc, &cCRT, &r0CRT)

		for m := range Lambda / 2 {
			var dotAcc CRTPoly
			for idx := range nMany {
				if sz[m].r1[idx] == zeroPoly {
					continue
				}
				PolyToCRT(&tmpCRT, &sz[m].r1[idx])
				CRTMulAdd(&dotAcc, &tmpCRT, &zCRT[idx])
			}
			CRTFromPoly(&tmpPoly, &dotAcc)
			PolyToCRT(&tmpCRT, &tmpPoly)
			CRTMulAdd(&t1Acc, &muCRT[m], &tmpCRT)
		}
		CRTFromPoly(&tmpPoly, &t1Acc)

		// Step 4b: v = c * t1 - f.
		var vAcc CRTPoly
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&vAcc, &cCRT, &tmpCRT)
		CRTFromPoly(&vPoly, &vAcc)
		polySubQ(&vPoly, &vPoly, &fPoly)
	}

	// Step 4c: z^T * R2 * z.
	{
		// Precompute zPair[k] = z[2k] * z[2k+1] in CRT domain (bounds: |z1| < 2^32,
		// so |z[2k]*z[2k+1]| < 64 * 2^64 = 2^70; multiplied by 2-term diag[k] < 2^50
		// and summed 76 times stays < 2^128 << p0*p1*p2 ~ 2^150).
		zPairCRT := &sc.zPairCRT
		*zPairCRT = [M1Ext]CRTPoly{}
		for k := range M1Ext {
			CRTMulAdd(&zPairCRT[k], &zCRT[2*k], &zCRT[2*k+1])
		}

		var quadAcc CRTPoly
		for m := range Lambda / 2 {
			var szAcc CRTPoly
			for k := range M1Ext {
				a, b := sz[m].diag[k][0], sz[m].diag[k][D/2]
				if a == 0 && b == 0 {
					continue
				}
				diagToCRTDispatch(&tmpCRT, a, b)
				CRTMulAdd(&szAcc, &zPairCRT[k], &tmpCRT)
			}
			// Pre-contracted Z4 (antisymmetric) and Z3 (symmetric) beta columns.
			PolyToCRT(&tmpCRT, &sc.b0Z4[m])
			CRTMulAdd(&szAcc, &tmpCRT, &zBetaDiffCRT)
			PolyToCRT(&tmpCRT, &sc.b0Z3[m])
			CRTMulAdd(&szAcc, &tmpCRT, &zBetaSumCRT)

			CRTFromPoly(&tmpPoly, &szAcc)
			PolyToCRT(&tmpCRT, &tmpPoly)
			CRTMulAdd(&quadAcc, &muCRT[m], &tmpCRT)
		}

		// Beta^2 - 1 quadratic terms:
		// Row 168: r2B00*z[168] + r2B01*z[169]
		// Row 169: r2B00*z[169]  (r2B11 == r2B00)
		var rowAcc CRTPoly
		CRTMulAdd(&rowAcc, &r2B00, &zCRT[idxBeta])
		CRTMulAdd(&rowAcc, &r2B01, &zCRT[idxBeta+1])
		CRTFromPoly(&tmpPoly, &rowAcc)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&quadAcc, &zCRT[idxBeta], &tmpCRT)

		rowAcc = CRTPoly{}
		CRTMulAdd(&rowAcc, &r2B00, &zCRT[idxBeta+1])
		CRTFromPoly(&tmpPoly, &rowAcc)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&quadAcc, &zCRT[idxBeta+1], &tmpCRT)

		CRTFromPoly(&tmpPoly, &quadAcc)
		polyAddQ(&vPoly, &vPoly, &tmpPoly)
	}

	// 5. Recover challenge c2 from (t, v, w1).
	var tRedp, vRedp Poly
	PolyRedP(&tRedp, &tB[quadManyL], Q)
	PolyRedP(&vRedp, &vPoly, Q)

	const chalBufLen = (2*Log2Q*D+Log2M*D*KMSIS+7)/8 + 1
	var chalBuf [chalBufLen]byte
	chalEnc := NewEncoder(chalBuf[:])
	chalEnc.Urandom3(tRedp[:], Q, Log2Q)
	chalEnc.Urandom3(vRedp[:], Q, Log2Q)
	for i := range KMSIS {
		chalEnc.Urandom3(w1[i][:], M, Log2M)
	}
	chalWritten := chalEnc.End()
	if chalWritten < 0 {
		return errors.New("lnp: encoding challenge transcript failed")
	}

	var cseed [32]byte
	hs := NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(chalBuf[:chalWritten])
	hs.Squeeze(cseed[:])

	var c2 Poly
	PolyUrandomAutostable(&c2, Omega, OmegaBits, cseed, 0)
	if *c != c2 {
		return errors.New("lnp: challenge verification failed")
	}

	// 6. Check z2 norm bound: l2(tmp1 - gamma*w1)^2 + l2(z21)^2 <= Bsq (patch 0009).
	var z22 [KMSIS]Poly
	for i := range KMSIS {
		for j := range D {
			z22[i][j] = redC(tmp1[i][j]-Gamma*w1[i][j], Q)
		}
	}
	z22Hi, z22Lo := l2SqrU128(z22[:])
	z21Hi, z21Lo := l2SqrU128(z21[:])
	z2Hi, z2Lo := addU128(z22Hi, z22Lo, z21Hi, z21Lo)
	if !leU128(z2Hi, z2Lo, 0, Bsq) {
		return errors.New("lnp: z2 norm bound check failed")
	}

	*hash = cseed

	return nil
}
