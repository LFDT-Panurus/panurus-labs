/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
	"runtime"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// DCompressMakeGhint computes the compression hint polynomial for z and r under
// profile p (matching lazer's dcompress_make_ghint in dcompress.c).
func DCompressMakeGhint(hint, z, r *Poly, p *ProfileParams) {
	var rz, r1, r0, v1, v0 Poly
	for i := range D {
		rz[i] = r[i] + z[i]
	}
	dcompressDecomposeForP(&r1, &r0, r, p)
	dcompressDecomposeForP(&v1, &v0, &rz, p)

	for i := range D {
		d := (v1[i] - r1[i]) % p.M
		if p.MIsOdd != 0 {
			hint[i] = redC(d, p.M)
		} else {
			// Map to (-M/2, M/2].
			if d <= -p.MBy2 {
				d += p.M
			} else if d > p.MBy2 {
				d -= p.M
			}
			hint[i] = d
		}
	}
}

func dcompressDecomposeForP(r1, r0, r *Poly, p *ProfileParams) {
	for i := range D {
		v := int64(modPos(r[i], p.Q)) //nolint:gosec // bounded modular residue < 2^50
		rem := v % p.Gamma
		if rem > p.GammaBy2 {
			rem -= p.Gamma
		}
		diff := v - rem
		if diff == p.QMinus1 {
			r1[i] = 0
			r0[i] = rem - 1
		} else {
			r1[i] = diff / p.Gamma
			r0[i] = rem
		}
	}
}

func dcompressPower2RoundForP(dst, r *Poly, p *ProfileParams) {
	mask := p.Pow2D - 1
	for i := range D {
		v := int64(modPos(r[i], p.Q)) //nolint:gosec // bounded modular residue < 2^50
		r0 := v & mask
		if r0 > p.Pow2DBy2 {
			r0 -= p.Pow2D
		}
		dst[i] = (v - r0) >> uint(p.DCompD)
	}
}

// mulModQCenteredForP computes (a * b) mod q in [-(q-1)/2, (q-1)/2].
func mulModQCenteredForP(a, b, q int64) int64 {
	return redC(int64(mulMod(modPos(a, q), modPos(b, q), uint64(q))), q) //nolint:gosec // q < 2^50
}

func polyDiv2QForP(dst, src *Poly, q int64) {
	polyDiv2QDispatch(dst, src, q)
}

func polyAddQForP(dst, a, b *Poly, q int64) {
	polyAddQDispatch(dst, a, b, q)
}

func polySubQForP(dst, a, b *Poly, q int64) {
	polySubQDispatch(dst, a, b, q)
}

func polyAddScaleQForP(dst *Poly, scale int64, src *Poly, q int64) {
	su := modPos(scale, q)
	qu := uint64(q) //nolint:gosec // q > 0
	for i := range D {
		if src[i] == 0 {
			continue
		}
		prod := mulMod(su, modPos(src[i], q), qu)
		dst[i] = redC(dst[i]+int64(prod), q) //nolint:gosec // bounded < 2^50
	}
}

// szAccumDyn holds one sparse Schwartz-Zippel accumulator sized for any ProfileParams.
type szAccumDyn struct {
	diag     []Poly // len = p.M1Ext
	betaCol0 []Poly // len = 2 * p.M1Ext
	betaCol1 []Poly // len = 2 * p.M1Ext
	r1       []Poly // len = nMany
	r0       Poly
}

// proveP2Scratch holds large per-call working buffers for P2 proving, kept in
// a bounded free-list channel (never wiped by GC) to reduce GC thrashing and
// stabilize latency CV under parallel load. Every secret field is explicitly
// cleared before returning to the channel.
type proveP2Scratch struct {
	s1         [M1Ext]Poly
	s1CRT      [M1Ext]CRTPoly
	s2         [M2]Poly
	s21CRT     [m2Prime]CRTPoly
	s3Flat     [nex * D]int64
	s4Flat     [NPrime * D]int64
	svRZ3      [Lambda][nex * D]int64
	bitsZ3     [16 * 2 * ((nex * D) >> 3)]byte
	bitsZ4     [16 * 2 * ((NPrime * D) >> 3)]byte
	vRpolCRTZ4 [Lambda][NPrime]CRTPoly
	y1         [M1Ext]Poly
	y2         [M2]Poly
	cs1        [M1Ext]Poly
	cs2        [M2]Poly

	sz1Diag     [Lambda / 2][M1Ext]Poly
	sz1BetaCol0 [Lambda / 2][idxY3]Poly
	sz1BetaCol1 [Lambda / 2][idxY3]Poly
	sz1R1       [Lambda / 2][nMany]Poly
	sz2Diag     [Lambda / 2][M1Ext]Poly
	sz2BetaCol0 [Lambda / 2][idxY3]Poly
	sz2BetaCol1 [Lambda / 2][idxY3]Poly
	sz2R1       [Lambda / 2][nMany]Poly

	r2Diag     [M1Ext]CRTPoly
	r2BetaCol0 [idxY3]CRTPoly
	r2BetaCol1 [idxY3]CRTPoly
	szBeta0CRT [Lambda / 2][idxY3]CRTPoly
	szBeta1CRT [Lambda / 2][idxY3]CRTPoly
	r1         [nMany]CRTPoly
	g1Vec      [nMany]CRTPoly
	sManyCRT   [nMany]CRTPoly
	y1CRT      [M1Ext]CRTPoly
	y21CRT     [m2Prime]CRTPoly
	yCRT       [nMany]CRTPoly
}

var proveP2ScratchCh = make(chan *proveP2Scratch, min(max(runtime.GOMAXPROCS(0), 1), 64))

func getProveP2Scratch() *proveP2Scratch {
	select {
	case sc := <-proveP2ScratchCh:
		return sc
	default:
		return new(proveP2Scratch)
	}
}

func putProveP2Scratch(sc *proveP2Scratch) {
	// Zero all secret-bearing arrays (including z1/z21, which leak witness
	// statistics if a Fiat-Shamir proof attempt is rejected or aborted) before
	// returning to the free-list.
	clear(sc.s1[:])
	clear(sc.s1CRT[:])
	clear(sc.s2[:])
	clear(sc.s21CRT[:])
	clear(sc.s3Flat[:])
	clear(sc.s4Flat[:])
	clear(sc.svRZ3[:])
	clear(sc.y1[:])
	clear(sc.y2[:])
	clear(sc.cs1[:])
	clear(sc.cs2[:])
	clear(sc.g1Vec[:])
	clear(sc.sManyCRT[:])
	clear(sc.y1CRT[:])
	clear(sc.y21CRT[:])
	clear(sc.yCRT[:])
	select {
	case proveP2ScratchCh <- sc:
	default:
	}
}

func newSZAccumDyn(p *ProfileParams, nMany int) szAccumDyn {
	return szAccumDyn{
		diag:     make([]Poly, p.M1Ext),
		betaCol0: make([]Poly, 2*p.M1Ext),
		betaCol1: make([]Poly, 2*p.M1Ext),
		r1:       make([]Poly, nMany),
	}
}

// ProveP1 generates a P1 LNP-tbox proof bound to ctx for the linear statement
// A*s + t = 0 (mod 12289) using the singleton P1 public parameters.
func ProveP1(A [][]Poly, t, s []Poly, ctx []byte) ([]byte, error) {
	return Prove(&P1Params, GetP1PublicParams(), A, t, s, ctx)
}

// ProveP2 generates a P2 LNP-tbox proof bound to ctx for the linear statement
// A*s + t = 0 (mod 12289) using the singleton 2-prime P2 public parameters.
func ProveP2(A [][]Poly, t, s []Poly, ctx []byte) ([]byte, error) {
	return proveInternal(&P2Params, nil, GetP2PublicParams(), nil, A, t, s, ctx)
}

// ProveP2Cached generates a P2 LNP-tbox proof bound to ctx using a precomputed
// read-only StmtCache (built with NewProverStmtCache so DsCRT, ODs, and
// HStateDs are already populated).
func ProveP2Cached(cache *StmtCache, t, s []Poly, ctx []byte) ([]byte, error) {
	if cache == nil || cache.DsCRT == nil || cache.HStateDs == nil {
		return nil, errors.New("lnp: nil or incomplete prover statement cache")
	}

	return proveInternal(&P2Params, nil, GetP2PublicParams(), cache, nil, t, s, ctx)
}

// maxRejIterations caps rejection-sampling loops so an inconsistent witness
// (e.g. A*s + t != 0 mod 12289) fails promptly instead of looping forever.
// With Profile128's ~1.04x (z3/z4) and ~1.45x (quad, Rej2=1) expected
// restarts, failure probability for an honest witness is negligible.
const maxRejIterations = 10000

// Prove generates an LNP-tbox proof for profile p and public parameters pp
// proving knowledge of short witness s (length p.M1) satisfying A*s + t = 0
// (mod 12289) and all profile norm/binary constraints, bound to context ctx.
// All secret witness and masking buffers are zeroized before return.
func Prove(p *ProfileParams, pp *PublicParams, A [][]Poly, t, s []Poly, ctx []byte) ([]byte, error) {
	return proveInternal(p, pp, nil, nil, A, t, s, ctx)
}

func proveInternal(p *ProfileParams, pp *PublicParams, ppP2 *PublicParamsP2, cache *StmtCache, A [][]Poly, t, s []Poly, ctx []byte) ([]byte, error) {
	if p == nil || (pp == nil && ppP2 == nil) {
		return nil, errors.New("lnp: nil profile or public parameters")
	}
	if cache == nil {
		if len(A) != p.NPrime {
			return nil, errors.Errorf("lnp: invalid matrix row count %d, want %d", len(A), p.NPrime)
		}
		for i := range A {
			if len(A[i]) != p.M1 {
				return nil, errors.Errorf("lnp: invalid matrix row %d length %d, want %d", i, len(A[i]), p.M1)
			}
		}
	}
	if len(t) != p.NPrime {
		return nil, errors.Errorf("lnp: invalid target length %d, want %d", len(t), p.NPrime)
	}
	if len(s) != p.M1 {
		return nil, errors.Errorf("lnp: invalid witness length %d, want %d", len(s), p.M1)
	}

	const (
		lOff3 = 256 / D // 4
		lOff4 = 256 / D // 4
		lOff  = lOff3 + lOff4
	)
	quadEvalL := p.L + lOff + 1
	quadManyL := quadEvalL + p.Lambda/2
	nEval := 2 * (p.M1Ext + quadEvalL)
	nMany := 2 * (p.M1Ext + quadManyL)
	m2Prime := p.M2 - p.KMSIS

	idxY3 := p.M1Ext * 2
	idxY4 := (p.M1Ext + lOff3) * 2
	idxBeta := (p.M1Ext + lOff) * 2
	idxG := (p.M1Ext + quadEvalL) * 2

	// Step 1: Build Ds = redp(redc(PInv * A, Q), u = redp(redc(PInv * t, Q),
	// hashArp, DsCRT, and oDs (or reuse cached read-only statement state).
	var dsCRT [][]CRTPoly
	var oDs [][]CRTPoly
	uPos := make([]Poly, p.NPrime)
	var autoPoly Poly
	defer func() {
		autoPoly = Poly{}
	}()
	var hashArp [32]byte

	for i := range p.NPrime {
		for k := range D {
			// Reduce t[i][k] mod ModP first so |p.PInv * t[i][k]| < 2^59 fits in int64.
			v := redC(p.PInv*redC(t[i][k], ModP), p.Q)
			uPos[i][k] = int64(modPos(v, p.Q)) //nolint:gosec // bounded < 2^50
		}
	}

	uBytes := (p.NPrime*D*p.Log2Q + 7) / 8
	uBuf := make([]byte, uBytes+1)
	uEnc := NewEncoder(uBuf)
	for i := range p.NPrime {
		uEnc.Urandom3(uPos[i][:], p.Q, p.Log2Q)
	}
	uWritten := uEnc.End()
	if uWritten < 0 {
		return nil, errors.New("lnp: encoding statement target u failed")
	}

	if cache != nil {
		dsCRT = make([][]CRTPoly, p.NPrime)
		oDs = make([][]CRTPoly, p.NPrime)
		for i := range p.NPrime {
			dsCRT[i] = cache.DsCRT[i][:]
			oDs[i] = cache.ODs[i][:]
		}
		hsArp := cache.HStateDs.Clone()
		hsArp.Absorb(uBuf[:uWritten])
		hsArp.Squeeze(hashArp[:])
	} else {
		ds := make([][]Poly, p.NPrime)
		dsCRT = make([][]CRTPoly, p.NPrime)
		oDs = make([][]CRTPoly, p.NPrime)
		for i := range p.NPrime {
			ds[i] = make([]Poly, p.M1)
			dsCRT[i] = make([]CRTPoly, p.M1)
			oDs[i] = make([]CRTPoly, p.M1)
			for j := range p.M1 {
				for k := range D {
					v := redC(p.PInv*redC(A[i][j][k], ModP), p.Q)
					ds[i][j][k] = int64(modPos(v, p.Q)) //nolint:gosec // bounded < 2^50
				}
				PolyToCRT(&dsCRT[i][j], &ds[i][j])
				PolyAuto(&autoPoly, &ds[i][j])
				PolyToCRT(&oDs[i][j], &autoPoly)
			}
		}

		dsBytes := (p.NPrime*p.M1*D*p.Log2Q + 7) / 8
		dsBuf := make([]byte, dsBytes+1)
		dsEnc := NewEncoder(dsBuf)
		for i := range p.NPrime {
			for j := range p.M1 {
				dsEnc.Urandom3(ds[i][j][:], p.Q, p.Log2Q)
			}
		}
		hsArp := NewShake128()
		hsArp.Absorb(dsBuf[:dsEnc.Offset()>>3])
		hsArp.Absorb(uBuf[:uWritten])
		hsArp.Squeeze(hashArp[:])
	}

	var p2sc *proveP2Scratch
	if p == &P2Params {
		p2sc = getProveP2Scratch()
		defer putProveP2Scratch(p2sc)
	}

	// Step 2: Build s1 = (s, upsilon) and verify binary/L2 witness constraints.
	var s1 []Poly
	var s1CRT []CRTPoly
	if p2sc != nil {
		s1 = p2sc.s1[:]
		s1CRT = p2sc.s1CRT[:]
		clear(s1[p.M1:])
	} else {
		s1 = make([]Poly, p.M1Ext)
		s1CRT = make([]CRTPoly, p.M1Ext)
		defer func() {
			clear(s1)
			clear(s1CRT)
		}()
	}
	copy(s1[:p.M1], s)

	for _, idx := range p.Ps {
		for j := range D {
			c := s1[idx][j]
			if c != 0 && c != 1 {
				return nil, errors.Errorf("lnp: non-binary witness coeff at poly %d coeff %d: %d", idx, j, c)
			}
		}
	}
	for g := range p.Z {
		var grpHi, grpLo uint64
		for _, idx := range p.Es[g] {
			hi, lo := l2SqrU128(s1[idx : idx+1])
			grpHi, grpLo = addU128(grpHi, grpLo, hi, lo)
		}
		if grpHi != 0 || grpLo > uint64(p.L2Bsq[g]) { //nolint:gosec // L2Bsq[g] > 0
			return nil, errors.Errorf("lnp: witness group %d exceeds L2 norm bound", g)
		}
		diff := uint64(p.L2Bsq[g]) - grpLo //nolint:gosec // bounded above
		for b := range p.Log2Q {
			if (diff>>uint(b))&1 != 0 {
				s1[p.M1+g][b] = 1
			}
		}
	}
	for i := range p.M1Ext {
		PolyToCRT(&s1CRT[i], &s1[i])
	}

	// Step 3: Draw fresh 32-byte prover randomness and sample s2 in [-Nu, Nu]^M2.
	var seed [32]byte
	var expseed [64]byte
	var expseed2 [96]byte
	defer func() {
		clear(seed[:])
		clear(expseed[:])
		clear(expseed2[:])
	}()
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, errors.Wrap(err, "lnp: reading prover randomness")
	}

	hs := NewShake128()
	hs.Absorb(seed[:])
	hs.Squeeze(expseed[:])
	var seedProto, seedSubproto [32]byte
	copy(seedProto[:], expseed[0:32])
	copy(seedSubproto[:], expseed[32:64])
	defer func() {
		clear(seedProto[:])
		clear(seedSubproto[:])
	}()

	var s2 []Poly
	var s21CRT []CRTPoly
	if p2sc != nil {
		s2 = p2sc.s2[:]
		s21CRT = p2sc.s21CRT[:]
	} else {
		s2 = make([]Poly, p.M2)
		s21CRT = make([]CRTPoly, m2Prime)
		defer func() {
			clear(s2)
			clear(s21CRT)
		}()
	}
	PolyvecUrandomBnd(s2[:p.M2], -Nu, Nu, seedProto, 1)
	for i := range m2Prime {
		PolyToCRT(&s21CRT[i], &s2[i])
	}

	// Step 4: __lnp_hash_pp_and_statement.
	var hash [32]byte
	hs = NewShake128()
	if ppP2 != nil {
		hs.Absorb(ppP2.PPSeed[:])
	} else {
		hs.Absorb(pp.PPSeed[:])
	}
	hs.Absorb(hashArp[:])
	if len(ctx) > 0 {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(ctx)))
		hs.Absorb(lenBuf[:])
		hs.Absorb(ctx)
	}
	hs.Squeeze(hash[:])

	// Step 5: abdlop_commit (L == 0): tA = A1*s1 + A2Prime*s21 + s22.
	tA1 := make([]Poly, p.KMSIS)
	tA2 := make([]Poly, p.KMSIS)
	defer clear(tA2)
	var tAPoly Poly
	defer func() {
		tAPoly = Poly{}
	}()
	for i := range p.KMSIS {
		var acc CRTPoly
		if ppP2 != nil {
			crtPolyDotAdd2PrimeMajor(&acc, ppP2.A1[0][i][:p.M1Ext], ppP2.A1[1][i][:p.M1Ext], s1CRT[:p.M1Ext])
			crtPolyDotAdd2PrimeMajor(&acc, ppP2.A2Prime[0][i][:m2Prime], ppP2.A2Prime[1][i][:m2Prime], s21CRT[:m2Prime])
			CRTFromPoly2(&tAPoly, &acc)
		} else {
			crtPolyDotAdd(&acc, pp.A1[i][:p.M1Ext], s1CRT[:p.M1Ext])
			crtPolyDotAdd(&acc, pp.A2Prime[i][:m2Prime], s21CRT[:m2Prime])
			CRTFromPolyForQ(&tAPoly, &acc, p.Q, p.PModQ, p.PpModQ)
		}
		for j := range D {
			tAPoly[j] = redC(tAPoly[j]+s2[m2Prime+i][j], p.Q)
		}
		dcompressPower2RoundForP(&tA1[i], &tAPoly, p)
		for j := range D {
			tA2[i][j] = redC(tAPoly[j]-(tA1[i][j]<<uint(p.DCompD)), p.Q)
		}
	}

	// Step 6: abdlop_hashcomm (L == 0).
	commLen := (p.KMSIS*D*(p.Log2Q-p.DCompD)+7)/8 + 1
	commBuf := make([]byte, commLen)
	commEnc := NewEncoder(commBuf)
	modTA1 := int64(1) << uint(p.Log2Q-p.DCompD)
	for i := range p.KMSIS {
		commEnc.Urandom3(tA1[i][:], modTA1, p.Log2Q-p.DCompD)
	}
	commWritten := commEnc.End()
	if commWritten < 0 {
		return nil, errors.New("lnp: encoding commitment failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(commBuf[:commWritten])
	hs.Squeeze(hash[:])

	// Step 7: Expand seedSubproto into (seedRej34, seedCont, seedCont2).
	hs = NewShake128()
	hs.Absorb(seedSubproto[:])
	hs.Squeeze(expseed2[:])
	var seedRej34, seedCont, seedCont2 [32]byte
	copy(seedRej34[:], expseed2[0:32])
	copy(seedCont[:], expseed2[32:64])
	copy(seedCont2[:], expseed2[64:96])
	defer func() {
		clear(seedRej34[:])
		clear(seedCont[:])
		clear(seedCont2[:])
	}()

	// Step 8: __lnp_tbox_compute_z34.
	// Build s3 (length p.Nex) and s4 (length p.NPrime).
	var s3Flat, s4Flat []int64
	if p2sc != nil {
		s3Flat = p2sc.s3Flat[:]
		s4Flat = p2sc.s4Flat[:]
	} else {
		s3Flat = make([]int64, p.Nex*D)
		s4Flat = make([]int64, p.NPrime*D)
		defer func() {
			clear(s3Flat)
			clear(s4Flat)
		}()
	}

	s3Off := 0
	for _, idx := range p.Ps {
		copy(s3Flat[s3Off*D:(s3Off+1)*D], s1[idx][:])
		s3Off++
	}
	for g := range p.Z {
		for _, idx := range p.Es[g] {
			copy(s3Flat[s3Off*D:(s3Off+1)*D], s1[idx][:])
			s3Off++
		}
	}
	for g := range p.Z {
		copy(s3Flat[s3Off*D:(s3Off+1)*D], s1[p.M1+g][:])
		s3Off++
	}

	var s4Poly Poly
	for i := range p.NPrime {
		var acc CRTPoly
		if ppP2 != nil {
			crtPolyDotAdd2(&acc, dsCRT[i][:p.M1], s1CRT[:p.M1])
			CRTFromPoly2(&s4Poly, &acc)
		} else {
			crtPolyDotAdd(&acc, dsCRT[i][:p.M1], s1CRT[:p.M1])
			CRTFromPolyForQ(&s4Poly, &acc, p.Q, p.PModQ, p.PpModQ)
		}
		for j := range D {
			s4Flat[i*D+j] = redC(s4Poly[j]+uPos[i][j], p.Q)
		}
	}
	s4Poly = Poly{}

	// Precompute BPrime[0..11] * s21 once (constant across all rejection loops).
	bS21 := make([]Poly, p.L+p.LExt)
	defer clear(bS21)
	for i := range p.L + p.LExt {
		var acc CRTPoly
		if ppP2 != nil {
			crtPolyDotAdd2PrimeMajor(&acc, ppP2.BPrime[0][i][:m2Prime], ppP2.BPrime[1][i][:m2Prime], s21CRT[:m2Prime])
			CRTFromPoly2(&bS21[i], &acc)
		} else {
			crtPolyDotAdd(&acc, pp.BPrime[i][:m2Prime], s21CRT[:m2Prime])
			CRTFromPolyForQ(&bS21[i], &acc, p.Q, p.PModQ, p.PpModQ)
		}
	}

	tB := make([]Poly, p.L+p.LExt)
	mVec := make([]Poly, p.L+p.LExt)
	var z3 [lOff3]Poly
	var z4 [lOff4]Poly
	var y3 [lOff3]Poly
	var y4 [lOff4]Poly
	var rs3 [lOff3]Poly
	var rs4 [lOff4]Poly
	defer func() {
		clear(mVec)
		clear(y3[:])
		clear(y4[:])
		clear(rs3[:])
		clear(rs4[:])
	}()

	var rstateRej, rstateSigns, rstateJL RNG
	defer func() {
		rstateRej.Wipe()
		rstateSigns.Wipe()
	}()
	rstateRej.Init(seedRej34, 0)
	rstateSigns.Init(seedRej34, 1)
	dom34 := uint32(2)
	var rbits [1]byte
	var betaPoly Poly
	defer func() {
		rbits[0] = 0
		betaPoly = Poly{}
	}()
	nrbits := 0
	rHalfBytes := (p.Nex * D) >> 3
	rBitsBuf := make([]byte, 2*rHalfBytes)
	rpHalfBytes := (p.NPrime * D) >> 3
	rpBitsBuf := make([]byte, 2*rpHalfBytes)
	tyBufLen := (9*D*p.Log2Q+7)/8 + 1
	tyBuf := make([]byte, tyBufLen)

	var cseed34 [32]byte
	z34Accepted := false
	for range maxRejIterations {
		// y3, ty3, beta3.
		polyvecGrandom(y3[:], p.Log2Stdev3, seedRej34, dom34)
		dom34++
		for i := range lOff3 {
			for j := range D {
				tB[i][j] = int64(modPos(y3[i][j]+bS21[i][j], p.Q)) //nolint:gosec // bounded < 2^50
			}
		}
		if nrbits == 0 {
			rstateSigns.Urandom(rbits[:])
			nrbits = 8
		}
		beta3 := int64(1 - 2*int((rbits[0]>>uint(8-nrbits))&1))
		nrbits--

		// y4, ty4, beta4 (patch 0010: refill rbits if exhausted).
		polyvecGrandom(y4[:], p.Log2Stdev4, seedRej34, dom34)
		dom34++
		for i := range lOff4 {
			for j := range D {
				tB[lOff3+i][j] = int64(modPos(y4[i][j]+bS21[lOff3+i][j], p.Q)) //nolint:gosec // bounded < 2^50
			}
		}
		if nrbits == 0 {
			rstateSigns.Urandom(rbits[:])
			nrbits = 8
		}
		beta4 := int64(1 - 2*int((rbits[0]>>uint(8-nrbits))&1))
		nrbits--

		// beta, tbeta.
		betaPoly = Poly{}
		betaPoly[0] = beta3
		betaPoly[D/2] = beta4
		for j := range D {
			tB[lOff][j] = int64(modPos(betaPoly[j]+bS21[lOff][j], p.Q)) //nolint:gosec // bounded < 2^50
		}

		// Encode ty3, ty4, tbeta and derive cseed34.
		tyEnc := NewEncoder(tyBuf)
		for i := range 9 {
			tyEnc.Urandom3(tB[i][:], p.Q, p.Log2Q)
		}
		tyWritten := tyEnc.End()
		if tyWritten < 0 {
			return nil, errors.New("lnp: encoding ty/tbeta failed")
		}
		hs = NewShake128()
		hs.Absorb(hash[:])
		hs.Absorb(tyBuf[:tyWritten])
		hs.Squeeze(cseed34[:])

		// Compute Rs3 and z3 = y3 + beta3 * R * s3.
		rstateJL.Init(cseed34, 0)
		for i := range 256 {
			if i > 0 {
				rstateJL.ReinitDom(cseed34, uint64(i))
			}
			rstateJL.Urandom(rBitsBuf)
			acc := dotFromBits(s3Flat, rBitsBuf[:rHalfBytes], rBitsBuf[rHalfBytes:])
			rs3[i/D][i%D] = acc
			z3[i/D][i%D] = y3[i/D][i%D] + beta3*acc
		}

		// Compute R'*s4 and z4 = y4 + beta4 * R' * s4.
		rstateJL.Init(cseed34, 256)
		for i := range 256 {
			if i > 0 {
				rstateJL.ReinitDom(cseed34, uint64(256+i))
			}
			rstateJL.Urandom(rpBitsBuf)
			acc := dotFromBits(s4Flat, rpBitsBuf[:rpHalfBytes], rpBitsBuf[rpHalfBytes:])
			rs4[i/D][i%D] = acc
			z4[i/D][i%D] = y4[i/D][i%D] + beta4*acc
		}

		// Bimodal rejection sampling for z3 and z4, plus verifier norm checks.
		if p.Rej3 != 0 && !RejBimodal(z3[:], rs3[:], p.ScM3, p.Stdev3Sq, &rstateRej) {
			continue
		}
		if p.Rej4 != 0 && !RejBimodal(z4[:], rs4[:], p.ScM4, p.Stdev4Sq, &rstateRej) {
			continue
		}
		z3Hi, z3Lo := l2SqrU128(z3[:])
		if !leU128(z3Hi, z3Lo, 0, uint64(p.Bz3sqr)) { //nolint:gosec // Bz3sqr > 0
			continue
		}
		z4OK := true
		for i := range z4 {
			if PolyLInf(&z4[i]) > p.Bz4 {
				z4OK = false

				break
			}
		}
		if !z4OK {
			continue
		}

		// Store y3, y4, beta into mVec.
		copy(mVec[0:lOff3], y3[:])
		copy(mVec[lOff3:lOff], y4[:])
		mVec[lOff] = betaPoly
		z34Accepted = true

		break
	}
	rbits[0] = 0
	if !z34Accepted {
		return nil, errors.New("lnp: z3/z4 rejection sampling exceeded iteration limit (inconsistent witness?)")
	}

	hash = cseed34
	hashr := hash

	// Step 9: __lnp_tbox_hash_z34.
	if err := hashZ34ForP(&hash, &z3, &z4, p); err != nil {
		return nil, err
	}

	// Step 10: Sample g (stored initially in h), compute tg = tB[9..10], hash tg.
	h := make([]Poly, p.Lambda/2)
	hMasked := false
	defer func() {
		if !hMasked {
			clear(h)
		}
	}()
	for i := range p.Lambda / 2 {
		urandomI64(h[i][:], p.Q, p.Log2Q, seedCont, uint64(i))
		h[i][0] = 0
		h[i][D/2] = 0
		mVec[quadEvalL+i] = h[i]
		for j := range D {
			tB[quadEvalL+i][j] = int64(modPos(h[i][j]+bS21[quadEvalL+i][j], p.Q)) //nolint:gosec // bounded < 2^50
		}
	}

	tgBufLen := ((p.Lambda/2)*D*p.Log2Q+7)/8 + 1
	tgBuf := make([]byte, tgBufLen)
	tgEnc := NewEncoder(tgBuf)
	for i := range p.Lambda / 2 {
		tgEnc.Urandom3(tB[quadEvalL+i][:], p.Q, p.Log2Q)
	}
	tgWritten := tgEnc.End()
	if tgWritten < 0 {
		return nil, errors.New("lnp: encoding tg failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(tgBuf[:tgWritten])
	hs.Squeeze(hash[:])

	// Step 11: Schwartz-Zippel accumulation into sz1[0..Lambda/2-1], sz2[0..Lambda/2-1].
	sz1 := make([]szAccumDyn, p.Lambda/2)
	sz2 := make([]szAccumDyn, p.Lambda/2)
	if p2sc != nil {
		clear(p2sc.sz1Diag[:])
		clear(p2sc.sz1BetaCol0[:])
		clear(p2sc.sz1BetaCol1[:])
		clear(p2sc.sz1R1[:])
		clear(p2sc.sz2Diag[:])
		clear(p2sc.sz2BetaCol0[:])
		clear(p2sc.sz2BetaCol1[:])
		clear(p2sc.sz2R1[:])
		for i := range Lambda / 2 {
			sz1[i] = szAccumDyn{
				diag:     p2sc.sz1Diag[i][:],
				betaCol0: p2sc.sz1BetaCol0[i][:],
				betaCol1: p2sc.sz1BetaCol1[i][:],
				r1:       p2sc.sz1R1[i][:],
			}
			sz2[i] = szAccumDyn{
				diag:     p2sc.sz2Diag[i][:],
				betaCol0: p2sc.sz2BetaCol0[i][:],
				betaCol1: p2sc.sz2BetaCol1[i][:],
				r1:       p2sc.sz2R1[i][:],
			}
		}
	} else {
		for i := range p.Lambda / 2 {
			sz1[i] = newSZAccumDyn(p, nMany)
			sz2[i] = newSZAccumDyn(p, nMany)
		}
	}

	szAccumulateBeta3ForP(sz1, sz2, hash, p, idxBeta)
	szAccumulateBeta4ForP(sz1, sz2, hash, p, idxBeta)
	szAccumulateUpsilonForP(sz1, sz2, hash, p)
	if p.NBin > 0 {
		szAccumulateBinForP(sz1, sz2, hash, p)
	}
	szAccumulateL2ForP(sz1, sz2, hash, p)
	szAccumulateZ4ForP(sz1, sz2, cache, p2sc, oDs, uPos, &z4, hash, hashr, p, idxY4, idxBeta)
	szAccumulateZ3ForP(sz1, sz2, p2sc, &z3, hash, hashr, p, idxY3)

	for i := range p.Lambda / 2 {
		szAutoForP(&sz1[i], &sz2[i], p, nEval)
	}

	// Step 12: Build s_many in CRT domain, evaluate h[i] = g[i] + evalEq(sz1[i], s_eval),
	// and finalize SZ equations.
	var sManyCRT []CRTPoly
	if p2sc != nil {
		sManyCRT = p2sc.sManyCRT[:]
		clear(sManyCRT)
	} else {
		sManyCRT = make([]CRTPoly, nMany)
		defer clear(sManyCRT)
	}
	for k := range p.M1Ext {
		sManyCRT[2*k] = s1CRT[k]
		CRTAuto(&sManyCRT[2*k+1], &s1CRT[k])
	}
	for k := range quadManyL {
		PolyToCRT(&sManyCRT[2*(p.M1Ext+k)], &mVec[k])
		CRTAuto(&sManyCRT[2*(p.M1Ext+k)+1], &sManyCRT[2*(p.M1Ext+k)])
	}

	for i := range p.Lambda / 2 {
		var b0Cache, b1Cache []CRTPoly
		if p2sc != nil {
			b0Cache = p2sc.szBeta0CRT[i][:]
			b1Cache = p2sc.szBeta1CRT[i][:]
		}
		ev := evalSZForP(&sz1[i], sManyCRT[:nEval], p, idxBeta, b0Cache, b1Cache)
		polyAddQForP(&h[i], &h[i], &ev, p.Q)
		if h[i][0] != 0 || h[i][D/2] != 0 {
			return nil, errors.Errorf("lnp: internal prover error: h[%d] coeff 0 or d/2 non-zero (%d, %d)", i, h[i][0], h[i][D/2])
		}
		polySubQForP(&sz1[i].r0, &sz1[i].r0, &h[i], p.Q)
		sz1[i].r1[idxG+2*i][0] = 1
	}
	hMasked = true

	// Step 13: __lnp_tbox_hash_h.
	if err := hashHForP(&hash, h, p); err != nil {
		return nil, err
	}

	// Step 14: lnp_quad_many_prove + lnp_quad_prove.
	var cPoly Poly
	var z1, z21 []Poly
	if p2sc != nil {
		// On the P2 path, quadManyProveForP writes z1 directly into p2sc.y1
		// and z21 into p2sc.y2[:m2Prime], avoiding redundant 65 KB copies.
		z1 = p2sc.y1[:]
		z21 = p2sc.y2[:m2Prime]
	} else {
		z1 = make([]Poly, p.M1Ext)
		z21 = make([]Poly, m2Prime)
	}
	hint := make([]Poly, p.KMSIS)

	if err := quadManyProveForP(
		&hash, pp, ppP2, p, p2sc, sz1, s1, s2, tA2, s1CRT, s21CRT, &bS21[quadManyL], sManyCRT, seedCont2,
		tB, &cPoly, z1, z21, hint,
		quadManyL, nMany, m2Prime, idxY3, idxBeta,
	); err != nil {
		return nil, err
	}

	// Step 15: Encode proof (lnp_tbox_encproof).
	return encProofForP(p, tB, h, tA1, &cPoly, hint, z1, z21, &z3, &z4)
}

func hashZ34ForP(hash *[32]byte, z3 *[4]Poly, z4 *[4]Poly, p *ProfileParams) error {
	var a3, a4 [4]Poly
	nbits := 0
	for i := range 4 {
		PolyRedC(&a3[i], &z3[i], p.Q)
		nbits += Grandom3NBits(a3[i][:], p.Log2Stdev3)
	}
	for i := range 4 {
		PolyRedC(&a4[i], &z4[i], p.Q)
		nbits += Grandom3NBits(a4[i][:], p.Log2Stdev4)
	}
	buf := make([]byte, nbits/8+2)
	enc := NewEncoder(buf)
	for i := range 4 {
		enc.Grandom3(a3[i][:], p.Log2Stdev3)
	}
	for i := range 4 {
		enc.Grandom3(a4[i][:], p.Log2Stdev4)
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

func hashHForP(hash *[32]byte, h []Poly, p *ProfileParams) error {
	hBufLen := ((p.Lambda/2)*D*p.Log2Q+7)/8 + 2
	buf := make([]byte, hBufLen)
	var tmp Poly
	enc := NewEncoder(buf)
	for i := range h {
		PolyRedP(&tmp, &h[i], p.Q)
		enc.Urandom3(tmp[:], p.Q, p.Log2Q)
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

func szAccumulateBeta3ForP(sz1, sz2 []szAccumDyn, seed [32]byte, p *ProfileParams, idxBeta int) {
	V := make([]int64, (D-1)*p.Lambda)
	urandomI64(V, p.Q, p.Log2Q, seed, 0)

	for i := 1; i < D; i++ {
		for j := range p.Lambda / 2 {
			c0 := div2ModQCentered(V[(i-1)*p.Lambda+2*j], p.Q)
			sz1[j].r1[idxBeta][i] = redC(sz1[j].r1[idxBeta][i]+c0, p.Q)
			sz1[j].r1[idxBeta+1][i] = redC(sz1[j].r1[idxBeta+1][i]+c0, p.Q)

			c1 := div2ModQCentered(V[(i-1)*p.Lambda+2*j+1], p.Q)
			sz2[j].r1[idxBeta][i] = redC(sz2[j].r1[idxBeta][i]+c1, p.Q)
			sz2[j].r1[idxBeta+1][i] = redC(sz2[j].r1[idxBeta+1][i]+c1, p.Q)
		}
	}
}

func szAccumulateBeta4ForP(sz1, sz2 []szAccumDyn, seed [32]byte, p *ProfileParams, idxBeta int) {
	V := make([]int64, (D-1)*p.Lambda)
	urandomI64(V, p.Q, p.Log2Q, seed, uint64(p.Lambda*(D-1))) //nolint:gosec // small non-negative domain separator

	for i := 1; i < D; i++ {
		var idx int
		if i < D/2 {
			idx = i + D/2
		} else {
			idx = i - D/2
		}
		for j := range p.Lambda / 2 {
			v0 := div2ModQCentered(V[(i-1)*p.Lambda+2*j], p.Q)
			v1 := div2ModQCentered(V[(i-1)*p.Lambda+2*j+1], p.Q)
			if i < D/2 {
				sz1[j].r1[idxBeta][idx] = redC(sz1[j].r1[idxBeta][idx]-v0, p.Q)
				sz1[j].r1[idxBeta+1][idx] = redC(sz1[j].r1[idxBeta+1][idx]+v0, p.Q)
				sz2[j].r1[idxBeta][idx] = redC(sz2[j].r1[idxBeta][idx]-v1, p.Q)
				sz2[j].r1[idxBeta+1][idx] = redC(sz2[j].r1[idxBeta+1][idx]+v1, p.Q)
			} else {
				sz1[j].r1[idxBeta][idx] = redC(sz1[j].r1[idxBeta][idx]+v0, p.Q)
				sz1[j].r1[idxBeta+1][idx] = redC(sz1[j].r1[idxBeta+1][idx]-v0, p.Q)
				sz2[j].r1[idxBeta][idx] = redC(sz2[j].r1[idxBeta][idx]+v1, p.Q)
				sz2[j].r1[idxBeta+1][idx] = redC(sz2[j].r1[idxBeta+1][idx]-v1, p.Q)
			}
		}
	}
}

func szAccumulateUpsilonForP(sz1, sz2 []szAccumDyn, seed [32]byte, p *ProfileParams) {
	V := make([]int64, p.Lambda)
	urandomI64(V, p.Q, p.Log2Q, seed, uint64(p.Lambda*2*(D-1))) //nolint:gosec // small non-negative domain separator

	for j := range p.Lambda / 2 {
		v0 := redC(V[2*j], p.Q)
		v1 := redC(V[2*j+1], p.Q)
		for u := range p.Z {
			k := p.M1 + u
			sz1[j].diag[k][0] = redC(sz1[j].diag[k][0]+v0, p.Q)
			sz2[j].diag[k][0] = redC(sz2[j].diag[k][0]+v1, p.Q)
			r1Idx := 2*k + 1
			for c := range D {
				sz1[j].r1[r1Idx][c] = redC(sz1[j].r1[r1Idx][c]-v0, p.Q)
				sz2[j].r1[r1Idx][c] = redC(sz2[j].r1[r1Idx][c]-v1, p.Q)
			}
		}
	}
}

func szAccumulateBinForP(sz1, sz2 []szAccumDyn, seed [32]byte, p *ProfileParams) {
	V := make([]int64, p.Lambda)
	urandomI64(V, p.Q, p.Log2Q, seed, uint64(p.Lambda*(2*(D-1)+1))) //nolint:gosec // small non-negative domain separator

	for j := range p.Lambda / 2 {
		v0 := redC(V[2*j], p.Q)
		v1 := redC(V[2*j+1], p.Q)
		for _, k := range p.Ps {
			sz1[j].diag[k][0] = redC(sz1[j].diag[k][0]+v0, p.Q)
			sz2[j].diag[k][0] = redC(sz2[j].diag[k][0]+v1, p.Q)
			r1Idx := 2*k + 1
			for c := range D {
				sz1[j].r1[r1Idx][c] = redC(sz1[j].r1[r1Idx][c]-v0, p.Q)
				sz2[j].r1[r1Idx][c] = redC(sz2[j].r1[r1Idx][c]-v1, p.Q)
			}
		}
	}
}

func szAccumulateL2ForP(sz1, sz2 []szAccumDyn, seed [32]byte, p *ProfileParams) {
	V := make([]int64, p.Lambda)
	domL2 := p.Lambda * (2*(D-1) + 2)
	var powB Poly

	for i := range p.Z {
		urandomI64(V, p.Q, p.Log2Q, seed, uint64(domL2+i)) //nolint:gosec // small non-negative domain separator

		powB = Poly{}
		B := p.L2Bsq[i]
		for b := range p.Log2Q {
			p2 := int64(1) << uint(b)
			if p2 <= B {
				powB[b] = p2
			}
		}
		PolyAuto(&powB, &powB)
		negB := redC(-B, p.Q)

		for j := range p.Lambda / 2 {
			v0 := redC(V[2*j], p.Q)
			v1 := redC(V[2*j+1], p.Q)

			for _, k := range p.Es[i] {
				sz1[j].diag[k][0] = redC(sz1[j].diag[k][0]+v0, p.Q)
				sz2[j].diag[k][0] = redC(sz2[j].diag[k][0]+v1, p.Q)
			}

			r1Idx := 2 * (p.M1 + i)
			polyAddScaleQForP(&sz1[j].r1[r1Idx], v0, &powB, p.Q)
			polyAddScaleQForP(&sz2[j].r1[r1Idx], v1, &powB, p.Q)

			sz1[j].r0[0] = redC(sz1[j].r0[0]+mulModQCenteredForP(v0, negB, p.Q), p.Q)
			sz2[j].r0[0] = redC(sz2[j].r0[0]+mulModQCenteredForP(v1, negB, p.Q), p.Q)
		}
	}
}

func szAccumulateZ4ForP(
	sz1, sz2 []szAccumDyn,
	cache *StmtCache,
	p2sc *proveP2Scratch,
	oDs [][]CRTPoly,
	u []Poly,
	z4 *[4]Poly,
	seed, rseed [32]byte,
	p *ProfileParams,
	idxY4, idxBeta int,
) {
	domZ4 := p.Lambda * (2*(D-1) + 2 + p.Z)
	V := make([][256]int64, p.Lambda)
	for k := range p.Lambda {
		dom := (uint64(domZ4) << 32) | uint64(k*256) //nolint:gosec // small non-negative domain separator
		urandomI64(V[k][:], p.Q, p.Log2Q, seed, dom)
	}

	ncols := p.NPrime * D
	halfBytes := ncols >> 3
	svR := make([][]int64, p.Lambda)
	for k := range p.Lambda {
		svR[k] = make([]int64, ncols)
	}
	var rng RNG
	rng.Init(rseed, 256)
	rowStride := 2 * halfBytes
	if p.Lambda == 4 {
		const rowBlock = 16
		var bitsBlock []byte
		if p2sc != nil {
			bitsBlock = p2sc.bitsZ4[:]
		} else {
			bitsBlock = make([]byte, rowBlock*rowStride)
		}
		for iBase := 0; iBase < 256; iBase += rowBlock {
			for b := range rowBlock {
				i := iBase + b
				if i > 0 {
					rng.ReinitDom(rseed, uint64(256+i))
				}
				rng.Urandom(bitsBlock[b*rowStride : (b+1)*rowStride])
			}
			szAcc4RowsBlock(
				svR[0], svR[1], svR[2], svR[3],
				bitsBlock, rowStride, halfBytes, 0, halfBytes,
				V[0][iBase:iBase+rowBlock], V[1][iBase:iBase+rowBlock],
				V[2][iBase:iBase+rowBlock], V[3][iBase:iBase+rowBlock],
			)
		}
	} else {
		rprimeRow := make([]int8, ncols)
		for i := range 256 {
			if i > 0 {
				rng.ReinitDom(rseed, uint64(256+i))
			}
			rng.BrandomK1(rprimeRow)
			for k := range p.Lambda {
				schal := V[k][i]
				acc := svR[k]
				for j := range ncols {
					acc[j] += schal * int64(rprimeRow[j])
				}
			}
		}
	}

	qu := uint64(p.Q) //nolint:gosec // q > 0
	isP2Q := p.Q == Q
	vRu := make([]int64, p.Lambda)
	vRpolCRT := make([][]CRTPoly, p.Lambda)
	var tmpPoly Poly
	for k := range p.Lambda {
		if p2sc != nil {
			vRpolCRT[k] = p2sc.vRpolCRTZ4[k][:]
		} else {
			vRpolCRT[k] = make([]CRTPoly, p.NPrime)
		}
		var dot uint64
		for row := range p.NPrime {
			base := row * D
			for j := range D {
				var vr int64
				if isP2Q {
					vr = remPosQ(svR[k][base+j])
				} else {
					vr = svR[k][base+j] % p.Q
				}
				prod := mulMod(modPos(vr, p.Q), modPos(u[row][j], p.Q), qu)
				dot = addMod(dot, prod, qu)

				val := div2ModQCentered(vr, p.Q)
				if j < D/2 {
					tmpPoly[j+D/2] = val //nolint:gosec // bounds guaranteed by loop invariants
				} else {
					tmpPoly[j-D/2] = -val //nolint:gosec // bounds guaranteed by loop invariants
				}
			}
			PolyToCRT(&vRpolCRT[k][row], &tmpPoly)
		}
		vRu[k] = int64(dot)
	}

	var z4Flat [256]int64
	for i := range 4 {
		copy(z4Flat[i*D:(i+1)*D], z4[i][:])
	}

	var accCRT CRTPoly
	var vRDsPoly Poly
	for k := range p.Lambda {
		var dst *szAccumDyn
		if k%2 == 0 {
			dst = &sz1[k/2]
		} else {
			dst = &sz2[k/2]
		}

		for col := range p.M1 {
			accCRT = CRTPoly{}
			if cache != nil {
				crtPolyDotAdd(&accCRT, vRpolCRT[k][:p.NPrime], cache.ODsT[col][:p.NPrime])
			} else {
				for row := range p.NPrime {
					CRTMulAdd(&accCRT, &vRpolCRT[k][row], &oDs[row][col])
				}
			}
			CRTFromPolyForQ(&vRDsPoly, &accCRT, p.Q, p.PModQ, p.PpModQ)
			r := 1 + 2*col
			polySubQForP(&dst.betaCol0[r], &dst.betaCol0[r], &vRDsPoly, p.Q)
			polyAddQForP(&dst.betaCol1[r], &dst.betaCol1[r], &vRDsPoly, p.Q)
		}

		for i := range 4 {
			r1Idx := idxY4 + 1 + 2*i
			for j := range D {
				dst.r1[r1Idx][j] = redC(dst.r1[r1Idx][j]+redC(V[k][i*D+j], p.Q), p.Q)
			}
		}

		vruScaled := div2ModQCentered(vRu[k], p.Q)
		dst.r1[idxBeta][D/2] = redC(dst.r1[idxBeta][D/2]-vruScaled, p.Q)
		dst.r1[idxBeta+1][D/2] = redC(dst.r1[idxBeta+1][D/2]+vruScaled, p.Q)

		var dotZ4 uint64
		for i := range 256 {
			prod := mulMod(modPos(z4Flat[i], p.Q), modPos(V[k][i], p.Q), qu)
			dotZ4 = addMod(dotZ4, prod, qu)
		}
		dst.r0[0] = redC(dst.r0[0]-int64(dotZ4), p.Q)
	}
}

func szAccumulateZ3ForP(
	sz1, sz2 []szAccumDyn,
	p2sc *proveP2Scratch,
	z3 *[4]Poly,
	seed, rseed [32]byte,
	p *ProfileParams,
	idxY3 int,
) {
	domZ3 := p.Lambda * (2*(D-1) + 2 + p.Z + 256)
	V := make([][256]int64, p.Lambda)
	for k := range p.Lambda {
		dom := (uint64(domZ3) << 32) | uint64(k*256) //nolint:gosec // small non-negative domain separator
		urandomI64(V[k][:], p.Q, p.Log2Q, seed, dom)
	}

	ncols := p.Nex * D
	halfBytes := ncols >> 3
	svR := make([][]int64, p.Lambda)
	if p2sc != nil {
		clear(p2sc.svRZ3[:])
		for k := range Lambda {
			svR[k] = p2sc.svRZ3[k][:]
		}
	} else {
		for k := range p.Lambda {
			svR[k] = make([]int64, ncols)
		}
	}

	var rng RNG
	rng.Init(rseed, 0)
	if p.Lambda == 4 {
		// Cache-block by 16 rows x 1024 cols (32 KB of svR per tile, L1D-resident).
		const rowBlock = 16
		const tileBytes = 128 // 1024 cols
		rowStride := 2 * halfBytes
		var bitsBlock []byte
		if p2sc != nil {
			bitsBlock = p2sc.bitsZ3[:]
		} else {
			bitsBlock = make([]byte, rowBlock*rowStride)
		}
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
					bitsBlock, rowStride, halfBytes, byteOff, chunk,
					V[0][iBase:iBase+rowBlock], V[1][iBase:iBase+rowBlock],
					V[2][iBase:iBase+rowBlock], V[3][iBase:iBase+rowBlock],
				)
			}
		}
	} else {
		rRow := make([]int8, ncols)
		for i := range 256 {
			if i > 0 {
				rng.ReinitDom(rseed, uint64(i))
			}
			rng.BrandomK1(rRow)
			for k := range p.Lambda {
				schal := V[k][i]
				acc := svR[k]
				for j := range ncols {
					acc[j] += schal * int64(rRow[j])
				}
			}
		}
	}

	var z3Flat [256]int64
	for i := range 4 {
		copy(z3Flat[i*D:(i+1)*D], z3[i][:])
	}

	s3ToS1 := make([]int, p.Nex)
	copy(s3ToS1[:p.NBin], p.Ps)
	off := p.NBin
	for g := range p.Z {
		copy(s3ToS1[off:off+len(p.Es[g])], p.Es[g])
		off += len(p.Es[g])
	}
	for u := range p.Z {
		s3ToS1[off+u] = p.M1 + u
	}

	qu := uint64(p.Q) //nolint:gosec // q > 0
	isP2Q := p.Q == Q
	var scaled Poly
	for k := range p.Lambda {
		var dst *szAccumDyn
		if k%2 == 0 {
			dst = &sz1[k/2]
		} else {
			dst = &sz2[k/2]
		}

		for idx := range p.Nex {
			base := idx * D
			if isP2Q {
				for j := range D {
					scaled[j] = div2ModQCentered(remPosQ(svR[k][base+j]), p.Q)
				}
			} else {
				for j := range D {
					scaled[j] = div2ModQCentered(svR[k][base+j]%p.Q, p.Q)
				}
			}
			r := 2*s3ToS1[idx] + 1
			polyAddQForP(&dst.betaCol0[r], &dst.betaCol0[r], &scaled, p.Q)
			polyAddQForP(&dst.betaCol1[r], &dst.betaCol1[r], &scaled, p.Q)
		}

		for i := range 4 {
			r1Idx := idxY3 + 1 + 2*i
			for j := range D {
				dst.r1[r1Idx][j] = redC(dst.r1[r1Idx][j]+redC(V[k][i*D+j], p.Q), p.Q)
			}
		}

		var dotZ3 uint64
		for i := range 256 {
			prod := mulMod(modPos(z3Flat[i], p.Q), modPos(V[k][i], p.Q), qu)
			dotZ3 = addMod(dotZ3, prod, qu)
		}
		dst.r0[0] = redC(dst.r0[0]-int64(dotZ3), p.Q)
	}
}

func szAutoForP(a1, a2 *szAccumDyn, p *ProfileParams, nEval int) {
	var t1, t2, t3 Poly

	for k := range p.M1Ext {
		PolyAuto(&t1, &a1.diag[k])
		polyAddQForP(&t1, &a1.diag[k], &t1, p.Q)
		polyLRot32(&t2, &a2.diag[k])
		polyAddQForP(&t1, &t1, &t2, p.Q)
		PolyAuto(&t3, &a2.diag[k])
		polyLRot32(&t3, &t3)
		polyAddQForP(&t1, &t1, &t3, p.Q)
		polyDiv2QForP(&a1.diag[k], &t1, p.Q)
	}

	for k := range p.M1Ext {
		even := 2 * k
		odd := 2*k + 1

		b0_1 := a1.betaCol0[odd]
		b1_1 := a1.betaCol1[odd]
		b0_2 := a2.betaCol0[odd]
		b1_2 := a2.betaCol1[odd]

		polyLRot32(&t2, &b0_2)
		polyAddQForP(&t1, &b0_1, &t2, p.Q)
		polyDiv2QForP(&a1.betaCol0[odd], &t1, p.Q)

		polyLRot32(&t2, &b1_2)
		polyAddQForP(&t1, &b1_1, &t2, p.Q)
		polyDiv2QForP(&a1.betaCol1[odd], &t1, p.Q)

		PolyAuto(&t1, &b1_1)
		PolyAuto(&t2, &b1_2)
		polyLRot32(&t2, &t2)
		polyAddQForP(&t1, &t1, &t2, p.Q)
		polyDiv2QForP(&a1.betaCol0[even], &t1, p.Q)

		PolyAuto(&t1, &b0_1)
		PolyAuto(&t2, &b0_2)
		polyLRot32(&t2, &t2)
		polyAddQForP(&t1, &t1, &t2, p.Q)
		polyDiv2QForP(&a1.betaCol1[even], &t1, p.Q)
	}

	for k := range nEval / 2 {
		even := 2 * k
		odd := 2*k + 1

		e1 := a1.r1[even]
		o1 := a1.r1[odd]
		e2 := a2.r1[even]
		o2 := a2.r1[odd]

		PolyAuto(&t1, &o1)
		polyAddQForP(&t1, &e1, &t1, p.Q)
		polyLRot32(&t2, &e2)
		polyAddQForP(&t1, &t1, &t2, p.Q)
		PolyAuto(&t3, &o2)
		polyLRot32(&t3, &t3)
		polyAddQForP(&t1, &t1, &t3, p.Q)
		polyDiv2QForP(&a1.r1[even], &t1, p.Q)

		PolyAuto(&t1, &e1)
		polyAddQForP(&t1, &o1, &t1, p.Q)
		polyLRot32(&t2, &o2)
		polyAddQForP(&t1, &t1, &t2, p.Q)
		PolyAuto(&t3, &e2)
		polyLRot32(&t3, &t3)
		polyAddQForP(&t1, &t1, &t3, p.Q)
		polyDiv2QForP(&a1.r1[odd], &t1, p.Q)
	}

	PolyAuto(&t1, &a1.r0)
	polyAddQForP(&t1, &a1.r0, &t1, p.Q)
	polyLRot32(&t2, &a2.r0)
	polyAddQForP(&t1, &t1, &t2, p.Q)
	PolyAuto(&t3, &a2.r0)
	polyLRot32(&t3, &t3)
	polyAddQForP(&t1, &t1, &t3, p.Q)
	polyDiv2QForP(&a1.r0, &t1, p.Q)
}

func evalSZForP(a *szAccumDyn, sEvalCRT []CRTPoly, p *ProfileParams, idxBeta int, b0Cache, b1Cache []CRTPoly) Poly {
	var acc, tmpCRT, b0Acc, b1Acc CRTPoly
	var tmpPoly, zeroPoly Poly

	PolyToCRT(&acc, &a.r0)
	for i := range sEvalCRT {
		if a.r1[i] == zeroPoly {
			continue
		}
		PolyToCRT(&tmpCRT, &a.r1[i])
		CRTMulAdd(&acc, &tmpCRT, &sEvalCRT[i])
	}

	for k := range p.M1Ext {
		if a.diag[k] != zeroPoly {
			var pair CRTPoly
			CRTMulAdd(&pair, &sEvalCRT[2*k], &sEvalCRT[2*k+1])
			diagToCRTDispatch(&tmpCRT, a.diag[k][0], a.diag[k][D/2])
			CRTMulAdd(&acc, &pair, &tmpCRT)
		}
	}
	if b0Cache != nil && b1Cache != nil {
		for r := range 2 * p.M1Ext {
			if a.betaCol0[r] != zeroPoly {
				PolyToCRT(&b0Cache[r], &a.betaCol0[r])
			} else {
				b0Cache[r] = CRTPoly{}
			}
			if a.betaCol1[r] != zeroPoly {
				PolyToCRT(&b1Cache[r], &a.betaCol1[r])
			} else {
				b1Cache[r] = CRTPoly{}
			}
		}
		crtPolyDotAdd(&b0Acc, sEvalCRT[:2*p.M1Ext], b0Cache[:2*p.M1Ext])
		crtPolyDotAdd(&b1Acc, sEvalCRT[:2*p.M1Ext], b1Cache[:2*p.M1Ext])
	} else {
		for r := range 2 * p.M1Ext {
			if a.betaCol0[r] != zeroPoly {
				PolyToCRT(&tmpCRT, &a.betaCol0[r])
				CRTMulAdd(&b0Acc, &sEvalCRT[r], &tmpCRT)
			}
			if a.betaCol1[r] != zeroPoly {
				PolyToCRT(&tmpCRT, &a.betaCol1[r])
				CRTMulAdd(&b1Acc, &sEvalCRT[r], &tmpCRT)
			}
		}
	}
	CRTFromPolyForQ(&tmpPoly, &b0Acc, p.Q, p.PModQ, p.PpModQ)
	PolyToCRT(&tmpCRT, &tmpPoly)
	CRTMulAdd(&acc, &tmpCRT, &sEvalCRT[idxBeta])

	CRTFromPolyForQ(&tmpPoly, &b1Acc, p.Q, p.PModQ, p.PpModQ)
	PolyToCRT(&tmpCRT, &tmpPoly)
	CRTMulAdd(&acc, &tmpCRT, &sEvalCRT[idxBeta+1])

	CRTFromPolyForQ(&tmpPoly, &acc, p.Q, p.PModQ, p.PpModQ)

	return tmpPoly
}

func mulSparseR2ForP(
	dst []CRTPoly,
	vec []CRTPoly,
	r2Diag []CRTPoly,
	r2BetaCol0, r2BetaCol1 []CRTPoly,
	r2B00, r2B01, r2B11 *CRTPoly,
	p *ProfileParams,
	idxBeta int,
) {
	var rowAcc CRTPoly
	var tmpPoly Poly
	// For P2 (Q=2^50+565), |(R2*s)[r]| < 2^71 and |y[r]| < 2^28 for r < 2*M1Ext,
	// so sum_{r<152} (R2*s)[r]*y[r] < 2^112 << P/2 (~2^149); intermediate mod-Q
	// CRTFromPoly+PolyToCRT round-trips on rows 0..151 are exact to elide.
	elideRoundTrip := p.Q == Q

	for k := range p.M1Ext {
		even := 2 * k
		odd := 2*k + 1

		rowAcc = CRTPoly{}
		CRTMulAdd(&rowAcc, &r2Diag[k], &vec[odd])
		CRTMulAdd(&rowAcc, &r2BetaCol0[even], &vec[idxBeta])
		CRTMulAdd(&rowAcc, &r2BetaCol1[even], &vec[idxBeta+1])
		if elideRoundTrip {
			dst[even] = rowAcc
		} else {
			CRTFromPolyForQ(&tmpPoly, &rowAcc, p.Q, p.PModQ, p.PpModQ)
			PolyToCRT(&dst[even], &tmpPoly)
		}

		rowAcc = CRTPoly{}
		CRTMulAdd(&rowAcc, &r2BetaCol0[odd], &vec[idxBeta])
		CRTMulAdd(&rowAcc, &r2BetaCol1[odd], &vec[idxBeta+1])
		if elideRoundTrip {
			dst[odd] = rowAcc
		} else {
			CRTFromPolyForQ(&tmpPoly, &rowAcc, p.Q, p.PModQ, p.PpModQ)
			PolyToCRT(&dst[odd], &tmpPoly)
		}
	}

	rowAcc = CRTPoly{}
	CRTMulAdd(&rowAcc, r2B00, &vec[idxBeta])
	CRTMulAdd(&rowAcc, r2B01, &vec[idxBeta+1])
	CRTFromPolyForQ(&tmpPoly, &rowAcc, p.Q, p.PModQ, p.PpModQ)
	PolyToCRT(&dst[idxBeta], &tmpPoly)

	rowAcc = CRTPoly{}
	CRTMulAdd(&rowAcc, r2B11, &vec[idxBeta+1])
	CRTFromPolyForQ(&tmpPoly, &rowAcc, p.Q, p.PModQ, p.PpModQ)
	PolyToCRT(&dst[idxBeta+1], &tmpPoly)
}

// polyToP0 converts src into prime-0 NTT domain (matching PolyToCRT's pi=0 slice).
func polyToP0(dst *[D]int64, src *Poly) {
	p0 := ModuliP[0]
	for j := range D {
		x := src[j]
		if x < 0 {
			x += p0
		}
		dst[j] = x
	}
	nttForwardDispatch(dst, 0)
}

// polyMulFromP0 computes exact small polynomial product dst = a * b mod (X^D+1)
// using a single 50-bit NTT prime p0 (exact when all result coeffs satisfy |c| < p0/2).
func polyMulFromP0(dst *Poly, aP0, bP0 *[D]int64) {
	var prod [D]int64
	crtPolyMAC(&prod, aP0, bP0, 0)
	var r [D]uint64
	nttInverseScaledDispatch(&r, &prod, 0, moduliINTTConstU[0])
	p0 := ModuliP[0]
	p0Half := (p0 - 1) >> 1
	for j := range D {
		x := int64(r[j]) //nolint:gosec // values are in [0, p0)
		if x > p0Half {
			x -= p0
		}
		dst[j] = x
	}
}

func quadManyProveForP(
	hash *[32]byte,
	pp *PublicParams,
	ppP2 *PublicParamsP2,
	p *ProfileParams,
	p2sc *proveP2Scratch,
	sz []szAccumDyn,
	s1, s2, tA2 []Poly,
	s1CRT, s21CRT []CRTPoly,
	bextS21 *Poly,
	sManyCRT []CRTPoly,
	seed [32]byte,
	tB []Poly,
	cOut *Poly,
	z1Out, z21Out, hintOut []Poly,
	quadManyL, nMany, m2Prime, idxY3, idxBeta int,
) error {
	numEqs := p.Lambda/2 + 2
	mu := make([]Poly, numEqs)
	muCRT := make([]CRTPoly, numEqs)
	for i := range numEqs {
		PolyUrandom(&mu[i], p.Q, p.Log2Q, *hash, uint64(i+1))
		PolyToCRT(&muCRT[i], &mu[i])
	}

	var r2Diag, r2BetaCol0, r2BetaCol1, r1 []CRTPoly
	if p2sc != nil {
		r2Diag = p2sc.r2Diag[:]
		r2BetaCol0 = p2sc.r2BetaCol0[:]
		r2BetaCol1 = p2sc.r2BetaCol1[:]
		r1 = p2sc.r1[:]
	} else {
		r2Diag = make([]CRTPoly, p.M1Ext)
		r2BetaCol0 = make([]CRTPoly, idxY3)
		r2BetaCol1 = make([]CRTPoly, idxY3)
		r1 = make([]CRTPoly, nMany)
	}
	var r2B00, r2B01, r2B11 CRTPoly
	var tmpCRT CRTPoly
	var tmpPoly Poly
	defer func() {
		tmpCRT = CRTPoly{}
		tmpPoly = Poly{}
	}()

	for k := range p.M1Ext {
		var acc CRTPoly
		for i := range p.Lambda / 2 {
			diagToCRTDispatch(&tmpCRT, sz[i].diag[k][0], sz[i].diag[k][D/2])
			CRTMulAdd(&acc, &muCRT[i], &tmpCRT)
		}
		CRTFromPolyForQ(&tmpPoly, &acc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&r2Diag[k], &tmpPoly)
	}

	for r := range idxY3 {
		var acc0, acc1 CRTPoly
		if p2sc != nil {
			for i := range p.Lambda / 2 {
				CRTMulAdd(&acc0, &muCRT[i], &p2sc.szBeta0CRT[i][r])
				CRTMulAdd(&acc1, &muCRT[i], &p2sc.szBeta1CRT[i][r])
			}
		} else {
			for i := range p.Lambda / 2 {
				PolyToCRT(&tmpCRT, &sz[i].betaCol0[r])
				CRTMulAdd(&acc0, &muCRT[i], &tmpCRT)
				PolyToCRT(&tmpCRT, &sz[i].betaCol1[r])
				CRTMulAdd(&acc1, &muCRT[i], &tmpCRT)
			}
		}
		CRTFromPolyForQ(&tmpPoly, &acc0, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&r2BetaCol0[r], &tmpPoly)
		CRTFromPolyForQ(&tmpPoly, &acc1, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&r2BetaCol1[r], &tmpPoly)
	}

	var b00Poly, b01Poly Poly
	mu2 := &mu[p.Lambda/2]
	mu3 := &mu[p.Lambda/2+1]
	for j := range D {
		diff := redC(mu2[j]-mu3[j], p.Q)
		sum := redC(mu2[j]+mu3[j], p.Q)
		b00Poly[j] = mulModQCenteredForP(p.Inv4, diff, p.Q)
		b01Poly[j] = mulModQCenteredForP(p.Inv2, sum, p.Q)
	}
	PolyToCRT(&r2B00, &b00Poly)
	PolyToCRT(&r2B01, &b01Poly)
	r2B11 = r2B00

	var zeroPoly Poly
	for idx := range nMany {
		var acc CRTPoly
		nonZero := false
		for i := range p.Lambda / 2 {
			if sz[i].r1[idx] != zeroPoly {
				PolyToCRT(&tmpCRT, &sz[i].r1[idx])
				CRTMulAdd(&acc, &muCRT[i], &tmpCRT)
				nonZero = true
			}
		}
		if nonZero {
			CRTFromPolyForQ(&tmpPoly, &acc, p.Q, p.PModQ, p.PpModQ)
			PolyToCRT(&r1[idx], &tmpPoly)
		} else {
			r1[idx] = CRTPoly{}
		}
	}

	// Precompute g1Vec = r1 + R2*s + R2^T*s once outside the rejection loop so
	// inside the loop g1 = <g1Vec, y> is a single dot product (1 CRTFromPoly).
	// Accumulate R2*s, R2^T*s, and r1 directly into g1Vec to avoid 534 KB of
	// intermediate r2sCRT/r2tsCRT scratch buffers.
	var g1Vec []CRTPoly
	if p2sc != nil {
		g1Vec = p2sc.g1Vec[:]
		clear(g1Vec)
	} else {
		g1Vec = make([]CRTPoly, nMany)
		defer clear(g1Vec)
	}
	{
		mulSparseR2ForP(g1Vec, sManyCRT, r2Diag, r2BetaCol0, r2BetaCol1, &r2B00, &r2B01, &r2B11, p, idxBeta)

		// Add R2^T * s into g1Vec:
		// - odd index 2*k+1 gets r2Diag[k] * s[2*k]
		// - idxBeta gets sum_{r<idxY3} r2BetaCol0[r]*s[r] + r2B00*s[idxBeta]
		// - idxBeta+1 gets sum_{r<idxY3} r2BetaCol1[r]*s[r] + r2B01*s[idxBeta] + r2B11*s[idxBeta+1]
		var b0Acc, b1Acc CRTPoly
		elideRoundTrip := p.Q == Q
		for k := range p.M1Ext {
			if elideRoundTrip {
				CRTMulAdd(&g1Vec[2*k+1], &r2Diag[k], &sManyCRT[2*k])
			} else {
				var acc CRTPoly
				CRTMulAdd(&acc, &r2Diag[k], &sManyCRT[2*k])
				CRTFromPolyForQ(&tmpPoly, &acc, p.Q, p.PModQ, p.PpModQ)
				PolyToCRT(&tmpCRT, &tmpPoly)
				CRTAdd(&g1Vec[2*k+1], &g1Vec[2*k+1], &tmpCRT)
			}
		}
		crtPolyDotAdd(&b0Acc, r2BetaCol0[:idxY3], sManyCRT[:idxY3])
		crtPolyDotAdd(&b1Acc, r2BetaCol1[:idxY3], sManyCRT[:idxY3])
		CRTMulAdd(&b0Acc, &r2B00, &sManyCRT[idxBeta])
		CRTFromPolyForQ(&tmpPoly, &b0Acc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTAdd(&g1Vec[idxBeta], &g1Vec[idxBeta], &tmpCRT)

		CRTMulAdd(&b1Acc, &r2B01, &sManyCRT[idxBeta])
		CRTMulAdd(&b1Acc, &r2B11, &sManyCRT[idxBeta+1])
		CRTFromPolyForQ(&tmpPoly, &b1Acc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTAdd(&g1Vec[idxBeta+1], &g1Vec[idxBeta+1], &tmpCRT)

		for i := range nMany {
			CRTAdd(&g1Vec[i], &g1Vec[i], &r1[i])
		}
	}

	// Precompute z1 squared norm bound matching lnp_quad_verify.
	baseZ1 := uint64(2 * p.M1Ext * D * 962) //nolint:gosec // small positive constant
	shiftZ1 := uint(2 * p.Log2Stdev1)
	numHi := baseZ1 >> (64 - shiftZ1)
	numLo := baseZ1 << shiftZ1
	bnd1Hi := numHi / 400
	remHi := numHi % 400
	bnd1Lo, _ := bits.Div64(remHi, numLo, 400)

	// Allocate working buffers and zeroize all secrets on exit.
	var y1, y2, cs1, cs2 []Poly
	var y1CRT, y21CRT, yCRT []CRTPoly
	if p2sc != nil {
		y1 = p2sc.y1[:]
		y2 = p2sc.y2[:]
		cs1 = p2sc.cs1[:]
		cs2 = p2sc.cs2[:]
		y1CRT = p2sc.y1CRT[:]
		y21CRT = p2sc.y21CRT[:]
		yCRT = p2sc.yCRT[:]
	} else {
		y1 = make([]Poly, p.M1Ext)
		y2 = make([]Poly, p.M2)
		cs1 = make([]Poly, p.M1Ext)
		cs2 = make([]Poly, p.M2)
		y1CRT = make([]CRTPoly, p.M1Ext)
		y21CRT = make([]CRTPoly, m2Prime)
		yCRT = make([]CRTPoly, nMany)
		defer func() {
			clear(y1)
			clear(y2)
			clear(cs1)
			clear(cs2)
			clear(y1CRT)
			clear(y21CRT)
			clear(yCRT)
		}()
	}
	w1 := make([]Poly, p.KMSIS)
	w0 := make([]Poly, p.KMSIS)
	var yseed [32]byte
	defer func() {
		clear(w0)
		clear(yseed[:])
	}()

	var rngQuad RNG
	defer rngQuad.Wipe()
	rngQuad.Init(seed, 0)
	rngQuad.Urandom(yseed[:])

	// Precompute prime-0 NTT of s22 and tA2 once outside the rejection loop
	// (s1CRT[i][0] and s21CRT[i][0] are already in prime-0 NTT domain).
	s22P0 := make([][D]int64, p.KMSIS)
	tA2P0 := make([][D]int64, p.KMSIS)
	defer func() {
		clear(s22P0)
		clear(tA2P0)
	}()
	for i := range p.KMSIS {
		polyToP0(&s22P0[i], &s2[m2Prime+i])
		polyToP0(&tA2P0[i], &tA2[i])
	}

	chalBufLen := (2*p.Log2Q*D+p.Log2M*D*p.KMSIS+7)/8 + 1
	chalBuf := make([]byte, chalBufLen)
	dom := uint32(0)
	var wPoly, g1Poly, tPoly, vPoly, cPoly, ctA2 Poly
	defer func() {
		wPoly = Poly{}
		g1Poly = Poly{}
		ctA2 = Poly{}
	}()
	var cP0 [D]int64
	var cseed [32]byte

	isP2Q := p.Q == Q
	quadAccepted := false
	for range maxRejIterations {
		polyvecGrandom(y1, p.Log2Stdev1, yseed, dom)
		dom++
		polyvecGrandom(y2, p.Log2Stdev2, yseed, dom)
		dom++

		for i := range p.M1Ext {
			PolyToCRT(&y1CRT[i], &y1[i])
		}
		if isP2Q {
			for i := range m2Prime {
				PolyToCRT2(&y21CRT[i], &y2[i])
			}
		} else {
			for i := range m2Prime {
				PolyToCRT(&y21CRT[i], &y2[i])
			}
		}

		// w = A1*y1 + A2Prime*y21 + y22, decompose into (w1, w0).
		// For P2 (Q=2^50+565), |A1*y1 + A2Prime*y21| < 2^91 << (p0*p1-p0)/2 (~2^98.9),
		// so exact 2-prime CRT (crtPolyDotAdd2 + CRTFromPoly2) is bit-exact.
		for i := range p.KMSIS {
			var acc CRTPoly
			if ppP2 != nil {
				crtPolyDotAdd2PrimeMajor(&acc, ppP2.A1[0][i][:p.M1Ext], ppP2.A1[1][i][:p.M1Ext], y1CRT[:p.M1Ext])
				crtPolyDotAdd2PrimeMajor(&acc, ppP2.A2Prime[0][i][:m2Prime], ppP2.A2Prime[1][i][:m2Prime], y21CRT[:m2Prime])
				CRTFromPoly2(&wPoly, &acc)
			} else if isP2Q {
				crtPolyDotAdd2(&acc, pp.A1[i][:p.M1Ext], y1CRT[:p.M1Ext])
				crtPolyDotAdd2(&acc, pp.A2Prime[i][:m2Prime], y21CRT[:m2Prime])
				CRTFromPoly2(&wPoly, &acc)
			} else {
				crtPolyDotAdd(&acc, pp.A1[i][:p.M1Ext], y1CRT[:p.M1Ext])
				crtPolyDotAdd(&acc, pp.A2Prime[i][:m2Prime], y21CRT[:m2Prime])
				CRTFromPolyForQ(&wPoly, &acc, p.Q, p.PModQ, p.PpModQ)
			}
			for j := range D {
				wPoly[j] = redC(wPoly[j]+y2[m2Prime+i][j], p.Q)
			}
			dcompressDecomposeForP(&w1[i], &w0[i], &wPoly, p)
		}

		// Build y = (<y1>, -<BPrime_*y21>) in CRT domain.
		for k := range p.M1Ext {
			yCRT[2*k] = y1CRT[k]
			CRTAuto(&yCRT[2*k+1], &y1CRT[k])
		}
		for k := range quadManyL {
			var acc CRTPoly
			if ppP2 != nil {
				crtPolyDotAdd2PrimeMajor(&acc, ppP2.BPrime[0][k][:m2Prime], ppP2.BPrime[1][k][:m2Prime], y21CRT[:m2Prime])
				CRTFromPoly2(&tmpPoly, &acc)
			} else if isP2Q {
				crtPolyDotAdd2(&acc, pp.BPrime[k][:m2Prime], y21CRT[:m2Prime])
				CRTFromPoly2(&tmpPoly, &acc)
			} else {
				crtPolyDotAdd(&acc, pp.BPrime[k][:m2Prime], y21CRT[:m2Prime])
				CRTFromPolyForQ(&tmpPoly, &acc, p.Q, p.PModQ, p.PpModQ)
			}
			for j := range D {
				tmpPoly[j] = -tmpPoly[j]
			}
			PolyToCRT(&yCRT[2*(p.M1Ext+k)], &tmpPoly)
			CRTAuto(&yCRT[2*(p.M1Ext+k)+1], &yCRT[2*(p.M1Ext+k)])
		}

		// g1 = <g1Vec, y> = r1*y + s*(R2y) + y*(R2s).
		var g1Acc CRTPoly
		crtPolyDotAdd(&g1Acc, g1Vec[:nMany], yCRT[:nMany])
		CRTFromPolyForQ(&g1Poly, &g1Acc, p.Q, p.PModQ, p.PpModQ)

		// t = g1 + bextprime * s21 (mod Q, in [0, Q)).
		for j := range D {
			tPoly[j] = int64(modPos(g1Poly[j]+bextS21[j], p.Q)) //nolint:gosec // bounded < 2^50
		}
		tB[quadManyL] = tPoly

		// v = y*(R2y) + bextprime*y21 (mod Q, in [0, Q)), factored directly:
		//   y^T*R2*y = sum_k (y[2k]*y[2k+1])*r2Diag[k]
		//            + y[idxBeta]   * (sum_r y[r]*r2BetaCol0[r] + r2B00*y[idxBeta] + r2B01*y[idxBeta+1])
		//            + y[idxBeta+1] * (sum_r y[r]*r2BetaCol1[r] + r2B11*y[idxBeta+1])
		var vAcc, b0Acc, b1Acc CRTPoly
		for k := range p.M1Ext {
			var pair CRTPoly
			CRTMulAdd(&pair, &yCRT[2*k], &yCRT[2*k+1])
			CRTMulAdd(&vAcc, &pair, &r2Diag[k])
		}
		crtPolyDotAdd(&b0Acc, yCRT[:idxY3], r2BetaCol0[:idxY3])
		crtPolyDotAdd(&b1Acc, yCRT[:idxY3], r2BetaCol1[:idxY3])
		CRTMulAdd(&b0Acc, &r2B00, &yCRT[idxBeta])
		CRTMulAdd(&b0Acc, &r2B01, &yCRT[idxBeta+1])
		CRTFromPolyForQ(&tmpPoly, &b0Acc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&vAcc, &tmpCRT, &yCRT[idxBeta])

		CRTMulAdd(&b1Acc, &r2B11, &yCRT[idxBeta+1])
		CRTFromPolyForQ(&tmpPoly, &b1Acc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&vAcc, &tmpCRT, &yCRT[idxBeta+1])

		if ppP2 != nil {
			CRTFromPoly(&vPoly, &vAcc)
			var bpAcc CRTPoly
			crtPolyDotAdd2PrimeMajor(&bpAcc, ppP2.BPrime[0][quadManyL][:m2Prime], ppP2.BPrime[1][quadManyL][:m2Prime], y21CRT[:m2Prime])
			CRTFromPoly2(&tmpPoly, &bpAcc)
			for j := range D {
				vPoly[j] = remPosQ(vPoly[j] + tmpPoly[j])
			}
		} else if isP2Q {
			CRTFromPoly(&vPoly, &vAcc)
			var bpAcc CRTPoly
			crtPolyDotAdd2(&bpAcc, pp.BPrime[quadManyL][:m2Prime], y21CRT[:m2Prime])
			CRTFromPoly2(&tmpPoly, &bpAcc)
			for j := range D {
				vPoly[j] = remPosQ(vPoly[j] + tmpPoly[j])
			}
		} else {
			crtPolyDotAdd(&vAcc, pp.BPrime[quadManyL][:m2Prime], y21CRT[:m2Prime])
			CRTFromPolyForQ(&vPoly, &vAcc, p.Q, p.PModQ, p.PpModQ)
			PolyRedP(&vPoly, &vPoly, p.Q)
		}

		// Encode (t, v, w1) and derive challenge c.
		chalEnc := NewEncoder(chalBuf)
		chalEnc.Urandom3(tPoly[:], p.Q, p.Log2Q)
		chalEnc.Urandom3(vPoly[:], p.Q, p.Log2Q)
		for i := range p.KMSIS {
			chalEnc.Urandom3(w1[i][:], p.M, p.Log2M)
		}
		chalWritten := chalEnc.End()
		if chalWritten < 0 {
			return errors.New("lnp: encoding challenge transcript failed")
		}

		hs := NewShake128()
		hs.Absorb(hash[:])
		hs.Absorb(chalBuf[:chalWritten])
		hs.Squeeze(cseed[:])

		PolyUrandomAutostable(&cPoly, Omega, OmegaBits, cseed, 0)
		polyToP0(&cP0, &cPoly)

		// cs1 = c * s1, z1 = y1 + cs1; cs2 = c * s2, z2 = y2 + cs2.
		for i := range p.M1Ext {
			polyMulFromP0(&cs1[i], &cP0, &s1CRT[i][0])
			for j := range D {
				y1[i][j] += cs1[i][j]
			}
		}
		for i := range m2Prime {
			polyMulFromP0(&cs2[i], &cP0, &s21CRT[i][0])
			for j := range D {
				y2[i][j] += cs2[i][j]
			}
		}
		for i := range p.KMSIS {
			polyMulFromP0(&cs2[m2Prime+i], &cP0, &s22P0[i])
			for j := range D {
				y2[m2Prime+i][j] += cs2[m2Prime+i][j]
			}
		}

		// Rejection 1 (standard).
		if p.Rej1 == 1 && !RejStandard(y1, cs1, p.ScM1, p.Stdev1Sq, &rngQuad) {
			continue
		}
		// Rejection 2 (patch 0010: one-time rejection for Rej2 == 2).
		if p.Rej2 == 1 && !RejStandard(y2, cs2, p.ScM2, p.Stdev2Sq, &rngQuad) {
			continue
		}
		if p.Rej2 == 2 && !RejOnetime(y2, cs2, p.ScM2, p.Stdev2Sq, &rngQuad) {
			continue
		}

		// z22 = y22 - c*tA2 - w0.
		for i := range p.KMSIS {
			polyMulFromP0(&ctA2, &cP0, &tA2P0[i])
			for j := range D {
				y2[m2Prime+i][j] -= ctA2[j] + w0[i][j]
			}
		}

		// Check ||z2||_2^2 <= Bsq and ||z1||_2^2 <= bnd1.
		z2Hi, z2Lo := l2SqrU128(y2)
		if !leU128(z2Hi, z2Lo, 0, p.Bsq) {
			continue
		}
		z1Hi, z1Lo := l2SqrU128(y1)
		if !leU128(z1Hi, z1Lo, bnd1Hi, bnd1Lo) {
			continue
		}

		quadAccepted = true

		break
	}
	if !quadAccepted {
		return errors.New("lnp: quad rejection sampling exceeded iteration limit")
	}

	*hash = cseed
	*cOut = cPoly
	if p2sc == nil {
		copy(z1Out, y1)
		copy(z21Out, y2[:m2Prime])
	}

	var rPoly Poly
	defer func() {
		rPoly = Poly{}
	}()
	for i := range p.KMSIS {
		z22 := &y2[m2Prime+i]
		for j := range D {
			rPoly[j] = redC(p.Gamma*w1[i][j]-z22[j], p.Q)
		}
		DCompressMakeGhint(&hintOut[i], z22, &rPoly, p)
	}

	return nil
}

func encProofForP(
	p *ProfileParams,
	tB, h, tA1 []Poly,
	c *Poly,
	hint, z1, z21 []Poly,
	z3, z4 *[4]Poly,
) ([]byte, error) {
	buf := make([]byte, p.MaxProofLen)
	enc := NewEncoder(buf)
	var tmp Poly

	for i := range tB {
		PolyRedP(&tmp, &tB[i], p.Q)
		enc.Urandom3(tmp[:], p.Q, p.Log2Q)
	}
	for i := range h {
		PolyRedP(&tmp, &h[i], p.Q)
		enc.Urandom3(tmp[:], p.Q, p.Log2Q)
	}

	modTA1 := int64(1) << uint(p.Log2Q-p.DCompD)
	for i := range tA1 {
		PolyRedP(&tmp, &tA1[i], p.Q)
		enc.Urandom3(tmp[:], modTA1, p.Log2Q-p.DCompD)
	}

	const modC = 2*Omega + 1
	PolyRedP(&tmp, c, modC)
	enc.Urandom3(tmp[:], modC, OmegaBits)

	for i := range hint {
		enc.Ghint3(hint[i][:])
	}
	for i := range z1 {
		PolyRedC(&tmp, &z1[i], p.Q)
		enc.Grandom3(tmp[:], p.Log2Stdev1)
	}
	for i := range z21 {
		PolyRedC(&tmp, &z21[i], p.Q)
		enc.Grandom3(tmp[:], p.Log2Stdev2)
	}
	for i := range z3 {
		PolyRedC(&tmp, &z3[i], p.Q)
		enc.Grandom3(tmp[:], p.Log2Stdev3)
	}
	for i := range z4 {
		PolyRedC(&tmp, &z4[i], p.Q)
		enc.Grandom3(tmp[:], p.Log2Stdev4)
	}

	written := enc.End()
	if written < 0 || enc.Err() != nil {
		return nil, errors.New("lnp: proof encoding overflow")
	}

	return buf[:written], nil
}
