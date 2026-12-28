/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"encoding/binary"
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// dcompressUseGhintForP applies hint y to r under profile p (matching
// lazer's dcompress_use_ghint in dcompress.c).
func dcompressUseGhintForP(dst, y, r *Poly, p *ProfileParams) {
	var r0 Poly
	dcompressDecomposeForP(dst, &r0, r, p)
	for i := range D {
		dst[i] = int64(modPos(dst[i]+y[i], p.M)) //nolint:gosec // bounded modular residue < p.M < 2^32
	}
}

// VerifyP1 verifies a Profile128 P1 issuance proof (8x21 statement over R_p)
// bound to ctx against statement matrix A and target vector t.
//
// VerifyP1 leaves VerifyP2 completely untouched and enforces all LNP-tbox
// soundness and canonical-decoding invariants (lazer patches 0001, 0006-0009).
func VerifyP1(A [][]Poly, t []Poly, proof, ctx []byte) error {
	return VerifyProfile(&P1Params, GetP1PublicParams(), A, t, proof, ctx)
}

// VerifyProfile verifies an LNP-tbox proof for arbitrary ProfileParams p and
// read-only PublicParams pp against statement (A, t) and context ctx.
func VerifyProfile(p *ProfileParams, pp *PublicParams, A [][]Poly, t []Poly, proof, ctx []byte) error {
	if p == nil || pp == nil {
		return errors.New("lnp: nil profile or public params")
	}
	if len(A) != p.NPrime || len(t) != p.NPrime {
		return errors.Errorf("lnp: invalid statement rows (%d, %d), want %d", len(A), len(t), p.NPrime)
	}
	for i := range p.NPrime {
		if len(A[i]) != p.M1 {
			return errors.Errorf("lnp: invalid statement row %d cols %d, want %d", i, len(A[i]), p.M1)
		}
	}
	if len(proof) == 0 || len(proof) > p.MaxProofLen {
		return errors.Errorf("lnp: invalid proof length %d", len(proof))
	}

	m2PrimeP := p.M2 - p.KMSIS
	quadEvalLP := p.L + loffTotal + 1
	quadManyLP := quadEvalLP + p.Lambda/2
	nEvalP := 2 * (p.M1Ext + quadEvalLP)
	nManyP := 2 * (p.M1Ext + quadManyLP)
	idxY3P := p.M1Ext * 2
	idxY4P := (p.M1Ext + loff3) * 2
	idxBetaP := (p.M1Ext + loffTotal) * 2
	idxGP := (p.M1Ext + quadEvalLP) * 2

	// Step 1: Build Ds = redp(redc(PInv * A, q), q) and u = redp(redc(PInv * t, q), q)
	// and compute hash_arp = SHAKE128(enc(Ds) || enc_end(u)).
	ds := make([][]Poly, p.NPrime)
	oDs := make([][]CRTPoly, p.NPrime)
	var autoPoly Poly
	for i := range p.NPrime {
		ds[i] = make([]Poly, p.M1)
		oDs[i] = make([]CRTPoly, p.M1)
		for j := range p.M1 {
			for k := range D {
				v := redC(p.PInv*redC(A[i][j][k], ModP), p.Q)
				ds[i][j][k] = int64(modPos(v, p.Q)) //nolint:gosec // bounded modular residue < p.Q
			}
			PolyAuto(&autoPoly, &ds[i][j])
			PolyToCRT(&oDs[i][j], &autoPoly)
		}
	}

	u := make([]Poly, p.NPrime)
	for i := range p.NPrime {
		for k := range D {
			v := redC(p.PInv*redC(t[i][k], ModP), p.Q)
			u[i][k] = int64(modPos(v, p.Q)) //nolint:gosec // bounded modular residue < p.Q
		}
	}

	dsBytes := (p.NPrime * p.M1 * D * p.Log2Q) / 8
	dsBuf := make([]byte, dsBytes+1)
	dsEnc := NewEncoder(dsBuf)
	for i := range p.NPrime {
		for j := range p.M1 {
			dsEnc.Urandom3(ds[i][j][:], p.Q, p.Log2Q)
		}
	}
	if dsEnc.Err() != nil || dsEnc.Offset()%8 != 0 {
		return errors.New("lnp: encoding statement matrix Ds failed")
	}

	uBufLen := (p.NPrime*D*p.Log2Q+7)/8 + 1
	uBuf := make([]byte, uBufLen)
	uEnc := NewEncoder(uBuf)
	for i := range p.NPrime {
		uEnc.Urandom3(u[i][:], p.Q, p.Log2Q)
	}
	uWritten := uEnc.End()
	if uWritten < 0 {
		return errors.New("lnp: encoding target vector u failed")
	}

	var hashArp [32]byte
	hsArp := NewShake128()
	hsArp.Absorb(dsBuf[:dsEnc.Offset()>>3])
	hsArp.Absorb(uBuf[:uWritten])
	hsArp.Squeeze(hashArp[:])

	// Step 2: Canonically decode proof (no trailing bytes allowed).
	tB := make([]Poly, p.L+p.LExt)
	h := make([]Poly, p.Lambda/2)
	tA1 := make([]Poly, p.KMSIS)
	var c Poly
	hint := make([]Poly, p.KMSIS)
	z1 := make([]Poly, p.M1Ext)
	z21 := make([]Poly, m2PrimeP)
	var z3 [loff3]Poly
	var z4 [loff4]Poly

	if err := decProofForP(proof, p, tB, h, tA1, &c, hint, z1, z21, &z3, &z4); err != nil {
		return err
	}

	for i := range h {
		PolyRedC(&h[i], &h[i], p.Q)
	}
	PolyRedC(&c, &c, p.Q)
	for i := range z1 {
		PolyRedC(&z1[i], &z1[i], p.Q)
	}
	for i := range z21 {
		PolyRedC(&z21[i], &z21[i], p.Q)
	}
	for i := range z3 {
		PolyRedC(&z3[i], &z3[i], p.Q)
	}
	for i := range z4 {
		PolyRedC(&z4[i], &z4[i], p.Q)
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

	// Step 4: abdlop_hashcomm (tA1).
	tA1Bits := p.Log2Q - p.DCompD
	modTA1 := int64(1) << uint(tA1Bits)
	commLen := (p.KMSIS*D*tA1Bits+7)/8 + 1
	commBuf := make([]byte, commLen)
	commEnc := NewEncoder(commBuf)
	for i := range p.KMSIS {
		commEnc.Urandom3(tA1[i][:], modTA1, tA1Bits)
	}
	commWritten := commEnc.End()
	if commWritten < 0 {
		return errors.New("lnp: encoding commitment failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(commBuf[:commWritten])
	hs.Squeeze(hash[:])

	// Step 5: Check z3 and z4 norm bounds BEFORE hashZ34ForP (prevents ~67 MB
	// allocation DoS from adversarial huge z3/z4 coefficients).
	z3Hi, z3Lo := l2SqrU128(z3[:])
	if !leU128(z3Hi, z3Lo, 0, uint64(p.Bz3sqr)) { //nolint:gosec // Bz3sqr > 0
		return errors.New("lnp: z3 norm bound check failed")
	}
	for i := range z4 {
		if PolyLInf(&z4[i]) > p.Bz4 {
			return errors.New("lnp: z4 norm bound check failed")
		}
	}

	// Absorb ty3, ty4, tbeta (tB[0..quadEvalLP-1]).
	tyBufLen := (quadEvalLP*D*p.Log2Q+7)/8 + 1
	tyBuf := make([]byte, tyBufLen)
	tyEnc := NewEncoder(tyBuf)
	for i := range quadEvalLP {
		tyEnc.Urandom3(tB[i][:], p.Q, p.Log2Q)
	}
	tyWritten := tyEnc.End()
	if tyWritten < 0 {
		return errors.New("lnp: encoding ty/tbeta failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(tyBuf[:tyWritten])
	hs.Squeeze(hash[:])

	// Save rseed (before absorbing z3, z4) for JL matrices R, R'.
	hashr := hash

	// Step 6: Absorb z3, z4 (patch 0006).
	if err := hashZ34ForP(&hash, &z3, &z4, p); err != nil {
		return err
	}

	// Step 7: Check h's constant and middle coefficients are zero.
	for i := range h {
		if h[i][0] != 0 || h[i][D/2] != 0 {
			return errors.New("lnp: h constant or middle coefficient non-zero")
		}
	}

	// Step 8: Absorb tg = tB[quadEvalLP .. quadManyLP-1].
	tgBufLen := ((p.Lambda/2)*D*p.Log2Q+7)/8 + 1
	tgBuf := make([]byte, tgBufLen)
	tgEnc := NewEncoder(tgBuf)
	for i := range p.Lambda / 2 {
		tgEnc.Urandom3(tB[quadEvalLP+i][:], p.Q, p.Log2Q)
	}
	tgWritten := tgEnc.End()
	if tgWritten < 0 {
		return errors.New("lnp: encoding tg failed")
	}
	hs = NewShake128()
	hs.Absorb(hash[:])
	hs.Absorb(tgBuf[:tgWritten])
	hs.Squeeze(hash[:])

	// Early norm checks on z1, z21, and hint before CRT contractions.
	baseZ1 := uint64(2 * p.M1Ext * D * 962) //nolint:gosec // small positive constants
	shiftZ1 := uint(2 * p.Log2Stdev1)
	numHi := baseZ1 >> (64 - shiftZ1)
	numLo := baseZ1 << shiftZ1
	bnd1Hi := numHi / 400
	remHi := numHi % 400
	bnd1Lo, _ := bits.Div64(remHi, numLo, 400)

	z1Hi, z1Lo := l2SqrU128(z1)
	if !leU128(z1Hi, z1Lo, bnd1Hi, bnd1Lo) {
		return errors.New("lnp: z1 norm bound check failed")
	}
	z21Hi, z21Lo := l2SqrU128(z21)
	if !leU128(z21Hi, z21Lo, 0, uint64(p.Bsq)) { //nolint:gosec // Bsq > 0
		return errors.New("lnp: z21 norm bound check failed")
	}
	for i := range p.KMSIS {
		if PolyLInf(&hint[i]) > p.M {
			return errors.New("lnp: hint norm bound check failed")
		}
	}

	// Step 9: Schwartz-Zippel accumulation (reusing prove.go's *ForP helpers,
	// which enforce patches 0006, 0007, 0008 and handle NBin == 0 / Z == 2).
	sz1 := make([]szAccumDyn, p.Lambda/2)
	sz2 := make([]szAccumDyn, p.Lambda/2)
	for i := range p.Lambda / 2 {
		sz1[i] = newSZAccumDyn(p, nManyP)
		sz2[i] = newSZAccumDyn(p, nManyP)
	}

	szAccumulateBeta3ForP(sz1, sz2, hash, p, idxBetaP)
	szAccumulateBeta4ForP(sz1, sz2, hash, p, idxBetaP)
	szAccumulateUpsilonForP(sz1, sz2, hash, p)
	if p.NBin > 0 {
		szAccumulateBinForP(sz1, sz2, hash, p)
	}
	szAccumulateL2ForP(sz1, sz2, hash, p)
	szAccumulateZ4ForP(sz1, sz2, nil, nil, oDs, u, &z4, hash, hashr, p, idxY4P, idxBetaP)
	szAccumulateZ3ForP(sz1, sz2, nil, &z3, hash, hashr, p, idxY3P)

	for i := range p.Lambda / 2 {
		szAutoForP(&sz1[i], &sz2[i], p, nEvalP)
		polySubQForP(&sz1[i].r0, &sz1[i].r0, &h[i], p.Q)
		sz1[i].r1[idxGP+2*i][0] = 1
	}

	// Step 10: Absorb h (patch 0006).
	if err := hashHForP(&hash, h, p); err != nil {
		return err
	}

	// Step 11: lnp_quad_many_verify + lnp_quad_verify (including patch 0009).
	return quadManyVerifyForP(&hash, p, pp, sz1, &c, z1, z21, hint, tA1, tB, quadManyLP, nManyP, idxBetaP)
}

func decProofForP(
	proof []byte,
	p *ProfileParams,
	tB, h, tA1 []Poly,
	c *Poly,
	hint, z1, z21 []Poly,
	z3 *[loff3]Poly,
	z4 *[loff4]Poly,
) error {
	dec := NewDecoder(proof)
	for i := range tB {
		if err := dec.Urandom3(tB[i][:], p.Q, p.Log2Q); err != nil {
			return errors.Wrap(err, "lnp: decoding tB")
		}
	}
	for i := range h {
		if err := dec.Urandom3(h[i][:], p.Q, p.Log2Q); err != nil {
			return errors.Wrap(err, "lnp: decoding h")
		}
	}
	tA1Bits := p.Log2Q - p.DCompD
	modTA1 := int64(1) << uint(tA1Bits)
	for i := range tA1 {
		if err := dec.Urandom3(tA1[i][:], modTA1, tA1Bits); err != nil {
			return errors.Wrap(err, "lnp: decoding tA1")
		}
	}
	if err := dec.Urandom3(c[:], 2*Omega+1, OmegaBits); err != nil {
		return errors.Wrap(err, "lnp: decoding c")
	}
	PolyRedC(c, c, 2*Omega+1)

	for i := range hint {
		if err := dec.Ghint3(hint[i][:]); err != nil {
			return errors.Wrap(err, "lnp: decoding hint")
		}
	}
	for i := range z1 {
		if err := dec.Grandom3(z1[i][:], p.Log2Stdev1); err != nil {
			return errors.Wrap(err, "lnp: decoding z1")
		}
	}
	for i := range z21 {
		if err := dec.Grandom3(z21[i][:], p.Log2Stdev2); err != nil {
			return errors.Wrap(err, "lnp: decoding z21")
		}
	}
	for i := range z3 {
		if err := dec.Grandom3(z3[i][:], p.Log2Stdev3); err != nil {
			return errors.Wrap(err, "lnp: decoding z3")
		}
	}
	for i := range z4 {
		if err := dec.Grandom3(z4[i][:], p.Log2Stdev4); err != nil {
			return errors.Wrap(err, "lnp: decoding z4")
		}
	}
	if err := dec.End(); err != nil {
		return errors.Wrap(err, "lnp: decoding proof end marker")
	}
	off := dec.Offset()
	if off%8 != 0 || (off>>3) != len(proof) {
		return errors.Errorf("lnp: trailing bytes in proof (%d bits vs %d bytes)", off, len(proof))
	}

	return nil
}

func quadManyVerifyForP(
	hash *[32]byte,
	p *ProfileParams,
	pp *PublicParams,
	sz []szAccumDyn,
	c *Poly,
	z1, z21, hint, tA1, tB []Poly,
	quadManyLP, nManyP, idxBetaP int,
) error {
	m2PrimeP := p.M2 - p.KMSIS
	numEqs := p.Lambda/2 + 2

	mu := make([]Poly, numEqs)
	muCRT := make([]CRTPoly, numEqs)
	for i := range numEqs {
		PolyUrandom(&mu[i], p.Q, p.Log2Q, *hash, uint64(i+1))
		PolyToCRT(&muCRT[i], &mu[i])
	}

	var tmpCRT CRTPoly
	var tmpPoly, zeroPoly Poly

	// r0 = sum_m mu[m]*sz[m].r0 - mu[Lambda/2] - mu[Lambda/2+1].
	var r0 Poly
	{
		var acc CRTPoly
		for m := range p.Lambda / 2 {
			PolyToCRT(&tmpCRT, &sz[m].r0)
			CRTMulAdd(&acc, &muCRT[m], &tmpCRT)
		}
		CRTFromPolyForQ(&r0, &acc, p.Q, p.PModQ, p.PpModQ)
		polySubQForP(&r0, &r0, &mu[p.Lambda/2], p.Q)
		polySubQForP(&r0, &r0, &mu[p.Lambda/2+1], p.Q)
	}

	// Beta^2 - 1 quadratic coefficients.
	var r2B00, r2B01 CRTPoly
	var b00Poly, b01Poly Poly
	muBeta0 := &mu[p.Lambda/2]
	muBeta1 := &mu[p.Lambda/2+1]
	for j := range D {
		diff := redC(muBeta0[j]-muBeta1[j], p.Q)
		sum := redC(muBeta0[j]+muBeta1[j], p.Q)
		b00Poly[j] = div2ModQCentered(div2ModQCentered(diff, p.Q), p.Q)
		b01Poly[j] = div2ModQCentered(sum, p.Q)
	}
	PolyToCRT(&r2B00, &b00Poly)
	PolyToCRT(&r2B01, &b01Poly)

	// Convert z1, auto(z1), z21, c, c<<DCompD, tA1, tB to 3-prime CRT.
	z1CRT := make([]CRTPoly, p.M1Ext)
	autoZ1CRT := make([]CRTPoly, p.M1Ext)
	for i := range p.M1Ext {
		PolyToCRT(&z1CRT[i], &z1[i])
		CRTAuto(&autoZ1CRT[i], &z1CRT[i])
	}
	z21CRT := make([]CRTPoly, m2PrimeP)
	for i := range m2PrimeP {
		PolyToCRT(&z21CRT[i], &z21[i])
	}

	var cCRT, cShiftCRT CRTPoly
	PolyToCRT(&cCRT, c)
	var cShift Poly
	for j := range D {
		cShift[j] = c[j] << uint(p.DCompD)
	}
	PolyToCRT(&cShiftCRT, &cShift)

	tA1CRT := make([]CRTPoly, p.KMSIS)
	for i := range p.KMSIS {
		PolyToCRT(&tA1CRT[i], &tA1[i])
	}
	tBCRT := make([]CRTPoly, p.L+p.LExt)
	for i := range p.L + p.LExt {
		PolyToCRT(&tBCRT[i], &tB[i])
	}

	// 1. Recover w1: tmp1 = A1*z1 + A2prime*z21 - (c << D)*tA1 (3-prime CRT).
	tmp1 := make([]Poly, p.KMSIS)
	w1 := make([]Poly, p.KMSIS)
	for i := range p.KMSIS {
		var acc, ct CRTPoly
		crtPolyDotAdd(&acc, pp.A1[i][:p.M1Ext], z1CRT)
		crtPolyDotAdd(&acc, pp.A2Prime[i][:m2PrimeP], z21CRT)
		CRTMulAdd(&ct, &cShiftCRT, &tA1CRT[i])
		CRTSub(&acc, &acc, &ct)
		CRTFromPolyForQ(&tmp1[i], &acc, p.Q, p.PModQ, p.PpModQ)
		dcompressUseGhintForP(&w1[i], &hint[i], &tmp1[i], p)
	}

	// 2. Recover f = c*tB[quadManyLP] - Bprime[quadManyLP]*z21.
	var fPoly Poly
	{
		var acc, bz CRTPoly
		CRTMulAdd(&acc, &cCRT, &tBCRT[quadManyLP])
		crtPolyDotAdd(&bz, pp.BPrime[quadManyLP][:m2PrimeP], z21CRT)
		CRTSub(&acc, &acc, &bz)
		CRTFromPolyForQ(&fPoly, &acc, p.Q, p.PModQ, p.PpModQ)
	}

	// 3. Build z (length nManyP) in 3-prime CRT domain.
	zCRT := make([]CRTPoly, nManyP)
	for i := range p.M1Ext {
		zCRT[2*i] = z1CRT[i]
		zCRT[2*i+1] = autoZ1CRT[i]
	}
	for i := range quadManyLP {
		var acc, bz CRTPoly
		CRTMulAdd(&acc, &cCRT, &tBCRT[i])
		crtPolyDotAdd(&bz, pp.BPrime[i][:m2PrimeP], z21CRT)
		CRTSub(&acc, &acc, &bz)
		CRTFromPolyForQ(&tmpPoly, &acc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&zCRT[2*(p.M1Ext+i)], &tmpPoly)
		CRTAuto(&zCRT[2*(p.M1Ext+i)+1], &zCRT[2*(p.M1Ext+i)])
	}

	// 4. Compute v = z^T*R2*z + c*(r1*z + c*r0) - f.
	var vPoly Poly
	{
		var r0CRT, t1Acc CRTPoly
		PolyToCRT(&r0CRT, &r0)
		CRTMulAdd(&t1Acc, &cCRT, &r0CRT)
		for m := range p.Lambda / 2 {
			var dotAcc CRTPoly
			for idx := range nManyP {
				if sz[m].r1[idx] == zeroPoly {
					continue
				}
				PolyToCRT(&tmpCRT, &sz[m].r1[idx])
				CRTMulAdd(&dotAcc, &tmpCRT, &zCRT[idx])
			}
			CRTFromPolyForQ(&tmpPoly, &dotAcc, p.Q, p.PModQ, p.PpModQ)
			PolyToCRT(&tmpCRT, &tmpPoly)
			CRTMulAdd(&t1Acc, &muCRT[m], &tmpCRT)
		}
		CRTFromPolyForQ(&tmpPoly, &t1Acc, p.Q, p.PModQ, p.PpModQ)

		var vAcc CRTPoly
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&vAcc, &cCRT, &tmpCRT)
		CRTFromPolyForQ(&vPoly, &vAcc, p.Q, p.PModQ, p.PpModQ)
		polySubQForP(&vPoly, &vPoly, &fPoly, p.Q)
	}

	// z^T * R2 * z.
	{
		zPairCRT := make([]CRTPoly, p.M1Ext)
		for k := range p.M1Ext {
			CRTMulAdd(&zPairCRT[k], &zCRT[2*k], &zCRT[2*k+1])
		}

		var quadAcc CRTPoly
		for m := range p.Lambda / 2 {
			var szAcc, b0Acc, b1Acc CRTPoly
			for k := range p.M1Ext {
				a, b := sz[m].diag[k][0], sz[m].diag[k][D/2]
				if a == 0 && b == 0 {
					continue
				}
				diagToCRTDispatch(&tmpCRT, a, b)
				CRTMulAdd(&szAcc, &zPairCRT[k], &tmpCRT)
			}
			for r := range 2 * p.M1Ext {
				if sz[m].betaCol0[r] != zeroPoly {
					PolyToCRT(&tmpCRT, &sz[m].betaCol0[r])
					CRTMulAdd(&b0Acc, &zCRT[r], &tmpCRT)
				}
				if sz[m].betaCol1[r] != zeroPoly {
					PolyToCRT(&tmpCRT, &sz[m].betaCol1[r])
					CRTMulAdd(&b1Acc, &zCRT[r], &tmpCRT)
				}
			}
			CRTFromPolyForQ(&tmpPoly, &b0Acc, p.Q, p.PModQ, p.PpModQ)
			PolyToCRT(&tmpCRT, &tmpPoly)
			CRTMulAdd(&szAcc, &tmpCRT, &zCRT[idxBetaP])

			CRTFromPolyForQ(&tmpPoly, &b1Acc, p.Q, p.PModQ, p.PpModQ)
			PolyToCRT(&tmpCRT, &tmpPoly)
			CRTMulAdd(&szAcc, &tmpCRT, &zCRT[idxBetaP+1])

			CRTFromPolyForQ(&tmpPoly, &szAcc, p.Q, p.PModQ, p.PpModQ)
			PolyToCRT(&tmpCRT, &tmpPoly)
			CRTMulAdd(&quadAcc, &muCRT[m], &tmpCRT)
		}

		// Beta^2 - 1 quadratic terms.
		var rowAcc CRTPoly
		CRTMulAdd(&rowAcc, &r2B00, &zCRT[idxBetaP])
		CRTMulAdd(&rowAcc, &r2B01, &zCRT[idxBetaP+1])
		CRTFromPolyForQ(&tmpPoly, &rowAcc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&quadAcc, &zCRT[idxBetaP], &tmpCRT)

		rowAcc = CRTPoly{}
		CRTMulAdd(&rowAcc, &r2B00, &zCRT[idxBetaP+1])
		CRTFromPolyForQ(&tmpPoly, &rowAcc, p.Q, p.PModQ, p.PpModQ)
		PolyToCRT(&tmpCRT, &tmpPoly)
		CRTMulAdd(&quadAcc, &zCRT[idxBetaP+1], &tmpCRT)

		CRTFromPolyForQ(&tmpPoly, &quadAcc, p.Q, p.PModQ, p.PpModQ)
		polyAddQForP(&vPoly, &vPoly, &tmpPoly, p.Q)
	}

	// 5. Recover challenge c2 from (t, v, w1).
	var tRedp, vRedp Poly
	PolyRedP(&tRedp, &tB[quadManyLP], p.Q)
	PolyRedP(&vRedp, &vPoly, p.Q)

	chalBufLen := (2*p.Log2Q*D+p.Log2M*D*p.KMSIS+7)/8 + 1
	chalBuf := make([]byte, chalBufLen)
	chalEnc := NewEncoder(chalBuf)
	chalEnc.Urandom3(tRedp[:], p.Q, p.Log2Q)
	chalEnc.Urandom3(vRedp[:], p.Q, p.Log2Q)
	for i := range p.KMSIS {
		chalEnc.Urandom3(w1[i][:], p.M, p.Log2M)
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
	z22 := make([]Poly, p.KMSIS)
	for i := range p.KMSIS {
		for j := range D {
			z22[i][j] = redC(tmp1[i][j]-p.Gamma*w1[i][j], p.Q)
		}
	}
	z22Hi, z22Lo := l2SqrU128(z22)
	z21Hi, z21Lo := l2SqrU128(z21)
	z2Hi, z2Lo := addU128(z22Hi, z22Lo, z21Hi, z21Lo)
	if !leU128(z2Hi, z2Lo, 0, uint64(p.Bsq)) { //nolint:gosec // Bsq > 0
		return errors.New("lnp: z2 norm bound check failed")
	}

	*hash = cseed

	return nil
}
