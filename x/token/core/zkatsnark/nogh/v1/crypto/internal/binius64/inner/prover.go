// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package inner

import (
	"math/bits"
	"slices"
	"sync"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

var (
	skipGFNIOnce sync.Once
	skipGFNIMats [64][8]uint64 // [u][byteIdx] 8x8 GF(2) affine matrices for VGF2P8AFFINEQB
	skipGFNIOK   bool
)

func getSkipGFNIMatrices() (*[64][8]uint64, bool) {
	skipGFNIOnce.Do(func() {
		rev := make(map[field.B128]uint8, 256)
		for b := range 256 {
			rev[field.FromB8(uint8(b))] = uint8(b)
		}
		andDom := NewB8Subspace(7)
		shiftDom := NewB8Subspace(6)
		ok := true
		for u := range 64 {
			lag := evalNativeLagrange(shiftDom, andDom.Points[64+u])
			for j := range 8 {
				var m uint64
				for t := range 8 {
					lb, found := rev[lag[8*j+t]]
					if !found {
						ok = false

						break
					}
					// VGF2P8AFFINEQB byte r (0..7) computes output bit (7-r) as parity(row_r & x).
					for b := range 8 {
						if (lb>>uint(b))&1 != 0 {
							r := 7 - b
							m |= uint64(1) << uint(8*r+t)
						}
					}
				}
				skipGFNIMats[u][j] = m
			}
		}
		skipGFNIOK = ok
	})

	return &skipGFNIMats, skipGFNIOK
}

func splitWordsToBytePlanes(words []uint64, nPadded int) [8][]byte {
	flat := make([]byte, 8*nPadded)
	var planes [8][]byte
	for j := range 8 {
		planes[j] = flat[j*nPadded : (j+1)*nPadded]
	}
	for k, w := range words {
		planes[0][k] = byte(w)       //nolint:gosec // intentional byte-plane extraction
		planes[1][k] = byte(w >> 8)  //nolint:gosec // intentional byte-plane extraction
		planes[2][k] = byte(w >> 16) //nolint:gosec // intentional byte-plane extraction
		planes[3][k] = byte(w >> 24) //nolint:gosec // intentional byte-plane extraction
		planes[4][k] = byte(w >> 32) //nolint:gosec // intentional byte-plane extraction
		planes[5][k] = byte(w >> 40) //nolint:gosec // intentional byte-plane extraction
		planes[6][k] = byte(w >> 48) //nolint:gosec // intentional byte-plane extraction
		planes[7][k] = byte(w >> 56)
	}

	return planes
}

// ProverChannel is the inner IOP prover channel implemented by spartan's ZKWrappedProverChannel.
type ProverChannel interface {
	SendOracle(elems []field.B128) (int, error)
	SendOne(v field.B128) error
	SendMany(vs []field.B128) error
	SendPublicClaim(v field.B128) error
	Sample() field.B128
	SampleMany(n int) []field.B128
	ProveOracleRelation(oracleID int, transparentTable []field.B128, claim field.B128) error
}

// buildByteLUT8 builds 8 x 256 subset-sum lookup tables for evaluating a 64-bit word against a
// 64-element B128 weight vector (len(weights) == 64).
func buildByteLUT8(weights []field.B128) [8][256]field.B128 {
	var tables [8][256]field.B128
	for k := range 8 {
		tables[k][0] = field.Zero
		for bit := range 8 {
			stride := 1 << uint(bit)
			w := weights[8*k+bit]
			for j := range stride {
				tables[k][j+stride] = tables[k][j].Add(w)
			}
		}
	}

	return tables
}

func evalWordLUT8(tables *[8][256]field.B128, w uint64) field.B128 {
	if w == 0 {
		return field.Zero
	}

	return tables[0][w&0xff].
		Add(tables[1][(w>>8)&0xff]).
		Add(tables[2][(w>>16)&0xff]).
		Add(tables[3][(w>>24)&0xff]).
		Add(tables[4][(w>>32)&0xff]).
		Add(tables[5][(w>>40)&0xff]).
		Add(tables[6][(w>>48)&0xff]).
		Add(tables[7][w>>56])
}

func evalNativeLagrange(sub *BinarySubspace, z field.B128) []field.B128 {
	n := len(sub.Points)
	out := make([]field.B128, n)
	prefix := field.One
	for i := range n {
		out[i] = prefix
		prefix = prefix.Mul(z.Add(sub.Points[i]))
	}
	suffix := sub.Weight
	for i := n - 1; i >= 0; i-- {
		out[i] = out[i].Mul(suffix)
		suffix = suffix.Mul(z.Add(sub.Points[i]))
	}

	return out
}

// evalShiftBitMatrix builds the 64x64 bit-indicator matrix for shift s:
// entry (i, j) is 1 iff output bit i reads input bit j under shift s.
func evalShiftOutputBit(s cs.Shift, outBit int) (inBit int, ok bool) {
	amt := int(s.Amount)
	switch s.Variant {
	case cs.ShiftSll:
		j := outBit - amt
		if j >= 0 && j < 64 {
			return j, true
		}

		return 0, false
	case cs.ShiftSlr:
		j := outBit + amt
		if j < 64 {
			return j, true
		}

		return 0, false
	case cs.ShiftSar:
		j := outBit + amt
		if j >= 64 {
			return 63, true
		}

		return j, true
	case cs.ShiftRotr:
		return (outBit + amt) & 63, true
	case cs.ShiftSll32:
		half := outBit & 32
		pos := outBit & 31
		j := pos - (amt & 31)
		if j >= 0 {
			return half | j, true
		}

		return 0, false
	case cs.ShiftSrl32:
		half := outBit & 32
		pos := outBit & 31
		j := pos + (amt & 31)
		if j < 32 {
			return half | j, true
		}

		return 0, false
	case cs.ShiftSra32:
		half := outBit & 32
		pos := outBit & 31
		j := pos + (amt & 31)
		if j >= 32 {
			return half | 31, true
		}

		return half | j, true
	case cs.ShiftRotr32:
		half := outBit & 32
		pos := outBit & 31

		return half | ((pos + (amt & 31)) & 31), true
	default:
		return 0, false
	}
}

// Prove executes the inner Binius64+1 IOP prover (IMUL=0, BMUL=0) for (inout, private),
// matching IOPVerifier.Verify byte-for-byte.
func (v *IOPVerifier) Prove(inout, private []uint64, ch ProverChannel) error {
	if len(inout) != v.CS.NInOut {
		return errors.Errorf("binius64/inner: expected %d inout words, got %d", v.CS.NInOut, len(inout))
	}
	if len(private) != v.CS.NPrivate {
		return errors.Errorf("binius64/inner: expected %d private words, got %d", v.CS.NPrivate, len(private))
	}

	// 1. Pack private witness words into B128 elements (2 words per B128) and commit trace oracle.
	witnessElems := field.GetB128Buf(v.NWitnessElems)
	defer field.PutB128Buf(witnessElems)
	for i := range v.NWitnessElems {
		w0 := private[2*i]
		var w1 uint64
		if 2*i+1 < len(private) {
			w1 = private[2*i+1]
		}
		witnessElems[i] = field.FromWords(w0, w1)
	}
	traceOracle, err := ch.SendOracle(witnessElems)
	if err != nil {
		return err
	}

	// 2. AND-check univariate skip + degree-3 rerand sumcheck.
	logNAnd := v.CS.LogAndConstraints()
	nAndPadded := 1 << uint(logNAnd)
	nSmall := min(logNAnd, 3)
	zerocheckChals := make([]field.B128, 0, logNAnd)
	for i := range nSmall {
		zerocheckChals = append(zerocheckChals, smallFieldZerocheckChallenges[i])
	}
	if logNAnd > 3 {
		zerocheckChals = append(zerocheckChals, ch.SampleMany(logNAnd-3)...)
	}

	// Evaluate AND operands A, B, C for every constraint.
	andA := make([]uint64, len(v.CS.AndConstraints))
	andB := make([]uint64, len(v.CS.AndConstraints))
	andC := make([]uint64, len(v.CS.AndConstraints))
	defer clear(andA)
	defer clear(andB)
	defer clear(andC)
	for i, ac := range v.CS.AndConstraints {
		andA[i] = cs.EvalOperand(ac.A, v.CS.Constants, inout, private)
		andB[i] = cs.EvalOperand(ac.B, v.CS.Constants, inout, private)
		andC[i] = cs.EvalOperand(ac.C, v.CS.Constants, inout, private)
	}

	eqZero := fri.EqIndPartialEvalPooled(zerocheckChals)
	defer field.PutB128Buf(eqZero)

	// Univariate skip: compute R_0(D_{64+u}) = sum_k eqZero[k] * (A_k(D_{64+u})*B_k(D_{64+u}) - C_k(D_{64+u})).
	nAnd := len(v.CS.AndConstraints)
	upperVals := make([]field.B128, 64)
	defer clear(upperVals)
	if hasGFNIUnivariateSkip() && nAnd > 0 {
		if mats, matsOK := getSkipGFNIMatrices(); matsOK {
			nPadded := ((nAnd + 63) / 64) * 64
			nChunks := nPadded / 64
			eqLo := make([]uint64, nPadded)
			eqHi := make([]uint64, nPadded)
			for k := range nAnd {
				eqLo[k] = eqZero[k].Lo
				eqHi[k] = eqZero[k].Hi
			}
			aB := splitWordsToBytePlanes(andA, nPadded)
			bB := splitWordsToBytePlanes(andB, nPadded)
			cB := splitWordsToBytePlanes(andC, nPadded)
			defer func() {
				clear(aB[0][:8*nPadded])
				clear(bB[0][:8*nPadded])
				clear(cB[0][:8*nPadded])
			}()
			for u := range 64 {
				upperVals[u] = univariateSkipGFNI(eqLo, eqHi, &aB, &bB, &cB, &mats[u], nChunks)
			}
		} else {
			akBuf := field.GetB128Buf(nAnd)
			bkBuf := field.GetB128Buf(nAnd)
			ckBuf := field.GetB128Buf(nAnd)
			defer field.PutB128Buf(akBuf)
			defer field.PutB128Buf(bkBuf)
			defer field.PutB128Buf(ckBuf)
			for u := range 64 {
				pt := v.AndDomain.Points[64+u]
				lag := evalNativeLagrange(v.ShiftDomain, pt)
				lut := buildByteLUT8(lag)
				evalWordsLUT8(akBuf, &lut, andA)
				evalWordsLUT8(bkBuf, &lut, andB)
				evalWordsLUT8(ckBuf, &lut, andC)
				upperVals[u] = field.MulAddTriple(eqZero[:nAnd], akBuf, bkBuf, ckBuf)
			}
		}
	} else {
		akBuf := field.GetB128Buf(nAnd)
		bkBuf := field.GetB128Buf(nAnd)
		ckBuf := field.GetB128Buf(nAnd)
		defer field.PutB128Buf(akBuf)
		defer field.PutB128Buf(bkBuf)
		defer field.PutB128Buf(ckBuf)
		for u := range 64 {
			pt := v.AndDomain.Points[64+u]
			lag := evalNativeLagrange(v.ShiftDomain, pt)
			lut := buildByteLUT8(lag)
			evalWordsLUT8(akBuf, &lut, andA)
			evalWordsLUT8(bkBuf, &lut, andB)
			evalWordsLUT8(ckBuf, &lut, andC)
			upperVals[u] = field.MulAddTriple(eqZero[:nAnd], akBuf, bkBuf, ckBuf)
		}
	}
	if err := ch.SendMany(upperVals); err != nil {
		return err
	}

	zChallenge := ch.Sample()
	lagZ := evalNativeLagrange(v.ShiftDomain, zChallenge)
	lutZ := buildByteLUT8(lagZ)

	// Evaluate a_z, b_z, c_z over 2^logNAnd hypercube.
	az := field.GetB128Buf(nAndPadded)
	bz := field.GetB128Buf(nAndPadded)
	cz := field.GetB128Buf(nAndPadded)
	eqCur := field.GetB128Buf(len(eqZero))
	copy(eqCur, eqZero)
	defer field.PutB128Buf(az)
	defer field.PutB128Buf(bz)
	defer field.PutB128Buf(cz)
	defer field.PutB128Buf(eqCur)
	evalWordsLUT8(az[:nAnd], &lutZ, andA)
	evalWordsLUT8(bz[:nAnd], &lutZ, andB)
	evalWordsLUT8(cz[:nAnd], &lutZ, andC)

	// Sample batch_coeff (unused for 1 claim, still sampled to stay transcript-locked).
	_ = ch.Sample()

	// Degree-3 rerand sumcheck over logNAnd variables, binding HIGH-TO-LOW.
	// Round polynomial p(X) = sum_i eq(X) * (a(X)*b(X) - c(X)):
	//   p(0) = sum eq0*(a0*b0 - c0) = coeff0
	//   p(1) = sum eq1*(a1*b1 - c1)
	//   Evaluate at X = 0, 1, alpha, alpha^2 (Wait: use monomial expansion directly!
	//   e(X) = e0 + de*X, a(X) = a0 + da*X, b(X) = b0 + db*X, c(X) = c0 + dc*X
	//   q(X) = a(X)*b(X) - c(X) = q0 + q1*X + q2*X^2 where:
	//     q0 = a0*b0 + c0
	//     q1 = a0*db + da*b0 + dc
	//     q2 = da*db
	//   p(X) = (e0 + de*X)*(q0 + q1*X + q2*X^2)
	//     coeff0 = sum e0*q0
	//     coeff1 = sum (e0*q1 + de*q0)
	//     coeff2 = sum (e0*q2 + de*q1)
	//   Truncate coeff3 -> send [coeff0, coeff1, coeff2]!)
	rerandChals := make([]field.B128, logNAnd)
	curLen := nAndPadded
	for round := range logNAnd {
		half := curLen >> 1
		c0, c1, c2 := field.SumcheckDeg3Rerand(
			eqCur[:half], eqCur[half:curLen],
			az[:half], az[half:curLen],
			bz[:half], bz[half:curLen],
			cz[:half], cz[half:curLen],
		)
		if err := ch.SendMany([]field.B128{c0, c1, c2}); err != nil {
			return err
		}
		r := ch.Sample()
		rerandChals[round] = r

		// Fold HIGH-TO-LOW: dst[i] = lo[i] + r*(hi[i] - lo[i]).
		field.FoldSlice(eqCur[:half], eqCur[:half], eqCur[half:curLen], r)
		field.FoldSlice(az[:half], az[:half], az[half:curLen], r)
		field.FoldSlice(bz[:half], bz[:half], bz[half:curLen], r)
		field.FoldSlice(cz[:half], cz[:half], cz[half:curLen], r)
		curLen = half
	}
	slices.Reverse(rerandChals)
	if err := ch.SendMany([]field.B128{az[0], bz[0], cz[0]}); err != nil {
		return err
	}

	// Zero-check extension of r_x.
	logNZero := v.CS.LogZeroConstraints()
	rX := append([]field.B128(nil), rerandChals...)
	if logNZero > logNAnd {
		rX = append(rX, ch.SampleMany(logNZero-logNAnd)...)
	}

	// 3. Shift reduction sumcheck (36 + logSegWords + 1 rounds, degree 2, binding HIGH-TO-LOW).
	opBatchChals := ch.SampleMany(4)
	opTensor := fri.EqIndPartialEval(opBatchChals)
	rXTensor := fri.EqIndPartialEvalPooled(rX)
	defer field.PutB128Buf(rXTensor)

	publicWords := make([]uint64, 0, len(v.CS.Constants)+len(inout))
	publicWords = append(publicWords, v.CS.Constants...)
	publicWords = append(publicWords, inout...)

	logSegWords := v.CS.LogSegmentWords()
	segSize := 1 << uint(logSegWords)

	// Helper for degree-2 sumcheck on two flat tables of length 2^nRounds * stride,
	// binding the HIGH bits of the outer index (nRounds rounds) while summing over stride.
	runDeg2StridedSumcheck := func(f, g []field.B128, nRounds, stride int) ([]field.B128, error) {
		chals := make([]field.B128, nRounds)
		n := len(f) / stride
		for round := range nRounds {
			half := n >> 1
			halfElems := half * stride
			c0, p1, c2 := field.SumcheckDeg2(f[:halfElems], f[halfElems:n*stride], g[:halfElems], g[halfElems:n*stride])
			c1 := c0.Add(p1).Add(c2)
			if err := ch.SendMany([]field.B128{c0, c1}); err != nil {
				return nil, err
			}
			r := ch.Sample()
			chals[round] = r
			field.FoldSlice(f[:halfElems], f[:halfElems], f[halfElems:n*stride], r)
			field.FoldSlice(g[:halfElems], g[:halfElems], g[halfElems:n*stride], r)
			n = half
		}

		return chals, nil
	}

	// Stage 1: First 9 rounds (r_v_outer[3], r_s_outer[6]) over 512 outer shift specs x 64 k-bits.
	//   F_out[outKey][k] = sum_i lagZ[i] * ind_{outKey}(i, k)
	//   G_out[outKey][k] = sum_{terms with Outer == outKey} wgt * bit_k(Inner.Apply(word))
	fOut := field.GetB128Buf(512 * 64)
	defer field.PutB128Buf(fOut)
	for vIdx := range 8 {
		variant := cs.ShiftVariant(vIdx)
		for amt := range 64 {
			outKey := (vIdx << 6) | amt
			s := cs.Shift{Variant: variant, Amount: uint8(amt)}
			base := outKey * 64
			for outBit := range 64 {
				if inBit, ok := evalShiftOutputBit(s, outBit); ok {
					fOut[base+inBit] = fOut[base+inBit].Add(lagZ[outBit])
				}
			}
		}
	}

	var outerChals []field.B128
	if v.Wiring.AllOuterZero {
		// Fast path: 100% of terms have outIdx == 0, so G_out[1..511] == 0 identically.
		var gOut0 [64]field.B128
		defer clear(gOut0[:])
		addOutTermsZero := func(col int, cIdx int, op cs.Operand) {
			var xorMask uint64
			for _, term := range op {
				var word uint64
				switch term.ValueIndex.Segment() {
				case cs.SegmentConstant:
					word = v.CS.Constants[term.ValueIndex.Index()]
				case cs.SegmentInOut:
					word = inout[term.ValueIndex.Index()]
				case cs.SegmentPrivate:
					word = private[term.ValueIndex.Index()]
				}
				xorMask ^= term.Inner.Apply(word)
			}
			if xorMask == 0 {
				return
			}
			wgt := opTensor[col].Mul(rXTensor[cIdx])
			for m := xorMask; m != 0; m &= m - 1 {
				gOut0[bits.TrailingZeros64(m)] = gOut0[bits.TrailingZeros64(m)].Add(wgt)
			}
		}
		for i, z := range v.CS.ZeroConstraints {
			addOutTermsZero(0, i, z.Val)
		}
		for i, a := range v.CS.AndConstraints {
			addOutTermsZero(1, i, a.A)
			addOutTermsZero(2, i, a.B)
			addOutTermsZero(3, i, a.C)
		}
		// Sparse 9-round sumcheck where only row 0 of G is non-zero:
		//   p(1) = 0, c0 = <F[0], G[0]>, c2 = <F[half] + F[0], G[0]>, c1 = c0 + c2,
		//   and G[0] scales by (1 + r) each round while F folds normally.
		outerChals = make([]field.B128, 9)
		n := 512
		gScale := field.One
		for round := range 9 {
			half := n >> 1
			halfElems := half * 64
			f0 := fOut[0:64]
			fHalf := fOut[halfElems : halfElems+64]
			c0 := field.InnerProd(f0, gOut0[:]).Mul(gScale)
			p0Half := field.InnerProd(fHalf, gOut0[:]).Mul(gScale)
			c2 := c0.Add(p0Half)
			c1 := c0.Add(c2)
			if err := ch.SendMany([]field.B128{c0, c1}); err != nil {
				return err
			}
			r := ch.Sample()
			outerChals[round] = r
			field.FoldSlice(fOut[:halfElems], fOut[:halfElems], fOut[halfElems:n*64], r)
			gScale = gScale.Mul(field.One.Add(r))
			n = half
		}
	} else {
		gOut := field.GetB128Buf(512 * 64)
		defer field.PutB128Buf(gOut)
		addOutTerms := func(col int, cIdx int, op cs.Operand) {
			wgt := opTensor[col].Mul(rXTensor[cIdx])
			var xorMask0 uint64
			for _, term := range op {
				var word uint64
				switch term.ValueIndex.Segment() {
				case cs.SegmentConstant:
					word = v.CS.Constants[term.ValueIndex.Index()]
				case cs.SegmentInOut:
					word = inout[term.ValueIndex.Index()]
				case cs.SegmentPrivate:
					word = private[term.ValueIndex.Index()]
				}
				innerWord := term.Inner.Apply(word)
				if innerWord == 0 {
					continue
				}
				outIdx := shiftIndex(term.Outer)
				if outIdx == 0 {
					xorMask0 ^= innerWord

					continue
				}
				base := int(outIdx) * 64 //nolint:gosec // outIdx in [0, 512)
				for m := innerWord; m != 0; m &= m - 1 {
					gOut[base+bits.TrailingZeros64(m)] = gOut[base+bits.TrailingZeros64(m)].Add(wgt)
				}
			}
			for m := xorMask0; m != 0; m &= m - 1 {
				gOut[bits.TrailingZeros64(m)] = gOut[bits.TrailingZeros64(m)].Add(wgt)
			}
		}
		for i, z := range v.CS.ZeroConstraints {
			addOutTerms(0, i, z.Val)
		}
		for i, a := range v.CS.AndConstraints {
			addOutTerms(1, i, a.A)
			addOutTerms(2, i, a.B)
			addOutTerms(3, i, a.C)
		}
		outerChals, err = runDeg2StridedSumcheck(fOut, gOut, 9, 64)
		if err != nil {
			return err
		}
	}
	rVOuter := []field.B128{outerChals[2], outerChals[1], outerChals[0]}
	rSOuter := []field.B128{outerChals[8], outerChals[7], outerChals[6], outerChals[5], outerChals[4], outerChals[3]}
	eqVOuter := fri.EqIndPartialEval(rVOuter)
	eqSOuter := fri.EqIndPartialEval(rSOuter)
	var eqOuter512 [512]field.B128
	for vIdx := range 8 {
		ev := eqVOuter[vIdx]
		for amt := range 64 {
			eqOuter512[(vIdx<<6)|amt] = ev.Mul(eqSOuter[amt])
		}
	}

	// lk[k] = sum_i lagZ[i] * sOut[i][k] is exactly fOut[0..64] after folding!
	var lk [64]field.B128
	copy(lk[:], fOut[:64])

	// Stage 2: Next 9 rounds (r_v_inner[3], r_s_inner[6]) over 512 inner shift specs x 64 j-bits.
	//   F_in[inKey][j] = sum_k lk[k] * ind_{inKey}(k, j)
	//   G_in[inKey][j] = sum_{terms with Inner == inKey} wgt * eqOuter(term.Outer) * bit_j(word)
	fIn := field.GetB128Buf(512 * 64)
	gIn := field.GetB128Buf(512 * 64)
	defer field.PutB128Buf(fIn)
	defer field.PutB128Buf(gIn)
	for vIdx := range 8 {
		variant := cs.ShiftVariant(vIdx)
		for amt := range 64 {
			inKey := (vIdx << 6) | amt
			s := cs.Shift{Variant: variant, Amount: uint8(amt)}
			base := inKey * 64
			for outBit := range 64 {
				if inBit, ok := evalShiftOutputBit(s, outBit); ok {
					fIn[base+inBit] = fIn[base+inBit].Add(lk[outBit])
				}
			}
		}
	}
	var innerChals []field.B128
	if v.Wiring.AllOuterZero && len(v.Wiring.ActiveInKeys) > 0 && len(v.Wiring.ActiveInKeys) <= 64 {
		// Fast path: factor eqOuter512[0] out of all constraints, pre-accumulate xorMask per
		// active inIdx, scale active rows once, and run sparse active-key sumcheck.
		activeKeys := v.Wiring.ActiveInKeys
		inToDense := &v.Wiring.InKeyToDense
		var xorMasks [64]uint64
		defer clear(xorMasks[:])
		addInTermsSparse := func(col int, cIdx int, op cs.Operand) {
			var dirty uint64
			for _, term := range op {
				var word uint64
				switch term.ValueIndex.Segment() {
				case cs.SegmentConstant:
					word = v.CS.Constants[term.ValueIndex.Index()]
				case cs.SegmentInOut:
					word = inout[term.ValueIndex.Index()]
				case cs.SegmentPrivate:
					word = private[term.ValueIndex.Index()]
				}
				if word == 0 {
					continue
				}
				d := inToDense[shiftIndex(term.Inner)]
				xorMasks[d] ^= word
				dirty |= uint64(1) << uint(d) //nolint:gosec // d in [0, len(activeKeys)) <= 63
			}
			if dirty == 0 {
				return
			}
			baseW := opTensor[col].Mul(rXTensor[cIdx])
			for dMask := dirty; dMask != 0; dMask &= dMask - 1 {
				d := bits.TrailingZeros64(dMask)
				wMask := xorMasks[d]
				xorMasks[d] = 0
				if wMask == 0 {
					continue
				}
				base := int(activeKeys[d]) * 64
				for m := wMask; m != 0; m &= m - 1 {
					gIn[base+bits.TrailingZeros64(m)] = gIn[base+bits.TrailingZeros64(m)].Add(baseW)
				}
			}
		}
		for i, z := range v.CS.ZeroConstraints {
			addInTermsSparse(0, i, z.Val)
		}
		for i, a := range v.CS.AndConstraints {
			addInTermsSparse(1, i, a.A)
			addInTermsSparse(2, i, a.B)
			addInTermsSparse(3, i, a.C)
		}
		eq0 := eqOuter512[0]
		for _, inKey := range activeKeys {
			base := int(inKey) * 64
			for j := range 64 {
				if !gIn[base+j].IsZero() {
					gIn[base+j] = gIn[base+j].Mul(eq0)
				}
			}
		}
		// Sparse 9-round strided sumcheck tracking active non-zero rows of gIn.
		active := v.Wiring.ActiveInMask
		innerChals = make([]field.B128, 9)
		n := 512
		for round := range 9 {
			half := n >> 1
			halfElems := half * 64
			var c0, p1, c2 field.B128
			var nextActive [8]uint64
			for i := range half {
				loAct := (active[i>>6]>>uint(i&63))&1 != 0
				hiIdx := half + i
				hiAct := (active[hiIdx>>6]>>uint(hiIdx&63))&1 != 0
				if !loAct && !hiAct {
					continue
				}
				nextActive[i>>6] |= uint64(1) << uint(i&63)
				loOff := i * 64
				hiOff := hiIdx * 64
				fLo := fIn[loOff : loOff+64]
				fHi := fIn[hiOff : hiOff+64]
				gLo := gIn[loOff : loOff+64]
				gHi := gIn[hiOff : hiOff+64]
				rc0, rp1, rc2 := field.SumcheckDeg2(fLo, fHi, gLo, gHi)
				c0 = c0.Add(rc0)
				p1 = p1.Add(rp1)
				c2 = c2.Add(rc2)
			}
			c1 := c0.Add(p1).Add(c2)
			if err := ch.SendMany([]field.B128{c0, c1}); err != nil {
				return err
			}
			r := ch.Sample()
			innerChals[round] = r
			field.FoldSlice(fIn[:halfElems], fIn[:halfElems], fIn[halfElems:n*64], r)
			for i := range half {
				if (nextActive[i>>6]>>uint(i&63))&1 == 0 {
					continue
				}
				loOff := i * 64
				hiOff := (half + i) * 64
				field.FoldSlice(gIn[loOff:loOff+64], gIn[loOff:loOff+64], gIn[hiOff:hiOff+64], r)
			}
			active = nextActive
			n = half
		}
	} else {
		addInTerms := func(col int, cIdx int, op cs.Operand) {
			baseW := opTensor[col].Mul(rXTensor[cIdx])
			wZero := baseW.Mul(eqOuter512[0])
			var xorMask00 uint64
			for _, term := range op {
				var word uint64
				switch term.ValueIndex.Segment() {
				case cs.SegmentConstant:
					word = v.CS.Constants[term.ValueIndex.Index()]
				case cs.SegmentInOut:
					word = inout[term.ValueIndex.Index()]
				case cs.SegmentPrivate:
					word = private[term.ValueIndex.Index()]
				}
				if word == 0 {
					continue
				}
				outIdx := shiftIndex(term.Outer)
				inIdx := shiftIndex(term.Inner)
				if outIdx == 0 && inIdx == 0 {
					xorMask00 ^= word

					continue
				}
				var w field.B128
				if outIdx == 0 {
					w = wZero
				} else {
					w = baseW.Mul(eqOuter512[outIdx])
				}
				base := int(inIdx) * 64 //nolint:gosec // inIdx in [0, 512)
				for m := word; m != 0; m &= m - 1 {
					gIn[base+bits.TrailingZeros64(m)] = gIn[base+bits.TrailingZeros64(m)].Add(w)
				}
			}
			for m := xorMask00; m != 0; m &= m - 1 {
				gIn[bits.TrailingZeros64(m)] = gIn[bits.TrailingZeros64(m)].Add(wZero)
			}
		}
		for i, z := range v.CS.ZeroConstraints {
			addInTerms(0, i, z.Val)
		}
		for i, a := range v.CS.AndConstraints {
			addInTerms(1, i, a.A)
			addInTerms(2, i, a.B)
			addInTerms(3, i, a.C)
		}
		innerChals, err = runDeg2StridedSumcheck(fIn, gIn, 9, 64)
		if err != nil {
			return err
		}
	}
	rVInner := []field.B128{innerChals[2], innerChals[1], innerChals[0]}
	rSInner := []field.B128{innerChals[8], innerChals[7], innerChals[6], innerChals[5], innerChals[4], innerChals[3]}
	eqVInner := fri.EqIndPartialEval(rVInner)
	eqSInner := fri.EqIndPartialEval(rSInner)
	var eqInner512 [512]field.B128
	for vIdx := range 8 {
		ev := eqVInner[vIdx]
		for amt := range 64 {
			eqInner512[(vIdx<<6)|amt] = ev.Mul(eqSInner[amt])
		}
	}

	// Build h_y[seg][y] = sum_{terms at (seg, y)} opTensor[col]*rXTensor[cIdx]*eqInner*eqOuter
	// using the Setup-time pre-grouped WiringInfo plans (~10x fewer B128 multiplications).
	hPub := field.GetB128Buf(segSize)
	hHid := field.GetB128Buf(segSize)
	defer field.PutB128Buf(hPub)
	defer field.PutB128Buf(hHid)
	tTerm := make([]field.B128, len(v.Wiring.UniqueTerms))
	for u, tb := range v.Wiring.UniqueTerms {
		col := tb & 0x3
		inIdx := (tb >> 4) & 0x1FF
		outIdx := (tb >> 13) & 0x1FF
		tTerm[u] = opTensor[col].Mul(eqInner512[inIdx]).Mul(eqOuter512[outIdx])
	}
	accumulateWiringPlanHY(hPub, &v.Wiring.publicPlan, tTerm, rXTensor)
	accumulateWiringPlanHY(hHid, &v.Wiring.hiddenPlan, tTerm, rXTensor)

	// Build 64x64 dense matrices S_out[i][k] and S_in[k][j] evaluated at (rVOuter, rSOuter) and (rVInner, rSInner).
	var sOut [64][64]field.B128
	var sIn [64][64]field.B128
	for vIdx := range 8 {
		variant := cs.ShiftVariant(vIdx)
		for amt := range 64 {
			s := cs.Shift{Variant: variant, Amount: uint8(amt)}
			wO := eqVOuter[vIdx].Mul(eqSOuter[amt])
			wI := eqVInner[vIdx].Mul(eqSInner[amt])
			for outBit := range 64 {
				if inBit, ok := evalShiftOutputBit(s, outBit); ok {
					sOut[outBit][inBit] = sOut[outBit][inBit].Add(wO)
					sIn[outBit][inBit] = sIn[outBit][inBit].Add(wI)
				}
			}
		}
	}

	// mJ and bitSum are directly fIn[0..64] and gIn[0..64] after Stage 2 folding!
	var mJ [64]field.B128
	var bitSum [64]field.B128
	defer clear(bitSum[:])
	copy(mJ[:], fIn[:64])
	copy(bitSum[:], gIn[:64])

	// Helper for degree-2 sumcheck on two tables (binding HIGH-TO-LOW).
	runDeg2Sumcheck := func(f, g []field.B128, nRounds int) ([]field.B128, error) {
		chals := make([]field.B128, nRounds)
		n := len(f)
		for round := range nRounds {
			half := n >> 1
			c0, p1, c2 := field.SumcheckDeg2(f[:half], f[half:n], g[:half], g[half:n])
			c1 := c0.Add(p1).Add(c2)
			if err := ch.SendMany([]field.B128{c0, c1}); err != nil {
				return nil, err
			}
			r := ch.Sample()
			chals[round] = r
			field.FoldSlice(f[:half], f[:half], f[half:n], r)
			field.FoldSlice(g[:half], g[:half], g[half:n], r)
			n = half
		}

		return chals, nil
	}

	// 6 rounds for r_j (degree 2: mJ[j] * bitSum[j]).
	rJChals, err := runDeg2Sumcheck(mJ[:], bitSum[:], 6)
	if err != nil {
		return err
	}
	rJ := []field.B128{rJChals[5], rJChals[4], rJChals[3], rJChals[2], rJChals[1], rJChals[0]}
	eqRJ := fri.EqIndPartialEval(rJ)
	lutRJ := buildByteLUT8(eqRJ)

	// After r_j is bound, V_val = sum_{seg, y} h[seg][y] * evalWord(rJ, word[seg][y]) is constant for r_k and r_i!
	var vScalar field.B128
	for y, w := range publicWords {
		if w != 0 && !hPub[y].IsZero() {
			vScalar = vScalar.Add(hPub[y].Mul(evalWordLUT8(&lutRJ, w)))
		}
	}
	for y, w := range private {
		if w != 0 && !hHid[y].IsZero() {
			vScalar = vScalar.Add(hHid[y].Mul(evalWordLUT8(&lutRJ, w)))
		}
	}

	// 6 rounds for r_k (degree 2: lk[k] * (vScalar * sInAtRJ[k])).
	var sInAtRJ [64]field.B128
	for k := range 64 {
		sInAtRJ[k] = field.InnerProd(sIn[k][:], eqRJ).Mul(vScalar)
	}
	lkCopy := lk
	rKChals, err := runDeg2Sumcheck(lkCopy[:], sInAtRJ[:], 6)
	if err != nil {
		return err
	}
	rK := []field.B128{rKChals[5], rKChals[4], rKChals[3], rKChals[2], rKChals[1], rKChals[0]}
	eqRK := fri.EqIndPartialEval(rK)
	innerIndAtK := sInAtRJ[0] // sInAtRJ was folded in place over rK and already includes vScalar!

	// 6 rounds for r_i (degree 2: lagZ[i] * (sOutAtRK[i] * innerIndAtK)).
	var sOutAtRK [64]field.B128
	for i := range 64 {
		sOutAtRK[i] = field.InnerProd(sOut[i][:], eqRK).Mul(innerIndAtK)
	}
	lagZCopy := append([]field.B128(nil), lagZ...)
	rIChals, err := runDeg2Sumcheck(lagZCopy, sOutAtRK[:], 6)
	if err != nil {
		return err
	}
	rI := []field.B128{rIChals[5], rIChals[4], rIChals[3], rIChals[2], rIChals[1], rIChals[0]}
	eqRI := fri.EqIndPartialEval(rI)

	// Compute scalar factor lTilde * outerInd * innerInd (without vScalar).
	lTildeVal := field.InnerProd(lagZ, eqRI)
	var outerIndVal, innerIndVal field.B128
	for i := range 64 {
		outerIndVal = outerIndVal.Add(eqRI[i].Mul(field.InnerProd(sOut[i][:], eqRK)))
	}
	for k := range 64 {
		innerIndVal = innerIndVal.Add(eqRK[k].Mul(field.InnerProd(sIn[k][:], eqRJ)))
	}
	monsterFactor := lTildeVal.Mul(outerIndVal).Mul(innerIndVal)

	// Last (1 + logSegWords) rounds: r_segment (top bit) then r_y (high-to-low)!
	// Table A (len 2*segSize): [evalWord(rJ, pub[0..segSize]) | evalWord(rJ, hid[0..segSize])]
	// Table B (len 2*segSize): [monsterFactor * hPub[0..segSize] | monsterFactor * hHid[0..segSize]]
	tblA := field.GetB128Buf(2 * segSize)
	tblB := field.GetB128Buf(2 * segSize)
	defer field.PutB128Buf(tblA)
	defer field.PutB128Buf(tblB)
	evalWordsLUT8(tblA[:len(publicWords)], &lutRJ, publicWords)
	evalWordsLUT8(tblA[segSize:segSize+len(private)], &lutRJ, private)
	field.MulAddSliceScalar(tblB[:segSize], hPub, monsterFactor)
	field.MulAddSliceScalar(tblB[segSize:], hHid, monsterFactor)

	segAndYChals, err := runDeg2Sumcheck(tblA, tblB, 1+logSegWords)
	if err != nil {
		return err
	}
	rSegment := segAndYChals[0]
	rY := make([]field.B128, logSegWords)
	for i := range logSegWords {
		rY[i] = segAndYChals[logSegWords-i]
	}

	// Compute witness_eval, public_eval, wiring_eval.
	eqRY := fri.EqIndPartialEval(rY)
	var witnessEval field.B128
	for y, w := range private {
		if w != 0 {
			witnessEval = witnessEval.Add(eqRY[y].Mul(evalWordLUT8(&lutRJ, w)))
		}
	}
	if err := ch.SendOne(witnessEval); err != nil {
		return err
	}

	logPubWords := v.CS.LogPublicWords()
	logPubElems := 0
	if logPubWords > 0 {
		logPubElems = logPubWords - 1
	}
	logPackedWords := min(logPubElems+1, len(rY))
	eqRYPub := fri.EqIndPartialEval(rY[:logPackedWords])
	var publicEval field.B128
	for y, w := range publicWords {
		if w != 0 {
			publicEval = publicEval.Add(eqRYPub[y].Mul(evalWordLUT8(&lutRJ, w)))
		}
	}
	if err := ch.SendPublicClaim(publicEval); err != nil {
		return err
	}

	// wiring_eval = extrapolate_line(inner(hPub, eqRY), inner(hHid, eqRY), rSegment)
	hPubAtRY := field.InnerProd(hPub, eqRY)
	hHidAtRY := field.InnerProd(hHid, eqRY)
	wiringEval := hPubAtRY.Add(rSegment.Mul(hHidAtRY.Add(hPubAtRY)))
	if err := ch.SendPublicClaim(wiringEval); err != nil {
		return err
	}

	// 4. Ring-switching prover.
	evalPoint := make([]field.B128, 0, len(rJ)+len(rY))
	evalPoint = append(evalPoint, rJ...)
	evalPoint = append(evalPoint, rY...)
	evalPointHigh := evalPoint[7:]

	logWitnessElems := 0
	for (1 << uint(logWitnessElems)) < v.NWitnessElems {
		logWitnessElems++
	}
	suffix := evalPointHigh[:logWitnessElems]
	surplus := evalPointHigh[logWitnessElems:]
	surplusScale := field.One
	for _, s := range surplus {
		surplusScale = surplusScale.Mul(field.One.Add(s))
	}
	eqSuffix := fri.EqIndPartialEval(suffix)
	for i := range eqSuffix {
		eqSuffix[i] = eqSuffix[i].Mul(surplusScale)
	}

	// s_hat_v[b] = sum_{k < nWitnessElems} bit_b(witnessElems[k]) * eqSuffix[k]
	var sHatV tensor128
	defer clear(sHatV[:])
	for k, w := range witnessElems {
		eqK := eqSuffix[k]
		for m := w.Lo; m != 0; m &= m - 1 {
			b := bits.TrailingZeros64(m)
			sHatV[b] = sHatV[b].Add(eqK)
		}
		for m := w.Hi; m != 0; m &= m - 1 {
			b := 64 + bits.TrailingZeros64(m)
			sHatV[b] = sHatV[b].Add(eqK)
		}
	}
	if err := ch.SendMany(sHatV[:]); err != nil {
		return err
	}

	rDoublePrime := ch.SampleMany(7)
	eqRDoublePrime := fri.EqIndPartialEval(rDoublePrime)
	sHatU := transposeTensor(&sHatV)
	defer clear(sHatU[:])
	sumcheckClaim := field.InnerProd(sHatU[:], eqRDoublePrime)

	// Build trace transparent table rs_eq_ind (len 2^logWitnessElems, zero for k >= NWitnessElems):
	// rs_eq_ind[k] = sum_{b : bit_b(eqSuffix[k]) == 1} eqRDoublePrime[b] via 16x256 byte LUT!
	lutLo := buildByteLUT8(eqRDoublePrime[:64])
	lutHi := buildByteLUT8(eqRDoublePrime[64:])
	traceTrans := make([]field.B128, 1<<uint(logWitnessElems))
	for k := range v.NWitnessElems {
		e := eqSuffix[k]
		traceTrans[k] = evalWordLUT8(&lutLo, e.Lo).Add(evalWordLUT8(&lutHi, e.Hi))
	}

	return ch.ProveOracleRelation(traceOracle, traceTrans, sumcheckClaim)
}
