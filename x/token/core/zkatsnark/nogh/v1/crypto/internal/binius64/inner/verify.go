// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package inner

import (
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

var smallFieldZerocheckChallenges = [3]field.B128{
	field.FromB8(0x02),
	field.FromB8(0x04),
	field.FromB8(0x10),
}

// IOPVerifier holds the precomputed constraint system and wiring info for inner verification.
type IOPVerifier struct {
	CS            *cs.ConstraintSystem
	Wiring        *WiringInfo
	AndDomain     *BinarySubspace // dim 7 (128 points)
	ShiftDomain   *BinarySubspace // dim 6 (64 points)
	NWitnessElems int
}

// NewIOPVerifier constructs an inner IOPVerifier for an IMUL=0, BMUL=0 ConstraintSystem.
func NewIOPVerifier(sys *cs.ConstraintSystem) *IOPVerifier {
	// n_witness_elems = ceil(n_private / 2) (LOG_WORDS_PER_ELEM = 1).
	nWitnessElems := (sys.NPrivate + 1) / 2
	if nWitnessElems == 0 {
		nWitnessElems = 1
	}
	return &IOPVerifier{
		CS:            sys,
		Wiring:        BuildWiringInfo(sys),
		AndDomain:     NewB8Subspace(7),
		ShiftDomain:   NewB8Subspace(6),
		NWitnessElems: nWitnessElems,
	}
}

// VerifyOutput carries the deferred public-only claims checked natively outside C_0^out.
type VerifyOutput struct {
	WiringClaim *WiringEvalClaim
	PublicClaim *PublicEvalClaim
}

// sumcheckVerify executes a generic degree-d sumcheck verifier over nVars rounds,
// matching crates/ip/src/sumcheck/verify.rs (dropping highest coefficient a_d).
func sumcheckVerify(ch Channel, nVars, degree int, sum SymElem) (SymElem, []SymElem, error) {
	chals := make([]SymElem, nVars)
	for round := range nVars {
		coeffs, err := ch.RecvMany(degree)
		if err != nil {
			return SymElem{}, nil, err
		}
		r := ch.Sample()
		chals[round] = r

		// Match binius_ip::sumcheck::RoundProof::recover exact symbolic operation sequence:
		// last_coeff = sum - coeffs[0] - sum(coeffs)
		coeffSum := ConstElem(field.Zero)
		for _, c := range coeffs {
			coeffSum = ch.Add(coeffSum, c)
		}
		aD := ch.Add(ch.Add(sum, coeffs[0]), coeffSum)
		full := make([]SymElem, degree+1)
		copy(full, coeffs)
		full[degree] = aD
		sum = EvalUnivariate(ch, full, r)
	}
	return sum, chals, nil
}

// Verify runs the exact inner Binius64+1 IOP verifier (IMUL=0, BMUL=0), matching
// crates/verifier/src/verify.rs::IOPVerifier::verify.
func (v *IOPVerifier) Verify(inoutLen int, ch Channel) (*VerifyOutput, error) {
	if inoutLen != v.CS.NInOut {
		return nil, errors.Errorf("binius64/inner: incorrect public inputs length: expected %d, got %d", v.CS.NInOut, inoutLen)
	}

	// 1. Trace oracle (ZK).
	traceOracle, err := ch.RecvOracle(v.NWitnessElems, true)
	if err != nil {
		return nil, err
	}

	// 2. AND-check reduction (IMUL=0, BMUL=0).
	logNAnd := v.CS.LogAndConstraints()
	nSmall := min(logNAnd, 3)
	zerocheckChals := make([]SymElem, 0, logNAnd)
	for i := range nSmall {
		zerocheckChals = append(zerocheckChals, ConstElem(smallFieldZerocheckChallenges[i]))
	}
	if logNAnd > 3 {
		zerocheckChals = append(zerocheckChals, ch.SampleMany(logNAnd-3)...)
	}

	// Univariate skip over dim-7 B8 subspace.
	upperVals, err := ch.RecvMany(64)
	if err != nil {
		return nil, err
	}
	vals128 := make([]SymElem, 128)
	for i := range 64 {
		vals128[i] = ConstElem(field.Zero)
	}
	copy(vals128[64:], upperVals)
	zChallenge := ch.Sample()
	bitandClaim := v.AndDomain.Extrapolate(ch, vals128, zChallenge)
	// Match crates/verifier/src/verify.rs:477 (evaluates lagrange_evals before rerand::verify,
	// keeping constant-interning order identical in C_0^out).
	_ = v.ShiftDomain.LagrangeEvals(ch, zChallenge)

	// rerand::verify (operands = [], 1 claim, degree 3).
	_ = ch.Sample() // batch_coeff (still sampled for 1 claim!)
	rerandEval, rerandChals, err := sumcheckVerify(ch, logNAnd, 3, bitandClaim)
	if err != nil {
		return nil, err
	}
	slices.Reverse(rerandChals)
	bitandEvals, err := ch.RecvMany(3)
	if err != nil {
		return nil, err
	}
	eqZero := EqInd(ch, zerocheckChals, rerandChals)
	bitandTerm := ch.Mul(eqZero, ch.Add(ch.Mul(bitandEvals[0], bitandEvals[1]), bitandEvals[2]))
	if err := ch.AssertZero(ch.Add(bitandTerm, rerandEval)); err != nil {
		return nil, err
	}

	// Zero-check extension of r_x.
	logNZero := v.CS.LogZeroConstraints()
	rX := append([]SymElem(nil), rerandChals...)
	if logNZero > logNAnd {
		rX = append(rX, ch.SampleMany(logNZero-logNAnd)...)
	}

	// Padding scales & flat 14-element operand_claims.
	bitandScale := EqIndZero(ch, rX[logNAnd:])
	operandClaims := make([]SymElem, 14)
	for i := range operandClaims {
		operandClaims[i] = ConstElem(field.Zero)
	}
	operandClaims[1] = ch.Mul(bitandEvals[0], bitandScale)
	operandClaims[2] = ch.Mul(bitandEvals[1], bitandScale)
	operandClaims[3] = ch.Mul(bitandEvals[2], bitandScale)

	// 3. Shift reduction (degree 2 sumcheck over 36 + log_segment_words + 1 variables).
	opBatchChals := ch.SampleMany(4)
	opTensor := EqIndPartialEval(ch, opBatchChals)
	shiftEval := ConstElem(field.Zero)
	for i := range 14 {
		shiftEval = ch.Add(shiftEval, ch.Mul(opTensor[i], operandClaims[i]))
	}

	logSegWords := v.CS.LogSegmentWords()
	logWordCount := logSegWords + 1
	shiftFinalEval, shiftChals, err := sumcheckVerify(ch, 36+logWordCount, 2, shiftEval)
	if err != nil {
		return nil, err
	}
	slices.Reverse(shiftChals)

	pos := 0
	rY := shiftChals[pos : pos+logSegWords]
	pos += logSegWords
	rSegment := shiftChals[pos]
	pos++
	rI := shiftChals[pos : pos+6]
	pos += 6
	rK := shiftChals[pos : pos+6]
	pos += 6
	rJ := shiftChals[pos : pos+6]
	pos += 6
	rSInner := shiftChals[pos : pos+6]
	pos += 6
	rVInner := shiftChals[pos : pos+3]
	pos += 3
	rSOuter := shiftChals[pos : pos+6]
	pos += 6
	rVOuter := shiftChals[pos : pos+3]

	witnessEval, err := ch.RecvOne()
	if err != nil {
		return nil, err
	}

	// 4. Direct native public-part evaluation (ePrint 2026/3591 §4.2 C1).
	logPubWords := v.CS.LogPublicWords()
	logPubElems := 0
	if logPubWords > 0 {
		logPubElems = logPubWords - 1
	}
	logPackedWords := min(logPubElems+1, len(rY))
	rawPublicEval, err := ch.RecvPublicClaim()
	if err != nil {
		return nil, err
	}
	scaledPublicEval := ch.Mul(EqIndZero(ch, rY[logPackedWords:]), rawPublicEval)
	publicClaim := &PublicEvalClaim{
		RJ:       rJ,
		RYPublic: rY[:logPackedWords],
		Claimed:  rawPublicEval,
	}

	// 5. Shift check_eval.
	lagrangeShift := v.ShiftDomain.LagrangeEvals(ch, zChallenge)
	lTildeEval := EvalMultilinearInPlace(ch, lagrangeShift, rI)
	outerInds := EvaluateShiftInds(ch, rI, rK, rSOuter)
	outerIndEval := EvalMultilinearInPlace(ch, outerInds[:], rVOuter)
	innerInds := EvaluateShiftInds(ch, rK, rJ, rSInner)
	innerIndEval := EvalMultilinearInPlace(ch, innerInds[:], rVInner)
	shiftIndEval := ch.Mul(outerIndEval, innerIndEval)

	wiringEval, err := ch.RecvPublicClaim()
	if err != nil {
		return nil, err
	}
	monsterEval := ch.Mul(ch.Mul(lTildeEval, shiftIndEval), wiringEval)
	traceEval := ExtrapolateLine(ch, scaledPublicEval, witnessEval, rSegment)
	if err := ch.AssertZero(ch.Add(ch.Mul(traceEval, monsterEval), shiftFinalEval)); err != nil {
		return nil, err
	}

	wiringClaim := &WiringEvalClaim{
		Wiring:       v.Wiring,
		RSegment:     rSegment,
		OpBatchChals: opBatchChals,
		RSInner:      rSInner,
		RVInner:      rVInner,
		RSOuter:      rSOuter,
		RVOuter:      rVOuter,
		RY:           rY,
		RX:           rX,
		Claimed:      wiringEval,
	}

	// 6. Ring-switching (Prop. 8-10 Frobenius/Karatsuba contraction).
	evalPoint := make([]SymElem, 0, len(rJ)+len(rY))
	evalPoint = append(evalPoint, rJ...)
	evalPoint = append(evalPoint, rY...)
	evalPointLow := evalPoint[:7]
	evalPointHigh := evalPoint[7:]

	sHatV, err := ch.RecvMany(128)
	if err != nil {
		return nil, err
	}
	sHatVCopy := append([]SymElem(nil), sHatV...)
	if err := ch.AssertZero(ch.Add(witnessEval, EvalMultilinearInPlace(ch, sHatVCopy, evalPointLow))); err != nil {
		return nil, err
	}
	rDoublePrime := ch.SampleMany(7)
	eqRDoublePrime := EqIndPartialEval(ch, rDoublePrime)
	sumcheckClaim := ContractRingSwitch(ch, sHatV, eqRDoublePrime)

	// 7. Queue trace oracle relation with detached native EvalRSEq transparent!
	nWitnessElems := v.NWitnessElems
	transparent := func(point []field.B128) (field.B128, error) {
		zNative := make([]field.B128, len(evalPointHigh))
		for i, e := range evalPointHigh {
			val, err := ch.PublicValue(e)
			if err != nil {
				return field.Zero, err
			}
			zNative[i] = val
		}
		rDPNative := make([]field.B128, len(rDoublePrime))
		for i, e := range rDoublePrime {
			val, err := ch.PublicValue(e)
			if err != nil {
				return field.Zero, err
			}
			rDPNative[i] = val
		}
		eqNative := fri.EqIndPartialEval(rDPNative)
		return EvalRSEq(nWitnessElems, zNative, point, eqNative), nil
	}
	if err := ch.VerifyOracleRelation(traceOracle, transparent, sumcheckClaim); err != nil {
		return nil, err
	}

	return &VerifyOutput{
		WiringClaim: wiringClaim,
		PublicClaim: publicClaim,
	}, nil
}
