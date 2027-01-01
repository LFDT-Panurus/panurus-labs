// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package basefold

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/ntt"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// evalDegree2Round recovers the degree-2 sumcheck round polynomial from its 2 truncated
// coefficients [c0, c1] (binius_ip::sumcheck::RoundCoeffs::truncate drops the highest-degree
// coefficient c2). In characteristic 2, p(0)+p(1) = c0 + (c0 + c1 + c2) = c1 + c2 = sum,
// so c2 = sum + c1, and p(r) = c0 + c1*r + c2*r^2.
func evalDegree2Round(c [2]field.B128, sum, r field.B128) field.B128 {
	c2 := sum.Add(c[1])
	return c[0].Add(c[1].Mul(r)).Add(c2.Mul(r.Square()))
}

// VerifySumcheckBaseFold verifies the single batched BaseFold sumcheck+FRI opening,
// matching crates/iop/src/basefold/opening.rs::verify_sumcheck_basefold.
func VerifySumcheckBaseFold(
	params *fri.Params,
	codewordCommitments []fri.MerkleCommitment,
	evalClaim field.B128,
	nVars int,
	hasBatchChallenge bool,
	batchChallenge field.B128,
	multiplicandEval func(rho, zeta []field.B128) (field.B128, error),
	vt *hash.VerifierTranscript,
) error {
	return VerifySumcheckBaseFoldWithDomain(params, nil, codewordCommitments, evalClaim, nVars, hasBatchChallenge, batchChallenge, multiplicandEval, vt)
}

// VerifySumcheckBaseFoldWithDomain verifies BaseFold reusing a precomputed ntt.Domain when non-nil.
func VerifySumcheckBaseFoldWithDomain(
	params *fri.Params,
	dom *ntt.Domain,
	codewordCommitments []fri.MerkleCommitment,
	evalClaim field.B128,
	nVars int,
	hasBatchChallenge bool,
	batchChallenge field.B128,
	multiplicandEval func(rho, zeta []field.B128) (field.B128, error),
	vt *hash.VerifierTranscript,
) error {
	logNOracles := params.LogNOracles
	nInner := 0
	if hasBatchChallenge {
		nInner = 1
	}
	friChallenges := make([]field.B128, 0, nInner+logNOracles+nVars)
	foldVerifier := fri.NewFoldVerifier(params)

	if hasBatchChallenge {
		if err := foldVerifier.ProcessRound(vt); err != nil {
			return err
		}
		friChallenges = append(friChallenges, batchChallenge)
	}

	sum := evalClaim
	var coeffs [2]field.B128
	for range logNOracles + nVars {
		if err := vt.ReadMessageB128Slice(coeffs[:]); err != nil {
			return err
		}
		if err := foldVerifier.ProcessRound(vt); err != nil {
			return err
		}
		r := vt.SampleB128()
		sum = evalDegree2Round(coeffs, sum, r)
		friChallenges = append(friChallenges, r)
	}

	if err := foldVerifier.ProcessRound(vt); err != nil {
		return err
	}
	roundCommitments, err := foldVerifier.Finalize()
	if err != nil {
		return err
	}

	var finalFRIVal field.B128
	if dom != nil {
		finalFRIVal, err = fri.VerifyQueriesWithDomain(params, dom, codewordCommitments, roundCommitments, friChallenges, vt)
	} else {
		finalFRIVal, err = fri.VerifyQueries(params, codewordCommitments, roundCommitments, friChallenges, vt)
	}
	if err != nil {
		return err
	}

	zeta := friChallenges[nInner : nInner+logNOracles]
	rho := friChallenges[nInner+logNOracles:]
	mult, err := multiplicandEval(rho, zeta)
	if err != nil {
		return err
	}

	if sum != finalFRIVal.Mul(mult) {
		return errors.New("binius64/basefold: final sumcheck-FRI consistency check failed")
	}
	return nil
}
