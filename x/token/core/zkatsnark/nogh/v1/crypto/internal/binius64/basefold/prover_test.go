// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package basefold

import (
	"crypto/rand"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/merkle"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/ntt"
	"github.com/stretchr/testify/require"
)

func TestBaseFoldProverVerifierRoundTrip(t *testing.T) {
	// Test a 2-round ZK BaseFold opening matching Binius64+1's exact layout (Round 0 & Round 1).
	logInvRate := 3
	nQueries, err := fri.CalculateNTestQueries(128, logInvRate)
	require.NoError(t, err)

	spec0 := []fri.OracleSpec{{Len: 100, IsZK: true}}
	spec1 := []fri.OracleSpec{{Len: 200, IsZK: true}}
	l0 := LayoutRound(spec0, nQueries+1)
	l1 := LayoutRound(spec1, nQueries+1)
	layouts := []RoundLayout{l0, l1}

	params, err := fri.OptimalForBatch([]fri.OracleSpec{l0.Spec(), l1.Spec()}, logInvRate, nQueries)
	require.NoError(t, err)
	dom, err := ntt.NewDomain(params.LogDomainSize())
	require.NoError(t, err)

	o0 := make([]field.B128, 100)
	o1 := make([]field.B128, 200)
	for i := range o0 {
		o0[i] = field.B128{Lo: uint64(i + 1), Hi: uint64(i * 7)}
	}
	for i := range o1 {
		o1[i] = field.B128{Lo: uint64(i*3 + 5), Hi: uint64(i + 99)}
	}

	msg0, mask0, err := BuildZKRoundTables(l0, spec0, [][]field.B128{o0}, rand.Reader)
	require.NoError(t, err)
	msg1, mask1, err := BuildZKRoundTables(l1, spec1, [][]field.B128{o1}, rand.Reader)
	require.NoError(t, err)

	cw0, err := fri.EncodeMasked(dom, msg0, mask0, logInvRate)
	require.NoError(t, err)
	cw1, err := fri.EncodeMasked(dom, msg1, mask1, logInvRate)
	require.NoError(t, err)

	tree0, root0, err := merkle.CommitSalted(cw0, 2, rand.Reader)
	require.NoError(t, err)
	defer tree0.Wipe()
	tree1, root1, err := merkle.CommitSalted(cw1, 2, rand.Reader)
	require.NoError(t, err)
	defer tree1.Wipe()

	// Build simple multilinear transparents T0, T1 over random points p0, p1.
	pt := hash.NewProverTranscript()
	pt.WriteMessage(root0[:])
	pt.WriteMessage(root1[:])
	p0 := make([]field.B128, l0.LogLen)
	for i := range p0 {
		p0[i] = pt.SampleB128()
	}
	p1 := make([]field.B128, l1.LogLen)
	for i := range p1 {
		p1[i] = pt.SampleB128()
	}

	// Reversed transparent tables matching ZKCommitPoint.
	t0 := fri.EqIndPartialEval(ZKCommitPoint(p0))
	t1 := fri.EqIndPartialEval(ZKCommitPoint(p1))

	claim := field.InnerProd(msg0, t0).Add(field.InnerProd(msg1, t1))
	sPrime := field.InnerProd(mask0, t0).Add(field.InnerProd(mask1, t1))
	pt.WriteMessageB128(claim)
	pt.WriteMessageB128(sPrime)
	gamma := pt.SampleB128()

	err = ProveSumcheckBaseFold(
		params, dom, layouts,
		[][]field.B128{msg0, msg1},
		[][]field.B128{mask0, mask1},
		[][]field.B128{t0, t1},
		[][]field.B128{cw0, cw1},
		[]*merkle.SaltedTree{tree0, tree1},
		gamma, pt, rand.Reader,
	)
	require.NoError(t, err)
	proof := pt.Finalize()

	// Verify with our Phase-1 Verifier!
	vt := hash.NewVerifierTranscript(proof)
	var vRoot0, vRoot1 [32]byte
	require.NoError(t, vt.ReadMessage(vRoot0[:]))
	require.NoError(t, vt.ReadMessage(vRoot1[:]))
	vp0 := make([]field.B128, l0.LogLen)
	for i := range vp0 {
		vp0[i] = vt.SampleB128()
	}
	vp1 := make([]field.B128, l1.LogLen)
	for i := range vp1 {
		vp1[i] = vt.SampleB128()
	}
	vClaim, err := vt.ReadMessageB128()
	require.NoError(t, err)
	vSPrime, err := vt.ReadMessageB128()
	require.NoError(t, err)
	vGamma := vt.SampleB128()
	target := vClaim.Add(vSPrime.Add(vClaim).Mul(vGamma))

	nVars := max(l0.LogLen, l1.LogLen)
	multEval := func(rho, zeta []field.B128) (field.B128, error) {
		zetaT := fri.EqIndPartialEval(zeta)
		evalEq := func(a, b []field.B128) field.B128 {
			acc := field.One
			for i := range a {
				acc = acc.Mul(field.One.Add(a[i]).Add(b[i]))
			}

			return acc
		}
		rp0 := ZKCommitPoint(rho[nVars-l0.LogLen:])
		rp1 := ZKCommitPoint(rho[nVars-l1.LogLen:])
		// Note: t0 = eq(ZKCommitPoint(p0)), evaluated at rho[..] = eq(ZKCommitPoint(p0), rho[..]) = eq(p0, ZKCommitPoint(rho[..]))!
		e0 := evalEq(vp0, rp0)
		e1 := evalEq(vp1, rp1)
		eqPref0 := field.One
		for _, x := range rho[:nVars-l0.LogLen] {
			eqPref0 = eqPref0.Mul(field.One.Add(x))
		}
		eqPref1 := field.One
		for _, x := range rho[:nVars-l1.LogLen] {
			eqPref1 = eqPref1.Mul(field.One.Add(x))
		}

		return zetaT[0].Mul(e0).Mul(eqPref0).Add(zetaT[1].Mul(e1).Mul(eqPref1)), nil
	}

	cms := []fri.MerkleCommitment{
		{Root: vRoot0, Depth: l0.LogLen + logInvRate, LeafSize: 2},
		{Root: vRoot1, Depth: l1.LogLen + logInvRate, LeafSize: 2},
	}
	require.NoError(t, VerifySumcheckBaseFoldWithDomain(params, dom, cms, target, nVars, true, vGamma, multEval, vt))
	require.NoError(t, vt.Finalize())
}
