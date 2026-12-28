/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package goldilocks

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/scs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
)

type sampleGoldilocksCircuit struct {
	A   frontend.Variable `gnark:",public"`
	B   frontend.Variable
	Out frontend.Variable `gnark:",public"`
}

func (c *sampleGoldilocksCircuit) Define(api frontend.API) error {
	// Out == A*B + B^2 + 7, with B range-checked to 16 bits.
	_ = api.ToBinary(c.B, 16)
	ab := api.Mul(c.A, c.B)
	b2 := api.Mul(c.B, c.B)
	api.AssertIsEqual(c.Out, api.Add(ab, b2, 7))

	return nil
}

func TestGoldilocksHyperPlonkEndToEndAndCheaters(t *testing.T) {
	spr, err := scs.Compile(&sampleGoldilocksCircuit{})
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		regime Regime
		rate   int
	}{
		{"Johnson_rate2", Johnson, 2},
		{"UniqueDecoding_rate3", UniqueDecoding, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pk, vk, err := SetupWithOptions(spr, SetupOptions{
				Regime:       tc.regime,
				LogInvRate:   tc.rate,
				MaxFinalVars: 6,
			})
			require.NoError(t, err)

			// A = 12345, B = 678 => Out = 12345*678 + 678^2 + 7 = 8829601
			aVal := uint64(12345)
			bVal := uint64(678)
			outVal := aVal*bVal + bVal*bVal + 7
			full := []fr.Element{fr.NewElement(aVal), fr.NewElement(outVal), fr.NewElement(bVal)}
			pub := full[:2]

			proof, err := Prove(spr, pk, full, nil)
			require.NoError(t, err)

			// Valid verify (cold + warm RootCache).
			require.NoError(t, Verify(proof, vk, pub))
			require.NoError(t, Verify(proof, vk, pub))

			// Cheater 1: Wrong public input must be rejected.
			badPub := []fr.Element{fr.NewElement(aVal), fr.NewElement(outVal + 1)}
			require.Error(t, Verify(proof, vk, badPub))

			// Cheater 2: Wrong VK regime must be rejected.
			wrongVK := *vk
			if tc.regime == Johnson {
				wrongVK.Regime = UniqueDecoding
			} else {
				wrongVK.Regime = Johnson
			}
			wrongVK.Digest = wrongVK.computeDigest()
			require.Error(t, Verify(proof, &wrongVK, pub))

			// Cheater 3: Tampered PIOP gate eval must be rejected.
			origEval := proof.PIOP.GateEvals[0]
			one := fr.One()
			proof.PIOP.GateEvals[0].AddBase(&proof.PIOP.GateEvals[0], &one)
			require.Error(t, Verify(proof, vk, pub))
			proof.PIOP.GateEvals[0] = origEval
		})
	}
}

type sampleLookupCircuit struct {
	X   [8]frontend.Variable
	Sum frontend.Variable `gnark:",public"`
	Col *nativelookup.Collector
}

func (c *sampleLookupCircuit) Define(api frontend.API) error {
	entries := make([]uint64, 256)
	for i := range 256 {
		var sp uint64
		for b := range 8 {
			if (i>>uint(b))&1 != 0 {
				sp |= 1 << uint(2*b)
			}
		}
		entries[i] = sp
	}
	tbl := c.Col.RegisterTable("spread8", entries)
	var acc frontend.Variable = 0
	for i := range 8 {
		v := tbl.Lookup(api, c.X[i])
		acc = api.Add(acc, v)
	}
	api.AssertIsEqual(c.Sum, acc)

	return nil
}

func TestGoldilocksNativeLogUpGKREndToEndAndCheaters(t *testing.T) {
	col := nativelookup.NewCollector()
	spr, err := scs.Compile(&sampleLookupCircuit{Col: col})
	require.NoError(t, err)
	spec, err := col.Spec()
	require.NoError(t, err)
	require.Len(t, spec.Queries, 8)

	pk, vk, err := SetupWithOptions(spr, SetupOptions{
		Regime:       Johnson,
		LogInvRate:   2,
		MaxFinalVars: 6,
		LookupSpec:   spec,
	})
	require.NoError(t, err)
	require.Positive(t, vk.LookupQueryVars)
	require.Positive(t, vk.LookupTableVars)

	xs := [8]uint64{0, 1, 7, 42, 127, 128, 200, 255}
	var sum uint64
	for _, x := range xs {
		v, lerr := spec.Lookup(1, x)
		require.NoError(t, lerr)
		sum += v
	}
	full := make([]fr.Element, 1+8)
	full[0].SetUint64(sum)
	for i, x := range xs {
		full[1+i].SetUint64(x)
	}
	pub := full[:1]

	proof, err := Prove(spr, pk, full, nil)
	require.NoError(t, err)
	require.NoError(t, Verify(proof, vk, pub))

	// Wire round-trip for both VK and Proof with Native LogUp-GKR.
	vkRaw, err := MarshalVK(vk)
	require.NoError(t, err)
	vkRT, err := UnmarshalVK(vkRaw)
	require.NoError(t, err)
	pfRaw, err := MarshalProof(proof)
	require.NoError(t, err)
	pfRT, err := UnmarshalProof(pfRaw)
	require.NoError(t, err)
	require.NoError(t, Verify(pfRT, vkRT, pub))

	// Cheater: tamper Lookup QueryEvals[0].
	one := fr.One()
	pfRT.PIOP.Lookup.QueryEvals[0].AddBase(&pfRT.PIOP.Lookup.QueryEvals[0], &one)
	require.Error(t, Verify(pfRT, vkRT, pub))

	// Cheater: out-of-range lookup key (> 255) must fail Prove.
	badFull := append([]fr.Element(nil), full...)
	badFull[1].SetUint64(300)
	_, err = Prove(spr, pk, badFull, nil)
	require.Error(t, err)
}

func TestGoldilocksHVZKRound0BlindingAndVKValidation(t *testing.T) {
	spr, err := scs.Compile(&sampleGoldilocksCircuit{})
	require.NoError(t, err)
	pk, vk, err := SetupWithOptions(spr, SetupOptions{Regime: Johnson, LogInvRate: 2, MaxFinalVars: 6})
	require.NoError(t, err)

	// sampleGoldilocksCircuit: A=3 (pub), Out=3*4+4*4+7=35 (pub), B=4 (secret).
	full := make([]fr.Element, 3)
	full[0].SetUint64(3)
	full[1].SetUint64(35)
	full[2].SetUint64(4)
	values := make([]fr.Element, spr.NbWires())
	require.NoError(t, spr.SolveValues(values, full, nil))

	n := 1 << vk.NumVars
	w1 := make([]fr.Element, 4*n)
	w2 := make([]fr.Element, 4*n)
	_, err = pk.index.WiresFromValues(w1, values)
	require.NoError(t, err)
	_, err = pk.index.WiresFromValues(w2, values)
	require.NoError(t, err)
	// Force identical columns a, b, c so ONLY column-3 blinding differs.
	copy(w2[:3*n], w1[:3*n])

	params, err := vk.params()
	require.NoError(t, err)

	// Evaluate both column-major W tables on a 4-point sub-coset {y, i*y, -y, -i*y}
	// and verify the 4-point DFT sum (which cancels e ≡ 3 mod 4) differs when
	// only column 3 changes (regression test for column-last wRot DFT leakage).
	var imagUnit, imagSq, negOne fr.Element
	imagUnit.SetUint64(1 << 48)
	imagSq.Square(&imagUnit)
	negOne.SetOne()
	negOne.Neg(&negOne)
	require.True(t, imagSq.Equal(&negOne), "2^48 must be a primitive 4th root of unity mod Goldilocks p")

	var sum1, sum2 e4.E4
	var y fr.Element
	y.SetUint64(7)
	cur := y
	for range 4 {
		pt := whir.Pow(e4.FromBase(cur), params.NumVars)
		v1 := whir.EvalMultiLinBase(w1, pt)
		v2 := whir.EvalMultiLinBase(w2, pt)
		sum1.Add(&sum1, &v1)
		sum2.Add(&sum2, &v2)
		cur.Mul(&cur, &imagUnit)
	}
	require.False(t, sum1.Equal(&sum2), "4-point sub-coset DFT must NOT cancel column-3 blinding")

	// Regression test for B4: UnmarshalVK must reject under-sized NumVars and
	// PairedGate without lookups.
	vkRaw, err := MarshalVK(vk)
	require.NoError(t, err)

	// Under-sized NumVars = 2 with kQ = 1, kT = 1 (CBIP pad overflows 2^2 = 4).
	badUnderSized := append([]byte(nil), vkRaw...)
	badUnderSized[8], badUnderSized[9], badUnderSized[10], badUnderSized[11] = 0, 0, 0, 2
	badUnderSized[16], badUnderSized[17], badUnderSized[18], badUnderSized[19] = 0, 0, 0, 1
	badUnderSized[20], badUnderSized[21], badUnderSized[22], badUnderSized[23] = 0, 0, 0, 1
	_, err = UnmarshalVK(badUnderSized)
	require.Error(t, err)

	// PairedGate = true with kQ = 0, kT = 0 must be rejected.
	badPaired := append([]byte(nil), vkRaw...)
	badPaired[36] = 1
	_, err = UnmarshalVK(badPaired)
	require.Error(t, err)
}
