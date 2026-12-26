/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/transcript"
)

func TestGoldilocksWHIRProofMarshalRoundTrip(t *testing.T) {
	params, err := NewParamsWithOptions(8, 2, 4, 128, Johnson, 6, 0)
	require.NoError(t, err)
	n := 1 << 8
	w := make([]fr.Element, n)
	for i := range w {
		w[i].SetUint64(uint64(i + 1))
	}
	cW, err := CommitBaseSalted(params, w)
	require.NoError(t, err)
	defer cW.Release()
	mask, err := SampleAndCommitMask(params)
	require.NoError(t, err)
	defer mask.Release()

	pt := make([]e4.E4, 8)
	for i := range pt {
		pt[i].SetUint64(uint64(i + 3))
	}
	forms := []Form{At(pt)}
	vals, mVals := EvaluationsWithMask([]*CommittedBase{cW}, mask, forms)
	proof, err := OpenBatchWithMask(transcript.New("rt"), params, []*CommittedBase{cW}, forms, vals, mVals, mask)
	require.NoError(t, err)

	raw, err := MarshalProof(proof)
	require.NoError(t, err)
	dec, err := UnmarshalProof(raw)
	require.NoError(t, err)

	require.NoError(t, VerifyBatchWithCache(
		transcript.New("rt"), params,
		[]Digest{cW.Root}, []int{1}, []bool{true},
		forms, vals, dec, nil,
	))

	// Truncated & trailing-byte proofs must fail.
	_, err = UnmarshalProof(raw[:len(raw)-1])
	require.Error(t, err)
	_, err = UnmarshalProof(append(raw, 0x00))
	require.Error(t, err)
}

func FuzzGoldilocksWhirUnmarshalAndVerify(f *testing.F) {
	params, err := NewParamsWithOptions(8, 2, 4, 128, Johnson, 6, 0)
	if err != nil {
		f.Fatal(err)
	}
	n := 1 << 8
	w := make([]fr.Element, n)
	for i := range w {
		w[i].SetUint64(uint64(i + 1))
	}
	cW, err := CommitBaseSalted(params, w)
	if err != nil {
		f.Fatal(err)
	}
	mask, err := SampleAndCommitMask(params)
	if err != nil {
		f.Fatal(err)
	}
	pt := make([]e4.E4, 8)
	for i := range pt {
		pt[i].SetUint64(uint64(i + 7))
	}
	forms := []Form{At(pt)}
	vals, mVals := EvaluationsWithMask([]*CommittedBase{cW}, mask, forms)
	proof, err := OpenBatchWithMask(transcript.New("fuzz"), params, []*CommittedBase{cW}, forms, vals, mVals, mask)
	if err != nil {
		f.Fatal(err)
	}
	validRaw, err := MarshalProof(proof)
	if err != nil {
		f.Fatal(err)
	}

	// False statement (tampered value) for soundness oracle.
	falseVals := [][]e4.E4{{}}
	one := e4.One()
	falseVals[0] = append([]e4.E4(nil), vals[0]...)
	falseVals[0][0].Add(&falseVals[0][0], &one)

	f.Add(validRaw)
	f.Add([]byte{})
	f.Add(validRaw[:len(validRaw)/2])
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		dec, uerr := UnmarshalProof(data)
		if uerr != nil {
			return
		}
		// Must never panic on arbitrary valid-encoded proofs, and must NEVER
		// accept a false evaluation statement.
		_ = VerifyBatchWithCache(
			transcript.New("fuzz"), params,
			[]Digest{cW.Root}, []int{1}, []bool{true},
			forms, vals, dec, nil,
		)
		if err := VerifyBatchWithCache(
			transcript.New("fuzz"), params,
			[]Digest{cW.Root}, []int{1}, []bool{true},
			forms, falseVals, dec, nil,
		); err == nil {
			t.Fatal("soundness violation: accepted false evaluation statement")
		}
	})
}
