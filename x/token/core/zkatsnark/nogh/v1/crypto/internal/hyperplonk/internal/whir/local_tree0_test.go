/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/transcript"
)

func TestLocalTree0AndOmitTree0(t *testing.T) {
	prevOcto := OctopusProofs()
	prevBatch := BatchedStatement()
	SetOctopusProofs(true)
	SetBatchedStatement(true)
	defer func() {
		SetOctopusProofs(prevOcto)
		SetBatchedStatement(prevBatch)
	}()

	// Validation errors on NewLocalTree0.
	if _, err := NewLocalTree0(nil, 4); err == nil {
		t.Fatal("NewLocalTree0(nil) must fail")
	}
	if _, err := NewLocalTree0(&Committed{}, 4); err == nil {
		t.Fatal("NewLocalTree0(empty) must fail")
	}

	// Test both single-round (m=4 -> len(p.Rounds)==1, FinalQueries) and
	// multi-round (m=10 -> len(p.Rounds)>1, Round 0) OmitTree0 paths.
	for _, m := range []int{4, 10} {
		p := mustParams(t, m, Johnson)
		vk, err := Commit(p, randomTable(m), randomTable(m), randomTable(m))
		if err != nil {
			t.Fatal(err)
		}
		w, err := CommitSalted(p, randomTable(m))
		if err != nil {
			t.Fatal(err)
		}
		defer w.Release()

		// Salted commitment must be rejected by NewLocalTree0.
		if _, err := NewLocalTree0(w, p.Rounds[0].Fold); err == nil {
			t.Fatalf("m=%d: NewLocalTree0 must reject salted commitment", m)
		}
		if _, err := NewLocalTree0(vk, -1); err == nil {
			t.Fatalf("m=%d: NewLocalTree0 must reject negative fold", m)
		}

		lt0, err := NewLocalTree0(vk, p.Rounds[0].Fold)
		if err != nil {
			t.Fatalf("m=%d: NewLocalTree0: %v", m, err)
		}

		cs := []*Committed{vk, w}
		roots := []Digest{vk.Root, w.Root}
		nbPolys := []int{3, 1}
		salted := []bool{false, true}
		forms := Points([][]fr.Element{randomPoint(m), randomPoint(m)})
		values := Evaluations(cs, forms)

		cm, err := CommitMask(p)
		if err != nil {
			t.Fatal(err)
		}
		defer cm.ReleaseWithTables()

		proof, err := OpenBatchWithMaskValuesWeightsAndOmitTree0(
			transcript.New("lt0"), p, cs, forms, values, nil, cm, 0, nil, true,
		)
		if err != nil {
			t.Fatalf("m=%d: OpenBatch OmitTree0: %v", m, err)
		}
		defer proof.Release()
		if !proof.OmitTree0 {
			t.Fatalf("m=%d: expected proof.OmitTree0 == true", m)
		}

		// Valid verification with matching LocalTree0.
		if err := VerifyBatchWithLocalTree0(transcript.New("lt0"), p, roots, nbPolys, salted, forms, values, proof, nil, lt0); err != nil {
			t.Fatalf("m=%d: VerifyBatchWithLocalTree0: %v", m, err)
		}

		// Nil LocalTree0 must be rejected.
		if err := VerifyBatchWithLocalTree0(transcript.New("lt0"), p, roots, nbPolys, salted, forms, values, proof, nil, nil); err == nil {
			t.Fatalf("m=%d: accepted OmitTree0 proof with nil LocalTree0", m)
		}

		// Mismatched Root must be rejected.
		badRoot := *lt0
		badRoot.Root[0] ^= 0x01
		if err := VerifyBatchWithLocalTree0(transcript.New("lt0"), p, roots, nbPolys, salted, forms, values, proof, nil, &badRoot); err == nil {
			t.Fatalf("m=%d: accepted OmitTree0 proof with mismatched LocalTree0.Root", m)
		}

		// Mismatched LeafLen must be rejected.
		badLen := *lt0
		badLen.LeafLen--
		if err := VerifyBatchWithLocalTree0(transcript.New("lt0"), p, roots, nbPolys, salted, forms, values, proof, nil, &badLen); err == nil {
			t.Fatalf("m=%d: accepted OmitTree0 proof with wrong LeafLen", m)
		}

		// Corrupted local leaf element must fail verification (sumcheck/fold).
		corrupt := *lt0
		corrupt.Leaves = append([]fr.Element(nil), lt0.Leaves...)
		for i := range corrupt.Leaves {
			corrupt.Leaves[i][0] ^= 1
		}
		if err := VerifyBatchWithLocalTree0(transcript.New("lt0"), p, roots, nbPolys, salted, forms, values, proof, nil, &corrupt); err == nil {
			t.Fatalf("m=%d: accepted OmitTree0 proof with corrupted LocalTree0 leaves", m)
		}
	}
}
