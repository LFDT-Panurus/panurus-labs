/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package goldilocks

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/scs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
)

func TestGoldilocksMarshalRoundTripAndHVZKRankOverFp(t *testing.T) {
	spr, err := scs.Compile(&sampleGoldilocksCircuit{})
	require.NoError(t, err)
	pk, vk, err := SetupWithOptions(spr, SetupOptions{Regime: Johnson, LogInvRate: 2, MaxFinalVars: 6})
	require.NoError(t, err)

	vkRaw, err := MarshalVK(vk)
	require.NoError(t, err)
	vkDec, err := UnmarshalVK(vkRaw)
	require.NoError(t, err)
	assert.Equal(t, vk.Digest, vkDec.Digest)

	aVal, bVal := uint64(17), uint64(23)
	outVal := aVal*bVal + bVal*bVal + 7
	full := []fr.Element{fr.NewElement(aVal), fr.NewElement(outVal), fr.NewElement(bVal)}
	proof, err := Prove(spr, pk, full, nil)
	require.NoError(t, err)

	pRaw, err := MarshalProof(proof)
	require.NoError(t, err)
	t.Logf("Goldilocks Johnson rate=2 mu=%d proof size: %d bytes (%.1f KiB)", vk.NumVars, len(pRaw), float64(len(pRaw))/1024)
	pDec, err := UnmarshalProof(pRaw)
	require.NoError(t, err)
	require.NoError(t, Verify(pDec, vkDec, full[:2]))

	// HVZK F_p-rank check (Security Assessment Row 3):
	// Each E4 opening of base-field column a/b/c at an F_{p^4} point reveals 4
	// F_p-linear equations on the final MinRandomRows = 4 random rows. Verify
	// that for a random gate point r ∈ F_{p^4}^mu, the 4x4 matrix over F_p
	// mapping the 4 random base-field rows to the 4 coordinates of a(r) has
	// full rank 4 (i.e., a(r) is uniformly distributed over F_{p^4}!).
	mu := vk.NumVars
	n := 1 << mu
	r := make([]e4.E4, mu)
	for i := range mu {
		_, err = r[i].SetRandom()
		require.NoError(t, err)
	}
	// Columns of M (4x4 over F_p): effect of unit vector at row n-4+j on a(r).
	var mat [4][4]fr.Element
	for j := range whir.MinRandomRows {
		unit := make([]fr.Element, n)
		unit[n-whir.MinRandomRows+j].SetOne()
		val := whir.EvalMultiLinBase(unit, r)
		coords := val.Coords()
		for row := range 4 {
			mat[row][j] = coords[row]
		}
	}
	assert.Equal(t, 4, matrixRankFp(mat), "4 random base-field rows must give full F_p-rank 4 for E4 opening")
}

func matrixRankFp(m [4][4]fr.Element) int {
	rank := 0
	for col := range 4 {
		pivot := -1
		for r := rank; r < 4; r++ {
			if !m[r][col].IsZero() {
				pivot = r

				break
			}
		}
		if pivot < 0 || pivot >= len(m) || rank >= len(m) {
			continue
		}
		m[rank], m[pivot] = m[pivot], m[rank] //nolint:gosec // bounds checked above
		var inv fr.Element
		inv.Inverse(&m[rank][col])
		for c := col; c < 4; c++ {
			m[rank][c].Mul(&m[rank][c], &inv)
		}
		for r := range 4 {
			if r == rank || m[r][col].IsZero() {
				continue
			}
			f := m[r][col]
			var prod fr.Element
			for c := col; c < 4; c++ {
				prod.Mul(&f, &m[rank][c])
				m[r][c].Sub(&m[r][c], &prod)
			}
		}
		rank++
	}

	return rank
}

func FuzzGoldilocksVerifyNoPanic(f *testing.F) {
	spr, err := scs.Compile(&sampleGoldilocksCircuit{})
	if err != nil {
		f.Fatal(err)
	}
	pk, vk, err := SetupWithOptions(spr, SetupOptions{Regime: Johnson, LogInvRate: 2, MaxFinalVars: 6})
	if err != nil {
		f.Fatal(err)
	}
	aVal, bVal := uint64(17), uint64(23)
	outVal := aVal*bVal + bVal*bVal + 7
	full := []fr.Element{fr.NewElement(aVal), fr.NewElement(outVal), fr.NewElement(bVal)}
	proof, err := Prove(spr, pk, full, nil)
	if err != nil {
		f.Fatal(err)
	}
	validRaw, err := MarshalProof(proof)
	if err != nil {
		f.Fatal(err)
	}
	falsePub := []fr.Element{fr.NewElement(aVal), fr.NewElement(outVal + 1)}

	f.Add(validRaw)
	f.Add([]byte{})
	f.Add(validRaw[:len(validRaw)/2])

	f.Fuzz(func(t *testing.T, data []byte) {
		p, uerr := UnmarshalProof(data)
		if uerr != nil {
			return
		}
		_ = Verify(p, vk, full[:2])
		if err := Verify(p, vk, falsePub); err == nil {
			t.Fatal("soundness violation: accepted proof for false public input")
		}
	})
}

func FuzzGoldilocksVKUnmarshalNoPanic(f *testing.F) {
	spr, err := scs.Compile(&sampleGoldilocksCircuit{})
	if err != nil {
		f.Fatal(err)
	}
	_, vk, err := SetupWithOptions(spr, SetupOptions{Regime: Johnson, LogInvRate: 2, MaxFinalVars: 6})
	if err != nil {
		f.Fatal(err)
	}
	validVK, err := MarshalVK(vk)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(validVK)
	f.Add([]byte{})
	f.Add(validVK[:10])
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = UnmarshalVK(data)
	})
}
