/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gvec

import (
	"testing"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

func randE4Slice(t *testing.T, n int) []e4.E4 {
	t.Helper()
	s := make([]e4.E4, n)
	for i := range s {
		_, err := s[i].SetRandom()
		require.NoError(t, err)
	}

	return s
}

func randBaseSlice(t *testing.T, n int) []fr.Element {
	t.Helper()
	s := make([]fr.Element, n)
	for i := range s {
		var x e4.E4
		_, err := x.SetRandom()
		require.NoError(t, err)
		s[i] = x.B0.A0
	}

	return s
}

func TestFoldBaseMatchesFold(t *testing.T) {
	const n = 64
	base := randBaseSlice(t, n)
	ext := make([]e4.E4, n)
	FromBase(ext, base)

	var r e4.E4
	_, err := r.SetRandom()
	require.NoError(t, err)

	got := make([]e4.E4, n/2)
	want := make([]e4.E4, n/2)
	FoldBase(got, base, r)
	Fold(want, ext, r)
	for i := range got {
		assert.True(t, got[i].Equal(&want[i]))
	}
}

func TestInnerProdBaseExtAndStrided4(t *testing.T) {
	const n = 32
	base := randBaseSlice(t, 4*n)
	ext := make([]e4.E4, 4*n)
	FromBase(ext, base)
	w := randE4Slice(t, 4*n)

	got := InnerProdBaseExt(base, w)
	want := InnerProd(ext, w)
	assert.True(t, got.Equal(&want))

	wCol := randE4Slice(t, n)
	for col := range 4 {
		gotCol := InnerProdStrided4BaseExt(base, wCol, col)
		var wantCol, prod e4.E4
		for i := range n {
			prod.MulByBase(&wCol[i], &base[4*i+col])
			wantCol.Add(&wantCol, &prod)
		}
		assert.True(t, gotCol.Equal(&wantCol))
	}
}

func TestEqAndProductEval12(t *testing.T) {
	pt := randE4Slice(t, 5)
	eq := make([]e4.E4, 1<<5)
	Eq(eq, pt)

	// Sum of eq(pt, ·) over the Boolean hypercube must equal 1.
	var sum e4.E4
	for i := range eq {
		sum.Add(&sum, &eq[i])
	}
	assert.True(t, sum.IsOne())

	// ProductEval12: s0 + s1 == InnerProd(f, w)
	f := randE4Slice(t, 32)
	w := randE4Slice(t, 32)
	claim := InnerProd(f, w)
	s1, s2 := ProductEval12(f, w)
	var s0 e4.E4
	s0.Sub(&claim, &s1)

	var wantS0, prod e4.E4
	for i := 0; i < len(f); i += 2 {
		prod.Mul(&f[i], &w[i])
		wantS0.Add(&wantS0, &prod)
	}
	assert.True(t, s0.Equal(&wantS0))
	assert.False(t, s2.IsZero())
}

func TestWiringLeavesAndClear(t *testing.T) {
	const n = 16
	w := randBaseSlice(t, n)
	sigma := randBaseSlice(t, n)
	var beta, gamma e4.E4
	_, err := beta.SetRandom()
	require.NoError(t, err)
	_, err = gamma.SetRandom()
	require.NoError(t, err)

	num := make([]e4.E4, n)
	den := make([]e4.E4, n)
	WiringLeaves(num, den, w, sigma, 100, beta, gamma)

	for i := range n {
		var idElem fr.Element
		idElem.SetUint64(uint64(100 + i))
		var expectedNum, expectedDen, bw e4.E4
		bw.MulByBase(&beta, &w[i])
		expectedNum.Add(&gamma, &bw)
		expectedNum.AddBase(&expectedNum, &idElem)
		expectedDen.Add(&gamma, &bw)
		expectedDen.AddBase(&expectedDen, &sigma[i])
		assert.True(t, num[i].Equal(&expectedNum))
		assert.True(t, den[i].Equal(&expectedDen))
	}

	Clear(w)
	ClearE4(num)
	for i := range n {
		assert.True(t, w[i].IsZero())
		assert.True(t, num[i].IsZero())
	}
}
