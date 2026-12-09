// Copyright 2020-2026 Consensys Software Inc.
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

package hyperplonk

import (
	"os"
	"runtime"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

// TestJointRank is the zero-knowledge rank condition for one whole proof, at
// full size and for everything at once (docs/hyperplonk/ZK-SECURITY.md,
// step 3).
//
// Rows: every value a proof reveals that is a linear function of W — the
// codeword values in all opened first-iteration leaves, W on every form of
// the batch except the merged pad constraint (a public constant), and W at
// the mask's out-of-domain point.
// Columns: the least set of random entries a circuit can have — the rows of
// column 3 outside the pad, and one random row in each wire column.
//
// Full row rank means all revealed values are jointly uniform and
// independent of the witness and of the pad. The test runs only when
// HP_JOINT_RANK is set:
//
//	HP_JOINT_RANK=1 go test -run TestJointRank -v ./backend/hyperplonk/bn254/
func TestJointRank(t *testing.T) {
	if os.Getenv("HP_JOINT_RANK") == "" {
		t.Skip("set HP_JOINT_RANK=1 to run")
	}
	for _, regime := range []Regime{Johnson, UniqueDecoding} {
		for run := range 2 {
			f := newFixture(t, regime)
			proof, err := proveWires(f.pk, f.public, f.w)
			if err != nil {
				t.Fatal(err)
			}
			// replay the verifier up to the opening
			params, _ := f.vk.params()
			claims, linear, tr, err := piop.Verify(f.vk.index(), f.public, proof.PIOP)
			if err != nil {
				t.Fatal(err)
			}
			forms, _, err := statement(claims, linear, tr.Challenge("constraints"), f.vk.NumVars)
			if err != nil {
				t.Fatal(err)
			}
			roots := make([]whir.Digest, 2)
			roots[0] = f.vk.Root
			copy(roots[1][:], proof.PIOP.WCommit)
			rev, err := whir.Reveal(tr, params, roots, []int{3, 1}, []bool{false, true}, forms, proof.Values, proof.Opening)
			if err != nil {
				t.Fatal(err)
			}

			m := params.NumVars
			size := 1 << m
			var points [][]fr.Element
			seen := map[int]bool{}
			for _, leaf := range rev.Leaves {
				if seen[leaf] {
					continue
				}
				seen[leaf] = true
				for _, x := range whir.LeafPoints(params, leaf) {
					points = append(points, whir.Pow(x, m))
				}
			}
			nbCodeword := len(points)
			for _, form := range forms[:len(forms)-1] {
				points = append(points, form[0].Point)
			}
			points = append(points, rev.MaskPoint)

			// the least configuration: the rows of column 3 outside the pad
			// and one random row per wire column
			n := 1 << f.vk.NumVars
			var cols []int
			for _, c := range randomColumns(f.pk.index) {
				if c%4 == 3 || c/4 == n-1 {
					cols = append(cols, c)
				}
			}
			mat := make([][]fr.Element, len(points))
			parallel(len(points), func(i int) {
				row := make(polynomial.MultiLin, size)
				row[0].SetOne()
				row.Eq(points[i])
				sub := make([]fr.Element, len(cols))
				for j, c := range cols {
					sub[j] = row[c]
				}
				mat[i] = sub
			})
			got := parallelRank(mat)
			t.Logf("%-14v run %d: 2^%d rows; %d distinct leaves = %d codeword values, %d evaluations; %d random entries; rank %d of %d",
				regime, run+1, f.vk.NumVars, len(seen), nbCodeword, len(points)-nbCodeword, len(cols), got, len(points))
			if got != len(points) {
				t.Fatalf("%v: rank %d for %d revealed values", regime, got, len(points))
			}
		}
	}
}

func parallel(n int, f func(i int)) {
	var wg sync.WaitGroup
	workers := runtime.NumCPU()
	for w := range workers {
		wg.Go(func() {
			for i := w; i < n; i += workers {
				f(i)
			}
		})
	}
	wg.Wait()
}

// parallelRank is Gaussian elimination with the row updates of each pivot
// step done in parallel. It destroys m.
func parallelRank(m [][]fr.Element) int {
	r := 0
	for col := 0; r < len(m) && col < len(m[0]); col++ {
		piv := -1
		for i := r; i < len(m); i++ {
			if !m[i][col].IsZero() {
				piv = i

				break
			}
		}
		if piv < 0 {
			continue
		}
		m[r], m[piv] = m[piv], m[r]
		var inv fr.Element
		inv.Inverse(&m[r][col])
		pivot := m[r]
		rest := m[r+1:]
		parallel(len(rest), func(i int) {
			row := rest[i]
			if row[col].IsZero() {
				return
			}
			var f, x fr.Element
			f.Mul(&row[col], &inv)
			for j := col; j < len(row); j++ {
				x.Mul(&f, &pivot[j])
				row[j].Sub(&row[j], &x)
			}
		})
		r++
	}

	return r
}
