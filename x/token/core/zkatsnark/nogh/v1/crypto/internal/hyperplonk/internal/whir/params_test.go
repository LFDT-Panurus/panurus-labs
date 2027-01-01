/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"math"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func TestLogField(t *testing.T) {
	f, _ := new(big.Float).SetInt(fr.Modulus()).Float64()
	if math.Abs(math.Log2(f)-logField) > 1e-9 {
		t.Fatalf("logField = %v, want %v", logField, math.Log2(f))
	}
}

// The round-0 query counts of docs/hyperplonk/THEORY.md §6, which were
// computed by hand from (1 − δ)^t ≤ 2^−128.
func TestRoundZeroQueries(t *testing.T) {
	for _, tc := range []struct {
		logInvRate  int
		ud, jb, cap int
	}{{1, 309, 298, 138}, {2, 189, 138, 67}, {3, 155, 90, 44}, {4, 141, 67, 33}} {
		for regime, want := range map[Regime]int{UniqueDecoding: tc.ud, Johnson: tc.jb, Capacity: tc.cap} {
			p, err := NewParams(16, tc.logInvRate, 4, 128, regime)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Rounds[0].Queries; got != want {
				t.Errorf("ρ=2^-%d %v: %d queries, want %d", tc.logInvRate, regime, got, want)
			}
		}
	}
}

// Every error term of Thm 5.2 / 5.6 is at most 2^−128 for all sizes we use,
// and the schedule accounts for every variable.
func TestAllErrorTermsBelowTarget(t *testing.T) {
	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
		for m := range 25 {
			p, err := NewParams(m, 3, 4, 128, regime)
			if err != nil {
				t.Fatalf("m=%d %v: %v", m, regime, err)
			}
			sum := p.FinalVars
			for _, r := range p.Rounds {
				sum += r.Fold
			}
			if sum != m || p.FinalVars >= 4 && m >= 4 {
				t.Fatalf("m=%d: schedule %+v", m, p)
			}
			worst := ErrorTerm{Log2: math.Inf(-1)}
			for _, e := range p.Errors(64, 16) {
				if e.Log2 > worst.Log2 {
					worst = e
				}
			}
			if worst.Log2 > -128 {
				t.Fatalf("m=%d %v: %s = 2^%.3f", m, regime, worst.Name, worst.Log2)
			}
			if m == 20 {
				q := make([]int, len(p.Rounds))
				for i, r := range p.Rounds {
					q[i] = r.Queries
				}
				t.Logf("m=20 %v: queries per round %v, worst term %s = 2^%.2f", regime, q, worst.Name, worst.Log2)
			}
		}
	}
}

// One query fewer must break the target: the counts are minimal, and the
// check is not vacuous.
func TestQueryCountsAreMinimal(t *testing.T) {
	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
		p, err := NewParams(16, 3, 4, 128, regime)
		if err != nil {
			t.Fatal(err)
		}
		for i := range p.Rounds {
			q := p
			q.Rounds = append([]Round(nil), p.Rounds...)
			q.Rounds[i].Queries--
			if q.Check() == nil {
				t.Fatalf("%v round %d: one query fewer still passes the check", regime, i)
			}
		}
	}
}

func TestNewParamsWithMaxFinalVars(t *testing.T) {
	// Invalid maxFinalVars values must be rejected.
	for _, bad := range []int{-1, MaxFinalVars + 1, 100} {
		if _, err := NewParamsWithMaxFinalVars(16, 3, 4, 128, UniqueDecoding, bad); err == nil {
			t.Fatalf("maxFinalVars=%d: expected error, got nil", bad)
		}
	}

	// maxFinalVars=0 must match NewParams identically.
	for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
		for _, m := range []int{0, 3, 4, 8, 12, 16, 18} {
			p0, err := NewParams(m, 3, 4, 128, regime)
			if err != nil {
				t.Fatalf("NewParams(m=%d, %v): %v", m, regime, err)
			}
			p1, err := NewParamsWithMaxFinalVars(m, 3, 4, 128, regime, 0)
			if err != nil {
				t.Fatalf("NewParamsWithMaxFinalVars(m=%d, %v, 0): %v", m, regime, err)
			}
			if p0.FinalVars != p1.FinalVars || len(p0.Rounds) != len(p1.Rounds) {
				t.Fatalf("m=%d %v: maxFinalVars=0 differs from NewParams: %+v vs %+v", m, regime, p1, p0)
			}
		}
	}

	// m=16 -> FinalVars=4 (3 rounds vs 4); m=18 -> FinalVars=6 (3 rounds vs 4).
	for _, tc := range []struct {
		m         int
		wantFinal int
	}{
		{16, 4},
		{18, 6},
	} {
		for _, regime := range []Regime{UniqueDecoding, Johnson, Capacity} {
			for _, logRate := range []int{1, 2, 3} {
				base, err := NewParams(tc.m, logRate, 4, 128, regime)
				if err != nil {
					t.Fatalf("base m=%d rate=%d %v: %v", tc.m, logRate, regime, err)
				}
				early, err := NewParamsWithMaxFinalVars(tc.m, logRate, 4, 128, regime, 6)
				if err != nil {
					t.Fatalf("early m=%d rate=%d %v: %v", tc.m, logRate, regime, err)
				}
				if err := early.Check(); err != nil {
					t.Fatalf("early.Check() m=%d rate=%d %v: %v", tc.m, logRate, regime, err)
				}
				if early.FinalVars != tc.wantFinal {
					t.Fatalf("m=%d rate=%d %v: FinalVars=%d, want %d", tc.m, logRate, regime, early.FinalVars, tc.wantFinal)
				}
				if len(early.Rounds) != len(base.Rounds)-1 {
					t.Fatalf("m=%d rate=%d %v: rounds=%d, want %d (1 fewer than %d)",
						tc.m, logRate, regime, len(early.Rounds), len(base.Rounds)-1, len(base.Rounds))
				}
			}
		}
	}
}

func TestNewParamsRejectsExceedingMaxLogDomain(t *testing.T) {
	if _, err := NewParams(26, 3, 4, 128, UniqueDecoding); err == nil {
		t.Fatal("expected NewParams(26, 3, ...) to fail because LogDomain=29 > maxLogDomain=28")
	}
}

func TestParamsCheckHardening(t *testing.T) {
	// Empty rounds must fail without panicking.
	if err := (Params{NumVars: 8, SecurityBits: 128}).Check(); err == nil {
		t.Fatal("expected empty Rounds to fail Check")
	}

	base, err := NewParams(12, 3, 4, 128, UniqueDecoding)
	if err != nil {
		t.Fatal(err)
	}

	// Non-zero PoWBits on round i > 0 must be rejected.
	badPoW := base
	badPoW.Rounds = append([]Round(nil), base.Rounds...)
	badPoW.Rounds[1].PoWBits = 8
	if err := badPoW.Check(); err == nil {
		t.Fatal("expected PoWBits > 0 on round 1 to fail Check")
	}

	// Non-squaring LogDomain on round i > 0 must be rejected.
	badDom := base
	badDom.Rounds = append([]Round(nil), base.Rounds...)
	badDom.Rounds[1].LogDomain = badDom.Rounds[0].LogDomain
	if err := badDom.Check(); err == nil {
		t.Fatal("expected non-decrementing LogDomain to fail Check")
	}

	// Zero queries must be rejected.
	badQ := base
	badQ.Rounds = append([]Round(nil), base.Rounds...)
	badQ.Rounds[0].Queries = 0
	if err := badQ.Check(); err == nil {
		t.Fatal("expected Queries == 0 to fail Check")
	}
}
