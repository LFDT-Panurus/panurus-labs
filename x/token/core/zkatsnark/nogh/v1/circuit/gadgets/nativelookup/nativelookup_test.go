/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package nativelookup_test

import (
	"math/big"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func squareTable(n int) []uint64 {
	entries := make([]uint64, n)
	for i := range n {
		entries[i] = uint64(i * i)
	}

	return entries
}

func cubeTable(n int) []uint64 {
	entries := make([]uint64, n)
	for i := range n {
		entries[i] = uint64(i * i * i)
	}

	return entries
}

// baselineSingleCircuit has no lookup: just asserts X == Expected.
type baselineSingleCircuit struct {
	X        frontend.Variable
	Expected frontend.Variable `gnark:",public"`
}

func (c *baselineSingleCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Expected)

	return nil
}

// singleLookupCircuit performs a single native lookup on a unit-coeff wire X.
type singleLookupCircuit struct {
	collector *nativelookup.Collector
	X         frontend.Variable
	Expected  frontend.Variable `gnark:",public"`
}

func (c *singleLookupCircuit) Define(api frontend.API) error {
	nativelookup.AttachToAPI(api, c.collector)
	col := nativelookup.FromAPI(api)
	tbl := col.RegisterTable("squares16", squareTable(16))
	val := tbl.Lookup(api, c.X)
	api.AssertIsEqual(val, c.Expected)

	return nil
}

func TestZeroConstraintsPerUnitWireLookup(t *testing.T) {
	t.Parallel()

	baseCS, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &baselineSingleCircuit{})
	require.NoError(t, err)

	col := nativelookup.NewCollector()
	lookupCS, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &singleLookupCircuit{collector: col})
	require.NoError(t, err)

	// A lookup on a unit-coefficient wire must add 0 SCS constraints!
	assert.Equal(t, baseCS.GetNbConstraints(), lookupCS.GetNbConstraints(),
		"native lookup on unit-coeff wire must add 0 SCS constraints")

	spec, err := col.Spec()
	require.NoError(t, err)
	require.Len(t, spec.Tables, 1)
	require.Len(t, spec.Queries, 1)
	assert.Equal(t, nativelookup.TableID(1), spec.Queries[0].TableID)
	assert.Equal(t, 16, spec.TotalTableEntries())

	// Solve with overridden hint succeeds for valid key.
	witness, err := frontend.NewWitness(&singleLookupCircuit{X: 9, Expected: 81}, ecc.BN254.ScalarField())
	require.NoError(t, err)

	hintOpt := solver.OverrideHint(
		solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
		nativelookup.MakeSolverHint(spec),
	)
	_, err = lookupCS.Solve(witness, hintOpt)
	require.NoError(t, err)

	// Solve WITHOUT overriding hint fails cleanly with NativeLookupHintPlaceholder error.
	_, err = lookupCS.Solve(witness)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NativeLookupHintPlaceholder must be overridden")
}

func TestOutOfRangeKeysFailSolve(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &singleLookupCircuit{collector: col})
	require.NoError(t, err)

	spec, err := col.Spec()
	require.NoError(t, err)

	hintOpt := solver.OverrideHint(
		solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
		nativelookup.MakeSolverHint(spec),
	)

	// Field-wrapped negative key: p - 1.
	pMinus1 := new(big.Int).Sub(ecc.BN254.ScalarField(), big.NewInt(1))

	cases := []struct {
		name string
		key  any
	}{
		{name: "exact_upper_bound", key: 16},
		{name: "large_out_of_range", key: 1000},
		{name: "field_wrapped_negative", key: pMinus1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, err := frontend.NewWitness(&singleLookupCircuit{X: tc.key, Expected: 0}, ecc.BN254.ScalarField())
			require.NoError(t, err)
			_, err = cs.Solve(w, hintOpt)
			require.Error(t, err)
		})
	}
}

// nonUnitAndLinearComboCircuit tests lookups on:
//   - scaled wire: api.Mul(X, 3) (non-unit CoeffID)
//   - multi-term linear combination: api.Add(X, Y)
//   - scaled linear combination: api.Add(api.Mul(X, 2), api.Mul(Y, 3))
//   - multiple tables in the same circuit
type nonUnitAndLinearComboCircuit struct {
	collector *nativelookup.Collector
	X         frontend.Variable
	Y         frontend.Variable
	ExpScaled frontend.Variable `gnark:",public"`
	ExpSum    frontend.Variable `gnark:",public"`
	ExpCombo  frontend.Variable `gnark:",public"`
}

func (c *nonUnitAndLinearComboCircuit) Define(api frontend.API) error {
	sq := c.collector.RegisterTable("squares64", squareTable(64))
	cb := c.collector.RegisterTable("cubes64", cubeTable(64))

	// Duplicate registration with identical entries must deduplicate to same TableID.
	sqDup := c.collector.RegisterTable("squares64", squareTable(64))
	if sqDup.ID() != sq.ID() {
		panic("duplicate table registration returned different ID")
	}

	scaled := api.Mul(c.X, 3)
	sum := api.Add(c.X, c.Y)
	combo := api.Add(api.Mul(c.X, 2), api.Mul(c.Y, 3))

	api.AssertIsEqual(sq.Lookup(api, scaled), c.ExpScaled)
	api.AssertIsEqual(cb.Lookup(api, sum), c.ExpSum)
	api.AssertIsEqual(sq.Lookup(api, combo), c.ExpCombo)

	return nil
}

func TestNonUnitCoeffAndLinearCombinations(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &nonUnitAndLinearComboCircuit{collector: col})
	require.NoError(t, err)

	spec, err := col.Spec()
	require.NoError(t, err)
	require.Len(t, spec.Tables, 2)
	require.Len(t, spec.Queries, 3)
	assert.Equal(t, nativelookup.TableID(1), spec.Queries[0].TableID)
	assert.Equal(t, nativelookup.TableID(2), spec.Queries[1].TableID)
	assert.Equal(t, nativelookup.TableID(1), spec.Queries[2].TableID)

	// Verify X=4, Y=5:
	//   scaled = 12 => 12^2 = 144
	//   sum    = 9  => 9^3  = 729
	//   combo  = 23 => 23^2 = 529
	w, err := frontend.NewWitness(&nonUnitAndLinearComboCircuit{
		X:         4,
		Y:         5,
		ExpScaled: 144,
		ExpSum:    729,
		ExpCombo:  529,
	}, ecc.BN254.ScalarField())
	require.NoError(t, err)

	hintOpt := solver.OverrideHint(
		solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
		nativelookup.MakeSolverHint(spec),
	)
	_, err = cs.Solve(w, hintOpt)
	require.NoError(t, err)

	// Wrong expected value must fail solve.
	badW, err := frontend.NewWitness(&nonUnitAndLinearComboCircuit{
		X:         4,
		Y:         5,
		ExpScaled: 145,
		ExpSum:    729,
		ExpCombo:  529,
	}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	_, err = cs.Solve(badW, hintOpt)
	require.Error(t, err)
}

// constantFoldCircuit performs a lookup on a compile-time constant key.
type constantFoldCircuit struct {
	collector *nativelookup.Collector
	Expected  frontend.Variable `gnark:",public"`
}

func (c *constantFoldCircuit) Define(api frontend.API) error {
	tbl := c.collector.RegisterTable("squares16", squareTable(16))
	val := tbl.Lookup(api, 7) // constant 7 => 49, 0 constraints, 0 queries
	api.AssertIsEqual(val, c.Expected)

	return nil
}

func TestConstantFolding(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &constantFoldCircuit{collector: col})
	require.NoError(t, err)

	spec, err := col.Spec()
	require.NoError(t, err)
	assert.Empty(t, spec.Queries, "constant-folded lookup must record 0 queries")
	assert.Equal(t, 1, cs.GetNbConstraints(), "only the single AssertIsEqual constraint should exist")

	// Because 0 hints were emitted, solving does not even require overriding the hint.
	w, err := frontend.NewWitness(&constantFoldCircuit{Expected: 49}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	_, err = cs.Solve(w)
	require.NoError(t, err)
}

// outOfBoundsConstantCircuit tests that a compile-time out-of-bounds constant
// key fails cleanly during Solve.
type outOfBoundsConstantCircuit struct {
	collector *nativelookup.Collector
	Expected  frontend.Variable `gnark:",public"`
}

func (c *outOfBoundsConstantCircuit) Define(api frontend.API) error {
	tbl := c.collector.RegisterTable("squares16", squareTable(16))
	val := tbl.Lookup(api, 99) // out of bounds
	api.AssertIsEqual(val, c.Expected)

	return nil
}

func TestOutOfBoundsConstantFailsSolve(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &outOfBoundsConstantCircuit{collector: col})
	require.NoError(t, err)

	spec, err := col.Spec()
	require.NoError(t, err)

	w, err := frontend.NewWitness(&outOfBoundsConstantCircuit{Expected: 0}, ecc.BN254.ScalarField())
	require.NoError(t, err)

	hintOpt := solver.OverrideHint(
		solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
		nativelookup.MakeSolverHint(spec),
	)
	_, err = cs.Solve(w, hintOpt)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "out of range")

	// Soundness: even a malicious prover overriding the hint to return a forged
	// value must be rejected by the constraint system.
	maliciousHintOpt := solver.OverrideHint(
		solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
		func(_ *big.Int, _ []*big.Int, results []*big.Int) error {
			results[0].SetUint64(0)

			return nil
		},
	)
	_, err = cs.Solve(w, maliciousHintOpt)
	require.Error(t, err, "out-of-bounds constant lookup must remain unsatisfiable even when hint is bypassed")
}

func TestConstraintSystemWrapAndUnwrap(t *testing.T) {
	t.Parallel()

	plainCS, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &baselineSingleCircuit{})
	require.NoError(t, err)

	unwrapped, spec := nativelookup.Unwrap(plainCS)
	assert.Equal(t, plainCS, unwrapped)
	assert.Nil(t, spec)

	wantSpec := &nativelookup.Spec{
		Tables: []nativelookup.Table{{ID: 1, Name: "t", Entries: []uint64{10, 20}}},
	}
	wrapped := &nativelookup.ConstraintSystem{
		ConstraintSystem: plainCS,
		Spec:             wantSpec,
	}

	unwrapped, gotSpec := nativelookup.Unwrap(wrapped)
	assert.Equal(t, plainCS, unwrapped)
	assert.Equal(t, wantSpec, gotSpec)

	var nilWrapped *nativelookup.ConstraintSystem
	unwrapped, gotSpec = nativelookup.Unwrap(nilWrapped)
	assert.Nil(t, unwrapped)
	assert.Nil(t, gotSpec)
}

func TestCollectorDefensiveCopiesAndConflicts(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	entries := []uint64{1, 2, 3}
	h := col.RegisterTable("t1", entries)
	assert.Equal(t, nativelookup.TableID(1), h.ID())

	// Mutating caller's slice must not affect registered table.
	entries[0] = 999
	spec, err := col.Spec()
	require.NoError(t, err)
	assert.Equal(t, uint64(1), spec.Tables[0].Entries[0])

	// Mutating returned Spec must not affect Collector's internal copy.
	spec.Tables[0].Entries[1] = 888
	spec2, err := col.Spec()
	require.NoError(t, err)
	assert.Equal(t, uint64(2), spec2.Tables[0].Entries[1])

	// Conflicting duplicate name must panic.
	assert.Panics(t, func() {
		col.RegisterTable("t1", []uint64{1, 2, 4})
	})

	// Empty table must panic.
	assert.Panics(t, func() {
		col.RegisterTable("empty", nil)
	})
}

func TestSpecValidate(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		spec    *nativelookup.Spec
		wantErr string
	}{
		{
			name:    "nil_spec",
			spec:    nil,
			wantErr: "spec is nil",
		},
		{
			name: "valid_empty_spec",
			spec: &nativelookup.Spec{},
		},
		{
			name: "valid_spec",
			spec: &nativelookup.Spec{
				Tables: []nativelookup.Table{
					{ID: 1, Name: "t1", Entries: []uint64{10, 20}},
					{ID: 2, Name: "t2", Entries: []uint64{30}},
				},
				Queries: []nativelookup.Query{
					{TableID: 1, KeyVID: 0, ValVID: 1},
					{TableID: 2, KeyVID: 2, ValVID: 3},
				},
			},
		},
		{
			name: "table_id_zero",
			spec: &nativelookup.Spec{
				Tables: []nativelookup.Table{
					{ID: 0, Name: "bad", Entries: []uint64{1}},
				},
			},
			wantErr: "invalid ID",
		},
		{
			name: "non_sequential_table_id",
			spec: &nativelookup.Spec{
				Tables: []nativelookup.Table{
					{ID: 1, Name: "t1", Entries: []uint64{1}},
					{ID: 3, Name: "t3", Entries: []uint64{2}},
				},
			},
			wantErr: "invalid ID",
		},
		{
			name: "empty_table_entries",
			spec: &nativelookup.Spec{
				Tables: []nativelookup.Table{
					{ID: 1, Name: "empty", Entries: nil},
				},
			},
			wantErr: "no entries",
		},
		{
			name: "query_table_id_zero",
			spec: &nativelookup.Spec{
				Tables:  []nativelookup.Table{{ID: 1, Name: "t1", Entries: []uint64{1}}},
				Queries: []nativelookup.Query{{TableID: 0, KeyVID: 0, ValVID: 1}},
			},
			wantErr: "invalid table ID",
		},
		{
			name: "query_table_id_out_of_range",
			spec: &nativelookup.Spec{
				Tables:  []nativelookup.Table{{ID: 1, Name: "t1", Entries: []uint64{1}}},
				Queries: []nativelookup.Query{{TableID: 2, KeyVID: 0, ValVID: 1}},
			},
			wantErr: "invalid table ID",
		},
		{
			name: "query_negative_key_vid",
			spec: &nativelookup.Spec{
				Tables:  []nativelookup.Table{{ID: 1, Name: "t1", Entries: []uint64{1}}},
				Queries: []nativelookup.Query{{TableID: 1, KeyVID: -1, ValVID: 1}},
			},
			wantErr: "negative KeyVID",
		},
		{
			name: "query_negative_val_vid",
			spec: &nativelookup.Spec{
				Tables:  []nativelookup.Table{{ID: 1, Name: "t1", Entries: []uint64{1}}},
				Queries: []nativelookup.Query{{TableID: 1, KeyVID: 0, ValVID: -2}},
			},
			wantErr: "negative ValVID",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.spec.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			}
		})
	}
}
