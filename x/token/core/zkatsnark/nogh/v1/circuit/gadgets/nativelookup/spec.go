/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package nativelookup provides a zero-fork gnark frontend bridge for native
// LogUp-GKR lookup tables. Circuits register static 1D lookup tables and emit
// zero-gate lookup queries via a Collector attached to the gnark compiler; the
// resulting Spec is wrapped alongside the compiled constraint.ConstraintSystem
// so native-lookup backends (such as HyperPlonk / HyperPlonk-Johnson) can prove
// and verify lookups without modifying upstream gnark.
package nativelookup

import (
	"math"
	"math/big"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

func init() {
	solver.RegisterHint(NativeLookupHintPlaceholder)
}

// TableID is a 1-based identifier for a registered static lookup table.
// Zero is reserved to denote unused or padding rows that do not perform a lookup.
type TableID uint32

// Table describes a static 1D lookup table mapping key in [0, len(Entries))
// to Entries[key].
type Table struct {
	ID      TableID
	Name    string
	Entries []uint64
}

// Query records a single native lookup asserting that wire ValVID equals
// Table[TableID].Entries[wire KeyVID].
type Query struct {
	TableID TableID
	KeyVID  int // internal/public/secret wire ID in the SparseR1CS
	ValVID  int // internal wire ID produced by NativeLookupHintPlaceholder
}

// Spec is the immutable lookup specification extracted during circuit compilation.
type Spec struct {
	Tables  []Table
	Queries []Query
}

// Validate checks that s is structurally sound:
//   - s is non-nil
//   - table IDs are unique, non-zero, and sequential (1..len(Tables))
//   - every table has at least one entry
//   - every query references a valid table ID and has non-negative KeyVID and ValVID
//   - total table entries is positive whenever queries are present
func (s *Spec) Validate() error {
	if s == nil {
		return errors.New("nativelookup: spec is nil")
	}

	for i, tbl := range s.Tables {
		expectedID := TableID(i + 1)
		if tbl.ID == 0 || tbl.ID != expectedID {
			return errors.Errorf("nativelookup: table[%d] has invalid ID %d (expected %d)", i, tbl.ID, expectedID)
		}
		if len(tbl.Entries) == 0 {
			return errors.Errorf("nativelookup: table %d (%q) has no entries", tbl.ID, tbl.Name)
		}
	}

	for i, q := range s.Queries {
		if q.TableID == 0 || int(q.TableID) > len(s.Tables) {
			return errors.Errorf("nativelookup: query[%d] references invalid table ID %d (have %d tables)", i, q.TableID, len(s.Tables))
		}
		if q.KeyVID < 0 {
			return errors.Errorf("nativelookup: query[%d] has negative KeyVID %d", i, q.KeyVID)
		}
		if q.ValVID < 0 {
			return errors.Errorf("nativelookup: query[%d] has negative ValVID %d", i, q.ValVID)
		}
	}

	if len(s.Queries) > 0 && s.TotalTableEntries() == 0 {
		return errors.New("nativelookup: queries present but total table entries is zero")
	}

	return nil
}

// TotalTableEntries returns the sum of entry counts across all tables in s.
func (s *Spec) TotalTableEntries() int {
	if s == nil {
		return 0
	}
	total := 0
	for i := range s.Tables {
		total += len(s.Tables[i].Entries)
	}

	return total
}

// Lookup resolves Table[id].Entries[key], returning an error if s is nil,
// id does not identify a table in s, or key is out of range.
func (s *Spec) Lookup(id TableID, key uint64) (uint64, error) {
	if s == nil {
		return 0, errors.New("nativelookup: spec is nil")
	}
	if id == 0 || int(id) > len(s.Tables) {
		return 0, errors.Errorf("nativelookup: unknown table ID %d", id)
	}
	tbl := &s.Tables[id-1]
	if tbl.ID != id {
		return 0, errors.Errorf("nativelookup: table ID mismatch at index %d (got %d, want %d)", id-1, tbl.ID, id)
	}
	if key >= uint64(len(tbl.Entries)) {
		return 0, errors.Errorf("nativelookup: key %d out of range for table %d (%q, len=%d)", key, id, tbl.Name, len(tbl.Entries))
	}

	return tbl.Entries[key], nil
}

// ConstraintSystem wraps a compiled gnark constraint.ConstraintSystem with
// its native lookup Spec so ProofSystemBackend.Setup/Prove receive both
// without modifying upstream gnark or the ProofSystemBackend interface.
type ConstraintSystem struct {
	constraint.ConstraintSystem
	Spec *Spec
}

// Unwrap extracts the underlying constraint.ConstraintSystem and *Spec from cs.
// If cs is not a *ConstraintSystem, it returns (cs, nil).
func Unwrap(cs constraint.ConstraintSystem) (constraint.ConstraintSystem, *Spec) {
	if wrapped, ok := cs.(*ConstraintSystem); ok && wrapped != nil {
		return wrapped.ConstraintSystem, wrapped.Spec
	}

	return cs, nil
}

// NativeLookupHintPlaceholder is the compile-time gnark hint used to allocate
// zero-gate value wires for native lookups. It always returns an error if
// executed directly so backends that do not support native lookups fail cleanly
// instead of silently mis-solving. Native-lookup provers override this hint via
// solver.OverrideHint(solver.GetHintID(NativeLookupHintPlaceholder), MakeSolverHint(spec)).
func NativeLookupHintPlaceholder(_ *big.Int, _ []*big.Int, _ []*big.Int) error {
	return errors.New("nativelookup: NativeLookupHintPlaceholder must be overridden by a native-lookup prover (hyperplonk / hyperplonk-johnson / hyperplonk-capacity)")
}

// MakeSolverHint returns a gnark solver.Hint that resolves native lookup hints
// against spec. Expected inputs are [tableID, key]; it sets results[0] to
// Table[tableID].Entries[key] or returns an error if tableID is invalid or key
// is not a uint64 in [0, len(Entries)).
func MakeSolverHint(spec *Spec) solver.Hint {
	return func(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
		if spec == nil {
			return errors.New("nativelookup: solver hint called with nil spec")
		}
		if len(inputs) != 2 {
			return errors.Errorf("nativelookup: expected 2 hint inputs [tableID, key], got %d", len(inputs))
		}
		if len(results) != 1 {
			return errors.Errorf("nativelookup: expected 1 hint output, got %d", len(results))
		}

		if !inputs[0].IsUint64() || inputs[0].Uint64() == 0 || inputs[0].Uint64() > math.MaxUint32 {
			return errors.Errorf("nativelookup: invalid table ID %s", inputs[0].String())
		}
		tableID := TableID(inputs[0].Uint64()) // #nosec G115 -- bounded to [1, math.MaxUint32] above

		if !inputs[1].IsUint64() {
			return errors.Errorf("nativelookup: lookup key %s is not a valid uint64", inputs[1].String())
		}
		key := inputs[1].Uint64()

		val, err := spec.Lookup(tableID, key)
		if err != nil {
			return err
		}
		results[0].SetUint64(val)

		return nil
	}
}
