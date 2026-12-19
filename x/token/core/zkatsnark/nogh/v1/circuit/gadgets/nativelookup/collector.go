/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package nativelookup

import (
	"slices"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// compilerKVStore matches gnark's internal/kvstore.Store via structural typing
// so a Collector can be attached to and retrieved from a frontend.Compiler
// without modifying upstream gnark.
type compilerKVStore interface {
	SetKeyValue(key, value any)
	GetKeyValue(key any) any
}

type collectorKey struct{}

// Collector accumulates static lookup tables and native lookup queries during
// circuit compilation and produces an immutable, validated *Spec afterward.
//
// Security warning: Lookup allocates hint output wires with ZERO SparseR1CS
// constraints. A raw constraint.ConstraintSystem compiled with a Collector MUST
// be wrapped via NewConstraintSystem and proved/verified ONLY on a native
// LogUp-GKR backend (HyperPlonk). Passing the unwrapped CS to Plonk/PlonkFRI
// would leave every lookup output wire unconstrained against malicious provers.
//
// A Collector is single-use: calling Spec seals it so accidental reuse across
// multiple frontend.Compile invocations panics instead of corrupting the Spec.
type Collector struct {
	tables  []Table
	byName  map[string]TableID
	queries []Query
	sealed  bool
}

// NewCollector creates an empty Collector ready to register tables and record
// native lookup queries during circuit compilation.
func NewCollector() *Collector {
	return &Collector{
		byName: make(map[string]TableID),
	}
}

// AttachToAPI attaches c to api's underlying compiler kvstore so gadgets
// invoked during circuit.Define can discover it via FromAPI.
func AttachToAPI(api frontend.API, c *Collector) {
	if api == nil {
		panic("nativelookup: AttachToAPI called with nil api")
	}
	kv, ok := api.Compiler().(compilerKVStore)
	if !ok {
		panic("nativelookup: compiler does not support kvstore")
	}
	kv.SetKeyValue(collectorKey{}, c)
}

// FromAPI retrieves the Collector previously attached to api via AttachToAPI,
// or returns nil if none is attached or the compiler does not support kvstore.
func FromAPI(api frontend.API) *Collector {
	if api == nil {
		return nil
	}
	kv, ok := api.Compiler().(compilerKVStore)
	if !ok {
		return nil
	}
	v := kv.GetKeyValue(collectorKey{})
	if v == nil {
		return nil
	}
	c, _ := v.(*Collector)

	return c
}

// RegisterTable registers a static 1D lookup table with the given name and
// entries. If a table with the same name is already registered with identical
// entries, it returns a handle to the existing table; if the entries differ,
// RegisterTable panics. Entries are copied defensively.
func (c *Collector) RegisterTable(name string, entries []uint64) *TableHandle {
	if c.sealed {
		panic("nativelookup: Collector already sealed by Spec; create a new Collector per frontend.Compile")
	}
	if len(entries) == 0 {
		panic("nativelookup: cannot register empty table " + name)
	}
	if existingID, ok := c.byName[name]; ok {
		existing := &c.tables[existingID-1]
		if !slices.Equal(existing.Entries, entries) {
			panic("nativelookup: conflicting duplicate table registration for " + name)
		}

		return &TableHandle{
			collector: c,
			id:        existingID,
			entries:   existing.Entries,
		}
	}

	cp := slices.Clone(entries)
	id := TableID(len(c.tables) + 1) // #nosec G115 -- table count bounded well below math.MaxUint32
	c.tables = append(c.tables, Table{
		ID:      id,
		Name:    name,
		Entries: cp,
	})
	c.byName[name] = id

	return &TableHandle{
		collector: c,
		id:        id,
		entries:   cp,
	}
}

// Spec returns an immutable, validated *Spec snapshot of all tables and queries
// collected so far. Safe to call after frontend.Compile completes.
func (c *Collector) Spec() (*Spec, error) {
	if c == nil {
		return nil, errors.New("nativelookup: collector is nil")
	}

	tables := make([]Table, len(c.tables))
	for i, tbl := range c.tables {
		tables[i] = Table{
			ID:      tbl.ID,
			Name:    tbl.Name,
			Entries: slices.Clone(tbl.Entries),
		}
	}
	queries := slices.Clone(c.queries)

	spec := &Spec{
		Tables:  tables,
		Queries: queries,
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	c.sealed = true

	return spec, nil
}

// TableHandle is a handle to a registered static lookup table in a Collector.
//
// Soundness note: every recorded Query's KeyVID and ValVID must appear in at
// least one SparseR1CS constraint row so that the solver populates solution.L/R/O
// and the permutation argument ties the lookup wires to the circuit. In normal
// usage the variable returned by Lookup is consumed by subsequent arithmetic;
// if a caller discards the returned value (e.g. for a pure range check), it
// must ensure the returned wire is referenced by at least one constraint.
type TableHandle struct {
	collector *Collector
	id        TableID
	entries   []uint64
}

// ID returns the 1-based TableID of this table.
func (h *TableHandle) ID() TableID {
	return h.id
}

// Lookup emits a native lookup asserting that the returned variable equals
// Entries[key].
//
//   - If key is a compile-time constant in [0, len(Entries)), Lookup folds it
//     directly to Entries[key] with 0 constraints and 0 queries.
//   - If key is already a single unit-coefficient wire (e.g., a circuit input,
//     hint output, or Add/Mul gate output), Lookup adds 0 SCS constraints and
//     records 1 native Query.
//   - If key has a non-unit coefficient (e.g., api.Mul(x, 3) or api.Neg(x)),
//     Lookup materializes it into a fresh unit-coefficient wire before recording
//     the Query so the backend sees the exact key wire value.
func (h *TableHandle) Lookup(api frontend.API, key frontend.Variable) frontend.Variable {
	if h.collector.sealed {
		panic("nativelookup: Collector already sealed by Spec; create a new Collector per frontend.Compile")
	}
	if cv, ok := api.Compiler().ConstantValue(key); ok {
		if cv.Sign() >= 0 && cv.IsUint64() {
			if idx := cv.Uint64(); idx < uint64(len(h.entries)) {
				return h.entries[idx]
			}
		}
		// Out-of-bounds compile-time constant: emit the hint first so honest
		// solving fails cleanly with an out-of-range error, AND emit a pair of
		// contradictory constraints on outs[0] so a malicious prover bypassing
		// the hint can never satisfy the circuit or forge a proof.
		outs, err := api.Compiler().NewHint(NativeLookupHintPlaceholder, 1, uint64(h.id), key)
		if err != nil {
			panic(errors.Wrap(err, "nativelookup: NewHint failed"))
		}
		api.AssertIsEqual(outs[0], 0)
		api.AssertIsEqual(outs[0], 1)

		return outs[0]
	}

	term := mustConstraintTerm(api.Compiler().ToCanonicalVariable(key))
	if term.IsConstant() || term.CoeffID() != constraint.CoeffIdOne {
		key = materializeUnitWire(api, key)
		term = mustConstraintTerm(api.Compiler().ToCanonicalVariable(key))
		if term.IsConstant() || term.CoeffID() != constraint.CoeffIdOne {
			panic("nativelookup: failed to materialize key into a unit-coefficient wire")
		}
	}
	keyVID := term.WireID()

	outs, err := api.Compiler().NewHint(NativeLookupHintPlaceholder, 1, uint64(h.id), key)
	if err != nil {
		panic(errors.Wrap(err, "nativelookup: NewHint failed"))
	}
	valTerm := mustConstraintTerm(api.Compiler().ToCanonicalVariable(outs[0]))
	if valTerm.IsConstant() || valTerm.CoeffID() != constraint.CoeffIdOne {
		panic("nativelookup: hint output is not a unit-coefficient wire")
	}
	valVID := valTerm.WireID()

	h.collector.queries = append(h.collector.queries, Query{
		TableID: h.id,
		KeyVID:  keyVID,
		ValVID:  valVID,
	})

	return outs[0]
}

// materializeUnitWire binds key to a fresh internal wire with CoeffID == CoeffIdOne.
// On SCS builders implementing frontend.PlonkAPI this costs a single constraint;
// otherwise it falls back to Add/Sub.
func materializeUnitWire(api frontend.API, key frontend.Variable) frontend.Variable {
	if pAPI, ok := api.(frontend.PlonkAPI); ok {
		return pAPI.EvaluatePlonkExpression(key, key, 1, 0, 0, 0)
	}

	return api.Sub(api.Add(key, 1), 1)
}

func mustConstraintTerm(cv frontend.CanonicalVariable) constraint.Term {
	switch t := cv.(type) {
	case constraint.Term:
		return t
	case *constraint.Term:
		if t != nil {
			return *t
		}
	}
	panic("nativelookup: ToCanonicalVariable did not return a constraint.Term (SCS builder required)")
}
