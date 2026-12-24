/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"strconv"

	"github.com/consensys/gnark/frontend"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
)

const (
	// nativeUnspreadK is the bit-width (in unspread bits, i.e., 2*K spread bits)
	// of the native LogUp-GKR unspreadEven lookup table for standard 2-block SHA-256.
	// K = 7 => 14-bit spread input (16,384 entries, 5 lookups per 32-bit word).
	// Combined with native spread tables (w in {2,3,4,5,6,7,9,10,11,13}, ~12K
	// entries), total table entries stay under 2^15 = 32,768 (k_T = 15), keeping
	// ActionCircuit(2,0,2,32,"sha256") comfortably within mu = 17 (2^17 = 131,072).
	nativeUnspreadK = 7

	// nativeUnspreadKCompact is the unspread bit-width for 1-block compact SHA-256
	// ("sha256-compact"). K = 6 => 12-bit spread input (4,096 entries, 6 lookups
	// per 32-bit word). Combined with the native spread tables (~12,028 entries),
	// total table entries are 16,124 <= 2^14 = 16,384 (k_T = 14), leaving 32,768
	// random blinding coefficients in column 3 at mu = 16 (2^16 = 65,536).
	nativeUnspreadKCompact = 6
)

// Native LogUp-GKR limb decompositions aligned with SHA-256 rotation/shift cut
// points. Because table entries cost 0 SCS constraints in native LogUp-GKR,
// wider limbs (w = 11, 13) eliminate lookups and linear-combination gates while
// keeping TotalTableEntries <= 2^15 = 32,768 (k_T = 15):
//   - e (Σ1 cuts: 6, 11, 25):                  [6, 5, 7, 7, 7]
//   - a (Σ0 cuts: 2, 13, 22):                  [2, 11, 9, 10]
//   - w[16..48] (σ0+σ1 cuts: 3,7,10,17,18,19): [3, 4, 3, 7, 1, 1, 13]
//   - w[49..61] (σ1 cuts: 10, 17, 19):         [10, 7, 2, 13]
//   - plain 32-bit word (spread or val):       [11, 11, 10]
var (
	nativeSHA256LimbsE       = []int{6, 5, 7, 7, 7}
	nativeSHA256LimbsA       = []int{2, 11, 9, 10}
	nativeSHA256LimbsWBoth   = []int{3, 4, 3, 7, 1, 1, 13}
	nativeSHA256LimbsWS1     = []int{10, 7, 2, 13}
	nativeSHA256LimbsPlain32 = []int{11, 11, 10}

	// Compact (k = 6) limb configs split w = 13 into [6, 7] so the 8,192-entry
	// spread_w13 table is eliminated and TotalTableEntries <= 8,192 (k_T = 13).
	nativeSHA256CompactLimbsWBoth = []int{3, 4, 3, 7, 1, 1, 6, 7}
	nativeSHA256CompactLimbsWS1   = []int{10, 7, 2, 6, 7}
)

type nativeSHA256TablesKey struct {
	k int
}

type nativeSHA256Tables struct {
	api          frontend.API
	collector    *nativelookup.Collector
	spread       map[int]*nativelookup.TableHandle
	unspreadEven *nativelookup.TableHandle
	k            int
}

func getNativeSHA256Tables(api frontend.API, collector *nativelookup.Collector) *nativeSHA256Tables {
	return getNativeSHA256TablesWithK(api, collector, nativeUnspreadK)
}

func getNativeSHA256TablesWithK(api frontend.API, collector *nativelookup.Collector, k int) *nativeSHA256Tables {
	key := nativeSHA256TablesKey{k: k}
	if kv, ok := api.Compiler().(compilerKVStore); ok {
		if v := kv.GetKeyValue(key); v != nil {
			if t, ok := v.(*nativeSHA256Tables); ok && t.collector == collector {
				return t
			}
		}
		t := newNativeSHA256Tables(api, collector, k)
		kv.SetKeyValue(key, t)

		return t
	}

	return newNativeSHA256Tables(api, collector, k)
}

func newNativeSHA256Tables(api frontend.API, collector *nativelookup.Collector, k int) *nativeSHA256Tables {
	size := 1 << uint(2*k)
	entries := make([]uint64, size)
	for s := range size {
		entries[s] = uint64(unspreadEvenU32(uint64(s)))
	}
	evenTbl := collector.RegisterTable("sha256_unspread_even_k"+strconv.Itoa(k), entries)

	return &nativeSHA256Tables{
		api:          api,
		collector:    collector,
		spread:       make(map[int]*nativelookup.TableHandle),
		unspreadEven: evenTbl,
		k:            k,
	}
}

func (t *nativeSHA256Tables) unspreadK() int {
	return t.k
}

func (t *nativeSHA256Tables) limbConfig() sha256LimbConfig {
	if t.k == nativeUnspreadKCompact {
		return sha256LimbConfig{
			e:       nativeSHA256LimbsE,
			a:       nativeSHA256LimbsA,
			wBoth:   nativeSHA256CompactLimbsWBoth,
			wS1:     nativeSHA256CompactLimbsWS1,
			plain32: nativeSHA256LimbsPlain32,
		}
	}

	return sha256LimbConfig{
		e:       nativeSHA256LimbsE,
		a:       nativeSHA256LimbsA,
		wBoth:   nativeSHA256LimbsWBoth,
		wS1:     nativeSHA256LimbsWS1,
		plain32: nativeSHA256LimbsPlain32,
	}
}

func (t *nativeSHA256Tables) spreadTable(bitWidth int) *nativelookup.TableHandle {
	if tbl, ok := t.spread[bitWidth]; ok {
		return tbl
	}
	size := 1 << uint(bitWidth)
	entries := make([]uint64, size)
	for x := range size {
		entries[x] = spreadU64(uint32(x)) // #nosec G115 -- bitWidth <= 13
	}
	tbl := t.collector.RegisterTable("sha256_spread_w"+strconv.Itoa(bitWidth), entries)
	t.spread[bitWidth] = tbl

	return tbl
}

// limbSpread range-checks limb to [0, 2^w) and returns spread(limb).
// In native LogUp-GKR mode every width w >= 2 (including w = 2 and w = 3)
// uses a single 0-gate native lookup instead of ToBinary gates.
func (t *nativeSHA256Tables) limbSpread(limb frontend.Variable, w int) frontend.Variable {
	if c, ok := t.api.Compiler().ConstantValue(limb); ok {
		if c.Sign() < 0 || !c.IsUint64() || c.Uint64() >= (uint64(1)<<uint(w)) {
			t.api.AssertIsEqual(0, 1)

			return 0
		}

		return spreadU64(uint32(c.Uint64())) // #nosec G115 -- range-checked < 2^w above
	}
	if w == 1 {
		t.api.AssertIsBoolean(limb)

		return limb
	}
	if t.k == nativeUnspreadKCompact && w == 2 {
		b := t.api.ToBinary(limb, 2)

		return t.api.Add(b[0], t.api.Mul(b[1], 4))
	}

	return t.spreadTable(w).Lookup(t.api, limb)
}

// rangeCheckCarry range-checks a small carry wire to [0, 2^carryBits).
// For carryBits == 1, AssertIsBoolean costs 1 SCS constraint and 0 lookups.
// For compact mode (k == 6), 2- and 3-bit carries also use ToBinary so the
// 5-block ActionCircuit fits in a 2^14 sub-domain LogUp-GKR query tree (k_Q = 14).
func (t *nativeSHA256Tables) rangeCheckCarry(carry frontend.Variable, carryBits int) {
	if carryBits == 1 {
		t.api.AssertIsBoolean(carry)

		return
	}
	if t.k == nativeUnspreadKCompact {
		_ = t.api.ToBinary(carry, carryBits)

		return
	}
	sl := t.spreadTable(carryBits).Lookup(t.api, carry)
	t.bindUnusedSpreadLimbs([]frontend.Variable{sl})
}

func (t *nativeSHA256Tables) unspreadEvenLookup(chunks []frontend.Variable) []frontend.Variable {
	vals := make([]frontend.Variable, len(chunks))
	for i, ch := range chunks {
		vals[i] = t.unspreadEven.Lookup(t.api, ch)
	}

	return vals
}

// bindUnusedSpreadLimbs ensures every non-constant lookup output wire in
// spreadLimbs appears in at least one SCS constraint row so the solver
// populates its wire assignment and the permutation argument ties it to the
// native LogUp-GKR lookup table.
func (t *nativeSHA256Tables) bindUnusedSpreadLimbs(spreadLimbs []frontend.Variable) {
	nonConst := make([]frontend.Variable, 0, len(spreadLimbs))
	for _, sl := range spreadLimbs {
		if _, isConst := t.api.Compiler().ConstantValue(sl); !isConst {
			nonConst = append(nonConst, sl)
		}
	}
	switch len(nonConst) {
	case 0:
		return
	case 1:
		_ = t.api.Mul(nonConst[0], nonConst[0])
	default:
		_ = t.api.Add(nonConst[0], nonConst[1], nonConst[2:]...)
	}
}

// assertSumEqual asserts target == Σ terms using a single 3-wire PLONK gate
// for the final addition + equality check when supported by the SCS builder.
func (t *nativeSHA256Tables) assertSumEqual(target frontend.Variable, terms []frontend.Variable) {
	if len(terms) == 0 {
		t.api.AssertIsEqual(target, 0)

		return
	}
	if len(terms) == 1 {
		t.api.AssertIsEqual(target, terms[0])

		return
	}
	if pAPI, ok := t.api.(frontend.PlonkAPI); ok {
		if len(terms) == 2 {
			pAPI.AddPlonkConstraint(terms[0], terms[1], target, 1, 1, -1, 0, 0)

			return
		}
		partial := t.api.Add(terms[0], terms[1], terms[2:len(terms)-1]...)
		pAPI.AddPlonkConstraint(partial, terms[len(terms)-1], target, 1, 1, -1, 0, 0)

		return
	}
	t.api.AssertIsEqual(target, t.api.Add(terms[0], terms[1], terms[2:]...))
}

// sha256FieldElementsNativeLookup computes SHA-256 over the canonical 32-byte
// big-endian encodings of inputs and reduces the 32-byte digest modulo the
// native scalar field order, accelerated via protocol-level native LogUp-GKR
// base-4 spread/unspread tables recorded into collector.
//
// INVARIANT: must produce the exact same field element as
// sha256FieldElementsPlain, sha256FieldElementsLookup, and
// crypto/hash.For(curve, "sha256").
func sha256FieldElementsNativeLookup(api frontend.API, collector *nativelookup.Collector, inputs ...frontend.Variable) (frontend.Variable, error) {
	return sha256FieldElementsWithBackend(api, getNativeSHA256Tables(api, collector), inputs...)
}
