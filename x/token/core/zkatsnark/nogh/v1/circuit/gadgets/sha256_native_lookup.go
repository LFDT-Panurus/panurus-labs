/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"math/big"
	"reflect"
	"strconv"

	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
)

const (
	// nativeUnspreadK is the bit-width (in unspread bits, i.e., 2*K spread bits)
	// of the native LogUp-GKR unspreadEven lookup table for both standard 2-block
	// SHA-256 ("sha256") and 1-block compact SHA-256 ("sha256-compact").
	// K = 6 => 12-bit spread input (4,096 entries, 6 lookups per 32-bit word).
	// Combined with the native spread tables (w in {3,4,5,6,7,9,10,11}, 3,832
	// entries), total table entries are 7,928 <= 2^13 = 8,192 (k_T = 13),
	// unlocking M2+M3 PairedGate at mu = 16 (k_T <= mu - 2) and k_Q = 15 for
	// full 2-block SHA-256 ActionCircuit(2,0,2,maxBits,"sha256").
	nativeUnspreadK        = 6
	nativeUnspreadKCompact = 6
)

// Native LogUp-GKR limb decompositions aligned with SHA-256 rotation/shift cut
// points. Splitting w = 13 into [6, 7] eliminates the 8,192-entry spread_w13
// table so TotalTableEntries stays at 7,928 <= 2^13 = 8,192 (k_T = 13):
//   - e (Σ1 cuts: 6, 11, 25):                  [6, 5, 7, 7, 7]
//   - a (Σ0 cuts: 2, 13, 22):                  [2, 11, 9, 10]
//   - w[16..48] (σ0+σ1 cuts: 3,7,10,17,18,19): [3, 4, 3, 7, 1, 1, 6, 7]
//   - w[49..61] (σ1 cuts: 10, 17, 19):         [10, 7, 2, 6, 7]
//   - plain 32-bit word (spread or val):       [11, 11, 10]
var (
	nativeSHA256LimbsE       = []int{6, 5, 7, 7, 7}
	nativeSHA256LimbsA       = []int{2, 11, 9, 10}
	nativeSHA256LimbsWBoth   = []int{3, 4, 3, 7, 1, 1, 6, 7}
	nativeSHA256LimbsWS1     = []int{10, 7, 2, 6, 7}
	nativeSHA256LimbsPlain32 = []int{11, 11, 10}
)

type nativeSHA256TablesKey struct {
	k int
}

type nativeSHA256Tables struct {
	api          frontend.API
	collector    *nativelookup.Collector
	spread       map[int]*nativelookup.TableHandle
	unspreadEven *nativelookup.TableHandle
	lastBound    frontend.Variable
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
		if t.lastBound != nil && !reflect.DeepEqual(t.lastBound, nonConst[0]) {
			_ = t.api.Add(nonConst[0], t.lastBound)
		} else {
			_ = t.api.Mul(nonConst[0], nonConst[0])
		}
		t.lastBound = nonConst[0]
	default:
		_ = t.api.Add(nonConst[0], nonConst[1], nonConst[2:]...)
		t.lastBound = nonConst[0]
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

type fullFieldWordMode uint8

const (
	// fullFieldBlk0To7 formats 8 big-endian words for SHA-256 block positions
	// blk[0..7]: w[0] is never used in σ0/σ1, and w[1..7] only need σ0 cuts.
	fullFieldBlk0To7 fullFieldWordMode = iota
	// fullFieldBlk8To15 formats 8 big-endian words for SHA-256 block positions
	// blk[8..15]: w[0..5] need σ0 cuts, and w[6..7] (blk[14..15]) need both
	// σ0 and σ1 cuts.
	fullFieldBlk8To15
)

// buildSpreadWordWithWidths range-checks w into little-endian limbs of the
// given bit widths and returns a spreadWord32 with matching spreadLimbs.
func buildSpreadWordWithWidths(api frontend.API, backend *nativeSHA256Tables, w frontend.Variable, widths []int) (spreadWord32, error) {
	hintInputs := make([]frontend.Variable, 1+len(widths))
	hintInputs[0] = w
	for i, width := range widths {
		hintInputs[1+i] = width
	}
	limbs, err := api.Compiler().NewHint(sha256SplitLimbsHint, len(widths), hintInputs...)
	if err != nil {
		return spreadWord32{}, errors.Wrap(err, "gadgets: buildSpreadWordWithWidths hint failed")
	}

	offsets := make([]int, len(widths))
	spreadLimbs := make([]frontend.Variable, len(widths))
	terms := make([]frontend.Variable, len(widths))
	off := 0
	for i, width := range widths {
		offsets[i] = off
		spreadLimbs[i] = backend.limbSpread(limbs[i], width)
		if off == 0 {
			terms[i] = limbs[i]
		} else {
			terms[i] = api.Mul(limbs[i], uint64(1)<<uint(off))
		}
		off += width
	}
	backend.assertSumEqual(w, terms)

	return spreadWord32{
		val:         w,
		widths:      widths,
		offsets:     offsets,
		spreadLimbs: spreadLimbs,
	}, nil
}

// buildSigma01SpreadWord32 range-checks a 32-bit word w and builds a spreadWord32
// aligned with BOTH SHA-256 σ0 (3, 7, 18) and σ1 (10, 17, 19) cut points using
// nativeSHA256LimbsWBoth = [3, 4, 3, 7, 1, 1, 6, 7].
func buildSigma01SpreadWord32(api frontend.API, backend *nativeSHA256Tables, w frontend.Variable) (spreadWord32, error) {
	return buildSpreadWordWithWidths(api, backend, w, nativeSHA256LimbsWBoth)
}

// decomposeFullFieldWords splits a full scalar-field element x ∈ [0, r) into
// its canonical 8 big-endian 32-bit SHA-256 message words w[0..7] with exact
// canonical < r enforcement and rotation-aligned spread limbs, avoiding a
// 254-bit ToBinary decomposition. When bindW0 is true (or mode is
// fullFieldBlk0To7), w[0].spreadLimbs are explicitly bound so every lookup
// output wire remains referenced even when w[0] sits at blk[0].
func decomposeFullFieldWords(
	api frontend.API,
	backend *nativeSHA256Tables,
	x frontend.Variable,
	mode fullFieldWordMode,
	bindW0 bool,
) ([8]spreadWord32, error) {
	field := api.Compiler().Field()
	if c, ok := api.Compiler().ConstantValue(x); ok {
		var canon big.Int
		canon.Mod(c, field)
		var buf [32]byte
		canon.FillBytes(buf[:])
		var words [8]spreadWord32
		for i := range 8 {
			wVal := uint32(buf[4*i])<<24 | uint32(buf[4*i+1])<<16 | uint32(buf[4*i+2])<<8 | uint32(buf[4*i+3])
			words[i] = constSpreadWord32(wVal)
		}

		return words, nil
	}

	fieldBits := field.BitLen()
	topBits := fieldBits - 224
	if topBits <= 25 || topBits > 32 {
		return [8]spreadWord32{}, errors.Errorf("gadgets: unsupported field bit length %d for full sha256 native lookup", fieldBits)
	}

	// sha256SplitLimbsHint emits little-endian limbs: out[0] = w[7] (LSB) .. out[7] = w[0] (MSB).
	out, err := api.Compiler().NewHint(sha256SplitLimbsHint, 8, x, 32, 32, 32, 32, 32, 32, 32, topBits)
	if err != nil {
		return [8]spreadWord32{}, errors.Wrap(err, "gadgets: decomposeFullFieldWords hint failed")
	}
	rawW := [8]frontend.Variable{out[7], out[6], out[5], out[4], out[3], out[2], out[1], out[0]}

	var words [8]spreadWord32
	var w0Widths []int
	if mode == fullFieldBlk8To15 {
		// σ0-aligned widths for topBits (5 on BN254, 6 on BLS12-381); zero new tables.
		w0Widths = []int{3, 4, 11, 7, topBits - 25}
	} else {
		// blk[0] is never used in σ0/σ1; plain 3-limb widths reuse {10, 11} (zero new tables).
		switch topBits {
		case 30:
			w0Widths = []int{10, 10, 10}
		case 31:
			w0Widths = []int{11, 10, 10}
		default:
			w0Widths = []int{11, 11, topBits - 22}
		}
	}
	words[0], err = buildSpreadWordWithWidths(api, backend, rawW[0], w0Widths)
	if err != nil {
		return [8]spreadWord32{}, err
	}
	if mode == fullFieldBlk0To7 || bindW0 {
		backend.bindUnusedSpreadLimbs(words[0].spreadLimbs)
	}

	for i := 1; i <= 5; i++ {
		words[i], err = buildSigma0SpreadWord32(api, backend, rawW[i])
		if err != nil {
			return [8]spreadWord32{}, err
		}
	}
	for i := 6; i <= 7; i++ {
		if mode == fullFieldBlk8To15 {
			words[i], err = buildSigma01SpreadWord32(api, backend, rawW[i])
		} else {
			words[i], err = buildSigma0SpreadWord32(api, backend, rawW[i])
		}
		if err != nil {
			return [8]spreadWord32{}, err
		}
	}

	// Bind hi*2^128 + lo == x and enforce canonical 0 <= hi*2^128 + lo < r.
	s32 := uint64(1) << 32
	s64 := new(big.Int).Lsh(big.NewInt(1), 64)
	s96 := new(big.Int).Lsh(big.NewInt(1), 96)
	s128 := new(big.Int).Lsh(big.NewInt(1), 128)
	hi := api.Add(rawW[3], api.Mul(rawW[2], s32), api.Mul(rawW[1], s64), api.Mul(rawW[0], s96))
	lo := api.Add(rawW[7], api.Mul(rawW[6], s32), api.Mul(rawW[5], s64), api.Mul(rawW[4], s96))
	backend.assertSumEqual(x, []frontend.Variable{lo, api.Mul(hi, s128)})

	rHi := new(big.Int).Rsh(field, 128)
	mask128 := new(big.Int).Sub(s128, big.NewInt(1))
	rLo := new(big.Int).And(field, mask128)
	var rLoMinus1 *big.Int
	if rLo.Sign() == 0 {
		rHi.Sub(rHi, big.NewInt(1))
		rLoMinus1 = mask128
	} else {
		rLoMinus1 = new(big.Int).Sub(rLo, big.NewInt(1))
	}

	hiBits := fieldBits - 128
	diffHi := api.Sub(rHi, hi)
	if err := rangeCheckNativeLimbs(api, backend, diffHi, hiBits); err != nil {
		return [8]spreadWord32{}, err
	}
	isEq := api.IsZero(diffHi)
	diffLo := api.Mul(isEq, api.Sub(rLoMinus1, lo))
	if err := rangeCheckNativeLimbs(api, backend, diffLo, 128); err != nil {
		return [8]spreadWord32{}, err
	}

	return words, nil
}

type fullTokenTypeCacheKey struct{}

type fullTokenTypeCacheEntry struct {
	collector *nativelookup.Collector
	v         frontend.Variable
	words     [8]spreadWord32
}

// decomposeFullTokenTypeCached decomposes tokenType once per compiled circuit
// (cached on the compiler KV store) using fullFieldBlk8To15 alignment with
// w[0].spreadLimbs explicitly bound, so the cached words are valid at both
// blk[8..15] (NoteCommitment) and blk[0..7] (TypeCommitment) regardless of
// call order.
func decomposeFullTokenTypeCached(
	api frontend.API,
	backend *nativeSHA256Tables,
	v frontend.Variable,
) ([8]spreadWord32, error) {
	var cache *[]fullTokenTypeCacheEntry
	if kv, ok := api.Compiler().(compilerKVStore); ok {
		if existing := kv.GetKeyValue(fullTokenTypeCacheKey{}); existing != nil {
			if ptr, ok := existing.(*[]fullTokenTypeCacheEntry); ok {
				cache = ptr
			}
		}
		if cache == nil {
			s := make([]fullTokenTypeCacheEntry, 0, 4)
			cache = &s
			kv.SetKeyValue(fullTokenTypeCacheKey{}, cache)
		}
		for i := range *cache {
			e := &(*cache)[i]
			if e.collector == backend.collector && reflect.DeepEqual(e.v, v) {
				return e.words, nil
			}
		}
	}

	words, err := decomposeFullFieldWords(api, backend, v, fullFieldBlk8To15, true)
	if err != nil {
		return [8]spreadWord32{}, err
	}
	if cache != nil {
		*cache = append(*cache, fullTokenTypeCacheEntry{
			collector: backend.collector,
			v:         v,
			words:     words,
		})
	}

	return words, nil
}

// sha256DomainValueWords encodes value + ((1 << 251) | (domainLowWord << 64))
// as 8 big-endian 32-bit SHA-256 words while constraining value ∈ [0, 2^valBits)
// (where valBits defaults to 64 when opts.ValueBits == 0). Because
// value + domainShift < 2^252 < r on BN254 and BLS12-381, no < r check is
// required and w[0..5] are compile-time constants.
func sha256DomainValueWords(api frontend.API, opts HashOptions, domainLowWord uint32, value frontend.Variable) ([8]spreadWord32, error) {
	valBits, err := compactValueBits(opts.ValueBits)
	if err != nil {
		return [8]spreadWord32{}, err
	}
	vBits := toBinaryCached(api, value, valBits)

	var words [8]spreadWord32
	words[0] = constSpreadWord32(0x08000000)
	words[1] = constSpreadWord32(0)
	words[2] = constSpreadWord32(0)
	words[3] = constSpreadWord32(0)
	words[4] = constSpreadWord32(0)
	words[5] = constSpreadWord32(domainLowWord)

	var w7 word32
	loCount := min(valBits, 32)
	copy(w7[:loCount], vBits[:loCount])
	for i := loCount; i < 32; i++ {
		w7[i] = 0
	}
	if c, ok := wordIsAllConst(api, w7); ok {
		words[7] = constSpreadWord32(c)
	} else {
		words[7] = fromBitsSpreadWord32(api, w7)
	}

	if valBits <= 32 {
		words[6] = constSpreadWord32(0)
	} else {
		var w6 word32
		hiCount := valBits - 32
		copy(w6[:hiCount], vBits[32:valBits])
		for i := hiCount; i < 32; i++ {
			w6[i] = 0
		}
		if c, ok := wordIsAllConst(api, w6); ok {
			words[6] = constSpreadWord32(c)
		} else {
			words[6] = fromBitsSpreadWord32(api, w6)
		}
	}

	return words, nil
}

func sha256PadAndCompressNative(api frontend.API, backend *nativeSHA256Tables, msgWords []spreadWord32) (frontend.Variable, error) {
	bitLen := uint64(len(msgWords)) * 32
	msgWords = append(msgWords, constSpreadWord32(0x80000000))
	for len(msgWords)%16 != 14 {
		msgWords = append(msgWords, constSpreadWord32(0))
	}
	msgWords = append(msgWords, constSpreadWord32(uint32(bitLen>>32)), constSpreadWord32(uint32(bitLen))) // #nosec G115 -- deliberate 64-bit split

	return sha256CompressWithBackend(api, backend, msgWords)
}

func sha256NoteCommitmentNative(api frontend.API, opts HashOptions, value, tokenType, randomness frontend.Variable) (frontend.Variable, error) {
	if opts.UseLookups && opts.NativeLookup != nil {
		return nil, errors.New("gadgets: UseLookups and NativeLookup are mutually exclusive")
	}
	backend := getNativeSHA256Tables(api, opts.NativeLookup)

	valWords, err := sha256DomainValueWords(api, opts, 0x00000002, value)
	if err != nil {
		return nil, err
	}
	tokWords, err := decomposeFullTokenTypeCached(api, backend, tokenType)
	if err != nil {
		return nil, err
	}
	rndWords, err := decomposeFullFieldWords(api, backend, randomness, fullFieldBlk0To7, true)
	if err != nil {
		return nil, err
	}

	msgWords := make([]spreadWord32, 0, 32)
	msgWords = append(msgWords, valWords[:]...)
	msgWords = append(msgWords, tokWords[:]...)
	msgWords = append(msgWords, rndWords[:]...)

	return sha256PadAndCompressNative(api, backend, msgWords)
}

func sha256ValueHashNative(api frontend.API, opts HashOptions, value, salt frontend.Variable) (frontend.Variable, error) {
	if opts.UseLookups && opts.NativeLookup != nil {
		return nil, errors.New("gadgets: UseLookups and NativeLookup are mutually exclusive")
	}
	backend := getNativeSHA256Tables(api, opts.NativeLookup)

	valWords, err := sha256DomainValueWords(api, opts, 0x00000001, value)
	if err != nil {
		return nil, err
	}
	saltWords, err := decomposeFullFieldWords(api, backend, salt, fullFieldBlk8To15, false)
	if err != nil {
		return nil, err
	}

	msgWords := make([]spreadWord32, 0, 32)
	msgWords = append(msgWords, valWords[:]...)
	msgWords = append(msgWords, saltWords[:]...)

	return sha256PadAndCompressNative(api, backend, msgWords)
}

func sha256TypeCommitmentNative(api frontend.API, opts HashOptions, tokenType, typeRandomness frontend.Variable) (frontend.Variable, error) {
	if opts.UseLookups && opts.NativeLookup != nil {
		return nil, errors.New("gadgets: UseLookups and NativeLookup are mutually exclusive")
	}
	backend := getNativeSHA256Tables(api, opts.NativeLookup)

	tokWords, err := decomposeFullTokenTypeCached(api, backend, tokenType)
	if err != nil {
		return nil, err
	}
	rndWords, err := decomposeFullFieldWords(api, backend, typeRandomness, fullFieldBlk8To15, false)
	if err != nil {
		return nil, err
	}

	msgWords := make([]spreadWord32, 0, 32)
	msgWords = append(msgWords, tokWords[:]...)
	msgWords = append(msgWords, rndWords[:]...)

	return sha256PadAndCompressNative(api, backend, msgWords)
}
