/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"math/big"
	"math/bits"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/lookup/logderivlookup"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

func init() {
	solver.RegisterHint(sha256SplitLimbsHint)
}

const (
	// spreadMask32 is spread(0xFFFFFFFF) = Σ_{i=0}^{31} 4^i = 0x5555555555555555.
	spreadMask32 uint64 = 0x5555555555555555

	// defaultUnspreadK is the bit-width (in unspread bits, i.e., 2*K spread bits)
	// of the unspreadEven lookup table.
	// K = 6 => 12-bit spread input (4096 entries, 6 lookups per 32-bit word).
	defaultUnspreadK = 6
)

// Limb decompositions chosen to align with SHA-256 rotation/shift cut points:
//   - e (Σ1 cuts: 6, 11, 25):                  [6, 5, 7, 7, 7]
//   - a (Σ0 cuts: 2, 13, 22):                  [2, 5, 6, 9, 10]
//   - w[14..48] (σ0+σ1 cuts: 3,7,10,17,18,19): [3, 4, 3, 7, 1, 1, 6, 7]
//   - w[49..61] (σ1 cuts: 10, 17, 19):         [10, 7, 2, 6, 7]
//   - plain 32-bit word (spread or val):       [10, 10, 6, 6]
var (
	sha256LimbsE       = []int{6, 5, 7, 7, 7}
	sha256LimbsA       = []int{2, 5, 6, 9, 10}
	sha256LimbsWBoth   = []int{3, 4, 3, 7, 1, 1, 6, 7}
	sha256LimbsWS1     = []int{10, 7, 2, 6, 7}
	sha256LimbsPlain32 = []int{10, 10, 6, 6}
)

// compilerKVStore matches gnark's internal/kvstore.Store via structural typing
// so lookup tables can be cached once per compiled constraint system.
type compilerKVStore interface {
	SetKeyValue(key, value any)
	GetKeyValue(key any) any
}

type sha256LookupTablesKey struct{}

// sha256LimbConfig specifies the 32-bit limb decompositions aligned with
// SHA-256 rotation/shift cut points for a given table backend.
type sha256LimbConfig struct {
	e       []int
	a       []int
	wBoth   []int
	wS1     []int
	plain32 []int
}

// sha256TableBackend abstracts the lookup table backend used by the
// spread/unspread SHA-256 circuit core so both in-circuit BSB22
// logderivlookup tables and protocol-level native LogUp-GKR tables share
// the exact same arithmetic.
type sha256TableBackend interface {
	unspreadK() int
	limbConfig() sha256LimbConfig
	limbSpread(limb frontend.Variable, w int) frontend.Variable
	rangeCheckCarry(carry frontend.Variable, carryBits int)
	unspreadEvenLookup(chunks []frontend.Variable) []frontend.Variable
	bindUnusedSpreadLimbs(spreadLimbs []frontend.Variable)
	assertSumEqual(target frontend.Variable, terms []frontend.Variable)
}

type spreadWordMode uint8

const (
	spreadWordValOnly   spreadWordMode = iota // only .val is used; spreadLimbs are unused
	spreadWordLimbsOnly                       // .val and .spreadLimbs are used; .spread is unused
	spreadWordFull                            // .val, .spreadLimbs, and .spread are all used
)

type bsb22SHA256Tables struct {
	api          frontend.API
	spread       map[int]logderivlookup.Table
	unspreadEven logderivlookup.Table
	k            int
}

func getBSB22SHA256Tables(api frontend.API) *bsb22SHA256Tables {
	if kv, ok := api.Compiler().(compilerKVStore); ok {
		if v := kv.GetKeyValue(sha256LookupTablesKey{}); v != nil {
			if t, ok := v.(*bsb22SHA256Tables); ok {
				return t
			}
		}
		t := newBSB22SHA256Tables(api, defaultUnspreadK)
		kv.SetKeyValue(sha256LookupTablesKey{}, t)

		return t
	}

	return newBSB22SHA256Tables(api, defaultUnspreadK)
}

func newBSB22SHA256Tables(api frontend.API, k int) *bsb22SHA256Tables {
	size := 1 << uint(2*k)
	evenTbl := logderivlookup.New(api)
	for s := range size {
		evenTbl.Insert(unspreadEvenU32(uint64(s)))
	}

	return &bsb22SHA256Tables{
		api:          api,
		spread:       make(map[int]logderivlookup.Table),
		unspreadEven: evenTbl,
		k:            k,
	}
}

func (t *bsb22SHA256Tables) unspreadK() int {
	return t.k
}

func (t *bsb22SHA256Tables) limbConfig() sha256LimbConfig {
	return sha256LimbConfig{
		e:       sha256LimbsE,
		a:       sha256LimbsA,
		wBoth:   sha256LimbsWBoth,
		wS1:     sha256LimbsWS1,
		plain32: sha256LimbsPlain32,
	}
}

func (t *bsb22SHA256Tables) rangeCheckCarry(carry frontend.Variable, carryBits int) {
	if carryBits == 1 {
		t.api.AssertIsBoolean(carry)

		return
	}
	_ = t.api.ToBinary(carry, carryBits)
}

func (t *bsb22SHA256Tables) assertSumEqual(target frontend.Variable, terms []frontend.Variable) {
	if len(terms) == 0 {
		t.api.AssertIsEqual(target, 0)

		return
	}
	if len(terms) == 1 {
		t.api.AssertIsEqual(target, terms[0])

		return
	}
	t.api.AssertIsEqual(target, t.api.Add(terms[0], terms[1], terms[2:]...))
}

//nolint:ireturn // logderivlookup.New returns the Table interface
func (t *bsb22SHA256Tables) spreadTable(bitWidth int) logderivlookup.Table {
	if tbl, ok := t.spread[bitWidth]; ok {
		return tbl
	}
	size := 1 << uint(bitWidth)
	tbl := logderivlookup.New(t.api)
	for x := range size {
		tbl.Insert(spreadU64(uint32(x))) // #nosec G115 -- bitWidth <= 10
	}
	t.spread[bitWidth] = tbl

	return tbl
}

func (t *bsb22SHA256Tables) unspreadEvenLookup(chunks []frontend.Variable) []frontend.Variable {
	return t.unspreadEven.Lookup(chunks...)
}

func (t *bsb22SHA256Tables) bindUnusedSpreadLimbs(_ []frontend.Variable) {
	// In-circuit logderivlookup constraints already reference every lookup output wire.
}

func spreadU64(x uint32) uint64 {
	var out uint64
	for i := range 32 {
		if (x>>uint(i))&1 != 0 {
			out |= 1 << uint(2*i)
		}
	}

	return out
}

func unspreadEvenU32(s uint64) uint32 {
	var out uint32
	for i := range 32 {
		if (s>>uint(2*i))&1 != 0 {
			out |= 1 << uint(i)
		}
	}

	return out
}

func unspreadOddU32(s uint64) uint32 {
	var out uint32
	for i := range 32 {
		if (s>>uint(2*i+1))&1 != 0 {
			out |= 1 << uint(i)
		}
	}

	return out
}

// sha256SplitLimbsHint splits inputs[0] into len(inputs)-1 little-endian limbs
// whose bit widths are given by inputs[1:]. If len(outputs) == len(inputs),
// the last output receives the remaining high bits (carry); otherwise a
// non-zero remainder is rejected.
func sha256SplitLimbsHint(_ *big.Int, inputs []*big.Int, outputs []*big.Int) error {
	if len(inputs) < 2 {
		return errors.Errorf("sha256SplitLimbsHint: expected at least 2 inputs, got %d", len(inputs))
	}
	nbLimbs := len(inputs) - 1
	if len(outputs) != nbLimbs && len(outputs) != nbLimbs+1 {
		return errors.Errorf("sha256SplitLimbsHint: expected %d or %d outputs, got %d", nbLimbs, nbLimbs+1, len(outputs))
	}

	// Allocation-free fast path for non-negative values fitting in 128 bits
	// (covers all 32-bit values and 64..68-bit spread sums in SHA-256).
	if inputs[0].Sign() >= 0 && inputs[0].BitLen() <= 128 && bits.UintSize == 64 {
		allLE64 := true
		for i := range nbLimbs {
			if !inputs[i+1].IsUint64() || inputs[i+1].Uint64() > 64 {
				allLE64 = false

				break
			}
		}
		if allLE64 {
			words := inputs[0].Bits()
			var lo, hi uint64
			if len(words) > 0 {
				lo = uint64(words[0])
			}
			if len(words) > 1 {
				hi = uint64(words[1])
			}
			for i := range nbLimbs {
				w := uint(inputs[i+1].Uint64())
				var limb uint64
				switch {
				case w == 0:
					limb = 0
				case w < 64:
					limb = lo & ((uint64(1) << w) - 1)
					lo = (lo >> w) | (hi << (64 - w))
					hi >>= w
				default: // w == 64
					limb = lo
					lo = hi
					hi = 0
				}
				outputs[i].SetUint64(limb)
			}
			if len(outputs) == nbLimbs+1 {
				if hi == 0 {
					outputs[nbLimbs].SetUint64(lo)
				} else {
					outputs[nbLimbs].SetUint64(hi)
					outputs[nbLimbs].Lsh(outputs[nbLimbs], 64)
					var loBig big.Int
					loBig.SetUint64(lo)
					outputs[nbLimbs].Or(outputs[nbLimbs], &loBig)
				}
			} else if lo != 0 || hi != 0 {
				return errors.Errorf("sha256SplitLimbsHint: non-zero remainder 0x%x%016x", hi, lo)
			}

			return nil
		}
	}

	rem := new(big.Int).Set(inputs[0])
	mask := new(big.Int)
	one := big.NewInt(1)
	for i := range nbLimbs {
		w := uint(inputs[i+1].Uint64())
		mask.Lsh(one, w)
		mask.Sub(mask, one)
		outputs[i].And(rem, mask)
		rem.Rsh(rem, w)
	}
	if len(outputs) == nbLimbs+1 {
		outputs[nbLimbs].Set(rem)
	} else if rem.Sign() != 0 {
		return errors.Errorf("sha256SplitLimbsHint: non-zero remainder %s", rem.String())
	}

	return nil
}

// spreadWord32 represents a 32-bit word in value and base-4 spread form,
// optionally with spread limbs at rotation cut points or raw bits (for message
// block inputs).
type spreadWord32 struct {
	val         frontend.Variable
	spread      frontend.Variable
	widths      []int
	offsets     []int
	spreadLimbs []frontend.Variable
	bits        *word32 // non-nil only for message words derived from input ToBinary
	isConst     bool
	constVal    uint32
}

func constSpreadWord32(v uint32) spreadWord32 {
	return spreadWord32{
		val:      v,
		spread:   spreadU64(v),
		isConst:  true,
		constVal: v,
	}
}

func fromBitsSpreadWord32(api frontend.API, b word32) spreadWord32 {
	bc := b

	return spreadWord32{
		val:  packBits(api, bc[:]),
		bits: &bc,
	}
}

// spreadLinearCombo computes the sum of spread(ROTR(w, r)) for each r in rotrs
// plus spread(SHR(w, s)) for each s in shrs in a SINGLE linear combination over
// w's limbs (or bits), avoiding 3x redundant additions.
func (w spreadWord32) spreadLinearCombo(api frontend.API, rotrs []int, shrs []int) frontend.Variable {
	if w.isConst {
		var sum uint64
		for _, r := range rotrs {
			sum += spreadU64(bits.RotateLeft32(w.constVal, -r))
		}
		for _, s := range shrs {
			sum += spreadU64(w.constVal >> uint(s))
		}

		return sum
	}
	if w.bits != nil {
		terms := make([]frontend.Variable, 0, 32)
		for i := range 32 {
			var coeff uint64
			for _, r := range rotrs {
				newPos := (i - r + 32) & 31
				coeff += uint64(1) << uint(2*newPos)
			}
			for _, s := range shrs {
				if i >= s {
					newPos := i - s
					coeff += uint64(1) << uint(2*newPos)
				}
			}
			if coeff == 0 {
				continue
			}
			if coeff == 1 {
				terms = append(terms, w.bits[i])
			} else {
				terms = append(terms, api.Mul(w.bits[i], coeff))
			}
		}

		return api.Add(terms[0], terms[1], terms[2:]...)
	}

	terms := make([]frontend.Variable, 0, len(w.spreadLimbs))
	for j, sl := range w.spreadLimbs {
		var coeff uint64
		off := w.offsets[j]
		for _, r := range rotrs {
			var newOff int
			if off >= r {
				newOff = off - r
			} else {
				newOff = off + 32 - r
			}
			coeff += uint64(1) << uint(2*newOff)
		}
		for _, s := range shrs {
			if off >= s {
				newOff := off - s
				coeff += uint64(1) << uint(2*newOff)
			}
		}
		if coeff == 0 {
			continue
		}
		if coeff == 1 {
			terms = append(terms, sl)
		} else {
			terms = append(terms, api.Mul(sl, coeff))
		}
	}

	return api.Add(terms[0], terms[1], terms[2:]...)
}

// limbSpread range-checks limb to [0, 2^w) and returns spread(limb).
func (t *bsb22SHA256Tables) limbSpread(limb frontend.Variable, w int) frontend.Variable {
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
	if w == 2 {
		b := t.api.ToBinary(limb, 2)

		return t.api.Add(b[0], t.api.Mul(b[1], 4))
	}
	if w == 3 {
		b := t.api.ToBinary(limb, 3)

		return t.api.Add(b[0], t.api.Mul(b[1], 4), t.api.Mul(b[2], 16))
	}

	return t.spreadTable(w).Lookup(limb)[0]
}

// reduceSpreadWord32 reduces sum (known to satisfy 0 <= sum <= nTerms*(2^32-1))
// modulo 2^32, decomposing the 32-bit remainder into limbs of the given widths
// (which must sum to 32). Every limb is range-checked to its exact bit width
// and mapped to its base-4 spread form.
func reduceSpreadWord32(api frontend.API, backend sha256TableBackend, sum frontend.Variable, nTerms int, widths []int, mode spreadWordMode) (spreadWord32, error) {
	if c, ok := api.Compiler().ConstantValue(sum); ok {
		return constSpreadWord32(uint32(c.Uint64())), nil // #nosec G115 -- deliberate mod 2^32 truncation
	}

	carryBits := 0
	if nTerms > 1 {
		carryBits = bits.Len(uint(nTerms - 1))
	}

	hintInputs := make([]frontend.Variable, 1+len(widths))
	hintInputs[0] = sum
	for i, w := range widths {
		hintInputs[1+i] = w
	}

	nbOutputs := len(widths)
	if carryBits > 0 {
		nbOutputs++
	}
	out, err := api.Compiler().NewHint(sha256SplitLimbsHint, nbOutputs, hintInputs...)
	if err != nil {
		return spreadWord32{}, errors.Wrap(err, "gadgets: sha256 reduceWord32 hint failed")
	}

	needSpread := mode == spreadWordFull
	limbs := out[:len(widths)]
	offsets := make([]int, len(widths))
	spreadLimbs := make([]frontend.Variable, len(widths))
	valTerms := make([]frontend.Variable, len(widths))
	var spreadTerms []frontend.Variable
	if needSpread {
		spreadTerms = make([]frontend.Variable, len(widths))
	}

	off := 0
	for j, w := range widths {
		offsets[j] = off
		sl := backend.limbSpread(limbs[j], w)
		spreadLimbs[j] = sl
		if off == 0 {
			valTerms[j] = limbs[j]
		} else {
			valTerms[j] = api.Mul(limbs[j], uint64(1)<<uint(off))
		}
		if needSpread {
			if off == 0 {
				spreadTerms[j] = sl
			} else {
				spreadTerms[j] = api.Mul(sl, uint64(1)<<uint(2*off))
			}
		}
		off += w
	}

	val := api.Add(valTerms[0], valTerms[1], valTerms[2:]...)

	if carryBits > 0 {
		carry := out[len(widths)]
		backend.rangeCheckCarry(carry, carryBits)
		backend.assertSumEqual(sum, []frontend.Variable{val, api.Mul(carry, uint64(1)<<32)})
	} else {
		api.AssertIsEqual(sum, val)
	}

	var sp frontend.Variable
	if needSpread {
		sp = api.Add(spreadTerms[0], spreadTerms[1], spreadTerms[2:]...)
	} else if mode == spreadWordValOnly {
		backend.bindUnusedSpreadLimbs(spreadLimbs)
	}

	return spreadWord32{
		val:         val,
		spread:      sp,
		widths:      widths,
		offsets:     offsets,
		spreadLimbs: spreadLimbs,
	}, nil
}

// unspread extracts either the even bits (even == true, i.e., 3-way XOR) or
// odd bits (even == false, i.e., Maj / AND) from a 64-bit base-4 spread sum
// s known to satisfy 0 <= s < 4^32, using a single unspreadEven table.
// For odd bits, we strip bit 0 (e0 ∈ {0,1}) and note that odd(s) = even((s - e0)/2).
func unspread(api frontend.API, backend sha256TableBackend, s frontend.Variable, even bool) (frontend.Variable, error) {
	if c, ok := api.Compiler().ConstantValue(s); ok {
		if even {
			return unspreadEvenU32(c.Uint64()), nil
		}

		return unspreadOddU32(c.Uint64()), nil
	}

	k := backend.unspreadK()
	nbChunks := (32 + k - 1) / k

	if !even {
		// Split s into [e0 (1 bit), chunks[0..nbChunks-1]] in a single hint!
		hintInputs := make([]frontend.Variable, 2+nbChunks)
		hintInputs[0] = s
		hintInputs[1] = 1
		remBits := 63
		for j := range nbChunks {
			cw := min(remBits, 2*k)
			hintInputs[2+j] = cw
			remBits -= cw
		}
		out, err := api.Compiler().NewHint(sha256SplitLimbsHint, 1+nbChunks, hintInputs...)
		if err != nil {
			return nil, errors.Wrap(err, "gadgets: sha256 unspreadOdd hint failed")
		}
		e0 := out[0]
		chunks := out[1:]
		api.AssertIsBoolean(e0)

		// Verify s == e0 + Σ chunks[j] * 2^(1 + 2*j*k).
		// Because each chunk < 4^k and e0 ∈ {0,1} and 0 <= s < 4^32 << r,
		// this forces exact integer equality and bounds the top chunk < 2^(63 - 2*(nbChunks-1)*k).
		reconTerms := make([]frontend.Variable, 1+nbChunks)
		reconTerms[0] = e0
		for j, ch := range chunks {
			reconTerms[1+j] = api.Mul(ch, uint64(1)<<uint(1+2*j*k))
		}
		backend.assertSumEqual(s, reconTerms)

		vals := backend.unspreadEvenLookup(chunks)
		outTerms := make([]frontend.Variable, nbChunks)
		for j, v := range vals {
			if j == 0 {
				outTerms[j] = v
			} else {
				outTerms[j] = api.Mul(v, uint64(1)<<uint(j*k))
			}
		}

		return api.Add(outTerms[0], outTerms[1], outTerms[2:]...), nil
	}

	hintInputs := make([]frontend.Variable, 1+nbChunks)
	hintInputs[0] = s
	remBits := 32
	for j := range nbChunks {
		cw := min(remBits, k)
		hintInputs[1+j] = 2 * cw
		remBits -= cw
	}

	chunks, err := api.Compiler().NewHint(sha256SplitLimbsHint, nbChunks, hintInputs...)
	if err != nil {
		return nil, errors.Wrap(err, "gadgets: sha256 unspreadEven hint failed")
	}

	reconTerms := make([]frontend.Variable, nbChunks)
	for j, ch := range chunks {
		if j == 0 {
			reconTerms[j] = ch
		} else {
			reconTerms[j] = api.Mul(ch, uint64(1)<<uint(2*j*k))
		}
	}
	backend.assertSumEqual(s, reconTerms)

	vals := backend.unspreadEvenLookup(chunks)

	outTerms := make([]frontend.Variable, nbChunks)
	for j, v := range vals {
		if j == 0 {
			outTerms[j] = v
		} else {
			outTerms[j] = api.Mul(v, uint64(1)<<uint(j*k))
		}
	}

	return api.Add(outTerms[0], outTerms[1], outTerms[2:]...), nil
}

// sha256FieldElementsLookup computes SHA-256 over the canonical 32-byte
// big-endian encodings of inputs and reduces the 32-byte digest modulo the
// native scalar field order, accelerated via LogUp (logderivlookup) base-4
// spread/unspread tables cached on the compiler.
//
// INVARIANT: must produce the exact same field element as
// sha256FieldElementsPlain and crypto/hash.For(curve, "sha256").
func sha256FieldElementsLookup(api frontend.API, inputs ...frontend.Variable) (frontend.Variable, error) {
	return sha256FieldElementsWithBackend(api, getBSB22SHA256Tables(api), inputs...)
}

// sha256FieldElementsWithBackend implements the spread/unspread SHA-256 core
// over an arbitrary sha256TableBackend (BSB22 logderivlookup or native LogUp-GKR).
func sha256FieldElementsWithBackend(api frontend.API, backend sha256TableBackend, inputs ...frontend.Variable) (frontend.Variable, error) {
	// Convert each input to 8 big-endian 32-bit words (canonical 0 <= x < r).
	msgWords := make([]spreadWord32, 0, len(inputs)*8+16)
	fieldBits := api.Compiler().FieldBitLen()
	for _, x := range inputs {
		b := api.ToBinary(x, fieldBits) // LSB-first; enforces canonical 0 <= x < r.
		padded := make([]frontend.Variable, 256)
		copy(padded, b)
		for i := fieldBits; i < 256; i++ {
			padded[i] = 0
		}
		for wIdx := range 8 {
			lo := (7 - wIdx) * 32
			var w word32
			copy(w[:], padded[lo:lo+32])
			msgWords = append(msgWords, fromBitsSpreadWord32(api, w))
		}
	}

	// SHA-256 padding: message length is a multiple of 256 bits (8 words).
	bitLen := uint64(len(msgWords)) * 32
	msgWords = append(msgWords, constSpreadWord32(0x80000000))
	for len(msgWords)%16 != 14 {
		msgWords = append(msgWords, constSpreadWord32(0))
	}
	msgWords = append(msgWords, constSpreadWord32(uint32(bitLen>>32)), constSpreadWord32(uint32(bitLen))) // #nosec G115 -- deliberate 64-bit split

	return sha256CompressWithBackend(api, backend, msgWords)
}

func sha256CompressWithBackend(api frontend.API, backend sha256TableBackend, msgWords []spreadWord32) (frontend.Variable, error) {
	var h [8]spreadWord32
	for i := range 8 {
		h[i] = constSpreadWord32(sha256IV[i])
	}

	rotrS0 := []int{7, 18}
	shrS0 := []int{3}
	rotrS1 := []int{17, 19}
	shrS1 := []int{10}
	rotrBigS1 := []int{6, 11, 25}
	rotrBigS0 := []int{2, 13, 22}

	limbsCfg := backend.limbConfig()
	nbBlocks := len(msgWords) / 16
	for blkIdx := range nbBlocks {
		blk := blkIdx * 16
		var w [64]spreadWord32
		copy(w[:16], msgWords[blk:blk+16])

		for i := 16; i < 64; i++ {
			s0, err := unspread(api, backend, w[i-15].spreadLinearCombo(api, rotrS0, shrS0), true)
			if err != nil {
				return nil, err
			}

			s1, err := unspread(api, backend, w[i-2].spreadLinearCombo(api, rotrS1, shrS1), true)
			if err != nil {
				return nil, err
			}

			sum := api.Add(w[i-16].val, s0, w[i-7].val, s1)
			var (
				widths []int
				mode   spreadWordMode
			)
			switch {
			case i <= 48:
				widths = limbsCfg.wBoth
				mode = spreadWordLimbsOnly
			case i <= 61:
				widths = limbsCfg.wS1
				mode = spreadWordLimbsOnly
			default:
				widths = limbsCfg.plain32
				mode = spreadWordValOnly
			}
			w[i], err = reduceSpreadWord32(api, backend, sum, 4, widths, mode)
			if err != nil {
				return nil, err
			}
		}

		a, b, c, d, e, f, g, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for i := range 64 {
			S1, err := unspread(api, backend, e.spreadLinearCombo(api, rotrBigS1, nil), true)
			if err != nil {
				return nil, err
			}

			ef, err := unspread(api, backend, api.Add(e.spread, f.spread), false)
			if err != nil {
				return nil, err
			}
			negEg, err := unspread(api, backend, api.Add(api.Sub(spreadMask32, e.spread), g.spread), false)
			if err != nil {
				return nil, err
			}
			chVal := api.Add(ef, negEg)

			temp1 := api.Add(sha256K[i], hh.val, S1, chVal, w[i].val)

			S0, err := unspread(api, backend, a.spreadLinearCombo(api, rotrBigS0, nil), true)
			if err != nil {
				return nil, err
			}

			majVal, err := unspread(api, backend, api.Add(a.spread, b.spread, c.spread), false)
			if err != nil {
				return nil, err
			}
			temp2 := api.Add(S0, majVal)

			mode := spreadWordFull
			eWidths := limbsCfg.e
			aWidths := limbsCfg.a
			if i == 63 {
				mode = spreadWordValOnly
				eWidths = limbsCfg.plain32
				aWidths = limbsCfg.plain32
			}
			newE, err := reduceSpreadWord32(api, backend, api.Add(d.val, temp1), 6, eWidths, mode)
			if err != nil {
				return nil, err
			}
			newA, err := reduceSpreadWord32(api, backend, api.Add(temp1, temp2), 7, aWidths, mode)
			if err != nil {
				return nil, err
			}

			hh = g
			g = f
			f = e
			e = newE
			d = c
			c = b
			b = a
			a = newA
		}

		isLastBlock := blkIdx == nbBlocks-1
		states := [8]frontend.Variable{a.val, b.val, c.val, d.val, e.val, f.val, g.val, hh.val}
		for j := range 8 {
			widths := limbsCfg.plain32
			mode := spreadWordValOnly
			if !isLastBlock {
				switch j {
				case 0:
					widths = limbsCfg.a
					mode = spreadWordFull
				case 4:
					widths = limbsCfg.e
					mode = spreadWordFull
				case 1, 2, 5, 6:
					mode = spreadWordFull
				}
			}
			var err error
			h[j], err = reduceSpreadWord32(api, backend, api.Add(h[j].val, states[j]), 2, widths, mode)
			if err != nil {
				return nil, err
			}
		}
	}

	// Reduce 256-bit big-endian digest H[0..7] modulo the scalar field order.
	twoPow32 := new(big.Int).Lsh(big.NewInt(1), 32)
	var acc frontend.Variable = 0
	for i := range 8 {
		acc = api.Add(api.Mul(acc, twoPow32), h[i].val)
	}

	return acc, nil
}
