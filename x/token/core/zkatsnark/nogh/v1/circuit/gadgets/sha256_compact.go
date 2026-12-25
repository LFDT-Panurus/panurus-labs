/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"math/big"
	"reflect"

	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Compact 1-block SHA-256 domain separation tags and byte widths.
// Must match crypto/hash/hash.go (sha256CompactSuite) bit-for-bit:
//   - NoteCommitment: 0x01 || value(8B BE) || tokenType_low26(26B BE) || randomness_low20(20B BE) = 55B
//   - TypeCommitment: 0x02 || tokenType_low26(26B BE) || randomness_low20(20B BE) = 47B
//   - ValueHash:      0x03 || value(8B BE) || salt_low20(20B BE) = 29B
//
// Security note: truncating tokenType to 208 bits provides 104-bit birthday
// collision resistance (below 128 bits) and does not bind the upper 46 bits of
// the field element; within ActionCircuit a single shared TokenType wire binds
// all inputs, outputs, and TypeCommitment together. Randomness/salt is
// truncated to 160 bits.
const (
	compactTagNoteCommit byte = 0x01
	compactTagTypeCommit byte = 0x02
	compactTagValueHash  byte = 0x03

	compactTokenTypeBytes  = 26 // 208 bits (low 26 bytes of canonical 32-byte TokenType)
	compactRandomnessBytes = 20 // 160 bits (low 20 bytes of canonical 32-byte Randomness/Salt)
)

type toBinaryCacheKey struct{}

type toBinaryCacheEntry struct {
	v      frontend.Variable
	nbBits int
	bits   []frontend.Variable
}

// toBinaryCached returns api.ToBinary(v, nbBits), caching the result on the
// compiler KV store so wires shared across multiple commitments (notably
// ActionCircuit.TokenType) are decomposed only once per compiled circuit.
func toBinaryCached(api frontend.API, v frontend.Variable, nbBits int) []frontend.Variable {
	kv, ok := api.Compiler().(compilerKVStore)
	if !ok {
		return api.ToBinary(v, nbBits)
	}
	var entries *[]toBinaryCacheEntry
	if existing := kv.GetKeyValue(toBinaryCacheKey{}); existing != nil {
		if ptr, ok := existing.(*[]toBinaryCacheEntry); ok {
			entries = ptr
		}
	}
	if entries == nil {
		s := make([]toBinaryCacheEntry, 0, 8)
		entries = &s
		kv.SetKeyValue(toBinaryCacheKey{}, entries)
	}
	for i := range *entries {
		e := &(*entries)[i]
		if e.nbBits == nbBits && reflect.DeepEqual(e.v, v) {
			return e.bits
		}
	}
	b := api.ToBinary(v, nbBits)
	*entries = append(*entries, toBinaryCacheEntry{v: v, nbBits: nbBits, bits: b})

	return b
}

type byteBits [8]frontend.Variable // LSB-first bits of one byte

func constByteBits(b byte) byteBits {
	var out byteBits
	for i := range 8 {
		out[i] = int((b >> uint(i)) & 1)
	}

	return out
}

// appendLowBytesBE appends the low nBytes of lsbBits (in big-endian byte order)
// to dst. Each byte is stored LSB-first.
func appendLowBytesBE(dst []byteBits, lsbBits []frontend.Variable, nBytes int) []byteBits {
	for i := range nBytes {
		bitOffset := (nBytes - 1 - i) * 8
		var bb byteBits
		for k := range 8 {
			if bitOffset+k < len(lsbBits) {
				bb[k] = lsbBits[bitOffset+k]
			} else {
				bb[k] = 0
			}
		}
		dst = append(dst, bb)
	}

	return dst
}

// packSingleBlockWords pads msg (len <= 55 bytes) with standard SHA-256
// padding (0x80 || zeros || 64-bit BE bit length) into a single 16-word
// SHA-256 block. Each word32 is stored LSB-first.
func packSingleBlockWords(msg []byteBits) [16]word32 {
	var block [64]byteBits
	zeroByte := constByteBits(0)
	for i := range block {
		block[i] = zeroByte
	}
	copy(block[:], msg)
	block[len(msg)] = constByteBits(0x80)

	bitLen := uint64(len(msg)) * 8
	for i := range 8 {
		block[56+i] = constByteBits(byte(bitLen >> uint(8*(7-i)))) // #nosec G115 -- deliberate byte extraction
	}

	var words [16]word32
	for w := range 16 {
		// Big-endian 32-bit word from block[4*w .. 4*w+3]:
		// block[4*w+3] holds bits 0..7, block[4*w+0] holds bits 24..31.
		for b := range 4 {
			src := block[4*w+(3-b)]
			copy(words[w][b*8:b*8+8], src[:])
		}
	}

	return words
}

func wordIsAllConst(api frontend.API, w word32) (uint32, bool) {
	var val uint32
	for i := range 32 {
		c, ok := api.Compiler().ConstantValue(w[i])
		if !ok {
			return 0, false
		}
		if c.Bit(0) != 0 {
			val |= 1 << uint(i)
		}
	}

	return val, true
}

func sha256CompactHashBlock(api frontend.API, opts HashOptions, msg []byteBits) (frontend.Variable, error) {
	return sha256CompactHashBlockWithOverrides(api, opts, msg, nil)
}

func sha256CompactHashBlockWithOverrides(api frontend.API, opts HashOptions, msg []byteBits, wordOverrides map[int]spreadWord32) (frontend.Variable, error) {
	if opts.UseLookups && opts.NativeLookup != nil {
		return nil, errors.New("gadgets: UseLookups and NativeLookup are mutually exclusive")
	}
	if len(msg) > 55 {
		return nil, errors.Errorf("gadgets: sha256-compact message too long (%d bytes, max 55)", len(msg))
	}

	rawWords := packSingleBlockWords(msg)

	if opts.NativeLookup != nil || opts.UseLookups {
		msgWords := make([]spreadWord32, 16)
		for i := range 16 {
			if ov, ok := wordOverrides[i]; ok {
				msgWords[i] = ov
			} else if c, ok := wordIsAllConst(api, rawWords[i]); ok {
				msgWords[i] = constSpreadWord32(c)
			} else {
				msgWords[i] = fromBitsSpreadWord32(api, rawWords[i])
			}
		}
		var backend sha256TableBackend
		if opts.NativeLookup != nil {
			backend = getNativeSHA256TablesWithK(api, opts.NativeLookup, nativeUnspreadKCompact)
		} else {
			backend = getBSB22SHA256Tables(api)
		}

		return sha256CompressWithBackend(api, backend, msgWords)
	}

	msgWords := make([]packedWord32, 16)
	for i := range 16 {
		if c, ok := wordIsAllConst(api, rawWords[i]); ok {
			msgWords[i] = constPackedWord32(c)
		} else {
			msgWords[i] = packedWord32{
				bits: rawWords[i],
				val:  packBits(api, rawWords[i][:]),
			}
		}
	}

	return sha256CompressPlain(api, msgWords), nil
}

func compactValueBits(valueBits int) (int, error) {
	if valueBits == 0 {
		return 64, nil
	}
	if valueBits < 0 || valueBits > 64 {
		return 0, errors.Errorf("gadgets: sha256-compact ValueBits must be in [0, 64], got %d", valueBits)
	}

	return valueBits, nil
}

// rangeCheckNativeLimbs enforces 0 <= x < 2^nbBits using 11-bit (plus
// remainder) native spread-table lookups without registering any new tables.
func rangeCheckNativeLimbs(api frontend.API, backend *nativeSHA256Tables, x frontend.Variable, nbBits int) error {
	var widths []int
	for rem := nbBits; rem > 0; {
		w := min(rem, 11)
		widths = append(widths, w)
		rem -= w
	}
	hintInputs := make([]frontend.Variable, 1+len(widths))
	hintInputs[0] = x
	for i, w := range widths {
		hintInputs[1+i] = w
	}
	limbs, err := api.Compiler().NewHint(sha256SplitLimbsHint, len(widths), hintInputs...)
	if err != nil {
		return errors.Wrap(err, "gadgets: rangeCheckNativeLimbs hint failed")
	}
	spreadLimbs := make([]frontend.Variable, len(widths))
	terms := make([]frontend.Variable, len(widths))
	off := 0
	for i, w := range widths {
		spreadLimbs[i] = backend.limbSpread(limbs[i], w)
		if off == 0 {
			terms[i] = limbs[i]
		} else {
			scale := new(big.Int).Lsh(big.NewInt(1), uint(off))
			terms[i] = api.Mul(limbs[i], scale)
		}
		off += w
	}
	backend.assertSumEqual(x, terms)
	backend.bindUnusedSpreadLimbs(spreadLimbs)

	return nil
}

// buildSigma0SpreadWord32 range-checks a 32-bit word w and builds a
// σ0-aligned spreadWord32 with limb widths [3, 4, 11, 7, 7] (exact boundaries
// at SHA-256 σ0 cuts 3, 7, 18).
func buildSigma0SpreadWord32(api frontend.API, backend *nativeSHA256Tables, w frontend.Variable) (spreadWord32, error) {
	widths := []int{3, 4, 11, 7, 7}
	limbs, err := api.Compiler().NewHint(sha256SplitLimbsHint, len(widths), w, 3, 4, 11, 7, 7)
	if err != nil {
		return spreadWord32{}, errors.Wrap(err, "gadgets: buildSigma0SpreadWord32 hint failed")
	}
	offsets := []int{0, 3, 7, 18, 25}
	spreadLimbs := make([]frontend.Variable, len(widths))
	terms := make([]frontend.Variable, len(widths))
	for i, width := range widths {
		spreadLimbs[i] = backend.limbSpread(limbs[i], width)
		if offsets[i] == 0 {
			terms[i] = limbs[i]
		} else {
			terms[i] = api.Mul(limbs[i], uint64(1)<<uint(offsets[i]))
		}
	}
	backend.assertSumEqual(w, terms)

	return spreadWord32{
		val:         w,
		widths:      widths,
		offsets:     offsets,
		spreadLimbs: spreadLimbs,
	}, nil
}

// decomposeCompactRandomness splits a full-field randomness element v ∈ [0, r)
// into its low 160 bits (canonical < r) formatted directly as SHA-256 message
// words for NoteCommitment/TypeCommitment (where randomness starts at byte
// offset 3 mod 4):
//   - byteTop (bits 152..159) as 8 LSB-first bits for the low byte of word (wordStart-1)
//   - 4 full σ0-aligned 32-bit spreadWord32s for words [wordStart .. wordStart+3]
//   - 1 padded σ0-aligned spreadWord32 (low24<<8 | 0x80) for word (wordStart+4)
//
// Preserves full-field completeness and canonical < r soundness for every
// v ∈ [0, r) while avoiding a 254-bit ToBinary decomposition and 32-term bit
// linear combinations (~1,100 SCS saved per commitment).
func decomposeCompactRandomness(
	api frontend.API,
	backend *nativeSHA256Tables,
	v frontend.Variable,
	wordStart int,
) (byteBits, map[int]spreadWord32, error) {
	field := api.Compiler().Field()
	fieldBits := field.BitLen()
	hiBits := fieldBits - 160

	out, err := api.Compiler().NewHint(sha256SplitLimbsHint, 7, v, 24, 32, 32, 32, 32, 8)
	if err != nil {
		return byteBits{}, nil, errors.Wrap(err, "gadgets: decomposeCompactRandomness hint failed")
	}
	low24, wD, wC, wB, wA, byteTop, hi := out[0], out[1], out[2], out[3], out[4], out[5], out[6]

	topBits := api.ToBinary(byteTop, 8)
	var topByte byteBits
	copy(topByte[:], topBits)

	overrides := make(map[int]spreadWord32, 5)
	for i, w := range []frontend.Variable{wA, wB, wC, wD} {
		sw, serr := buildSigma0SpreadWord32(api, backend, w)
		if serr != nil {
			return byteBits{}, nil, serr
		}
		overrides[wordStart+i] = sw
	}

	// Tail word: low24<<8 | 0x80. Place the single set bit of 0x80 at offset 7
	// (width 1) and low24 as [10, 7, 7] at offsets [8, 18, 25] so all σ0 cuts
	// (3, 7, 18) fall on exact limb boundaries.
	tailLimbs, err := api.Compiler().NewHint(sha256SplitLimbsHint, 3, low24, 10, 7, 7)
	if err != nil {
		return byteBits{}, nil, errors.Wrap(err, "gadgets: decomposeCompactRandomness tail hint failed")
	}
	sl0 := backend.limbSpread(tailLimbs[0], 10)
	sl1 := backend.limbSpread(tailLimbs[1], 7)
	sl2 := backend.limbSpread(tailLimbs[2], 7)
	backend.assertSumEqual(low24, []frontend.Variable{
		tailLimbs[0],
		api.Mul(tailLimbs[1], uint64(1)<<10),
		api.Mul(tailLimbs[2], uint64(1)<<17),
	})
	tailVal := api.Add(api.Mul(low24, 256), 0x80)
	overrides[wordStart+4] = spreadWord32{
		val:         tailVal,
		widths:      []int{1, 10, 7, 7},
		offsets:     []int{7, 8, 18, 25},
		spreadLimbs: []frontend.Variable{1, sl0, sl1, sl2},
	}

	// Range-check hi ∈ [0, 2^hiBits) and bind lo160 + 2^160*hi == v.
	if err := rangeCheckNativeLimbs(api, backend, hi, hiBits); err != nil {
		return byteBits{}, nil, err
	}
	s24 := new(big.Int).Lsh(big.NewInt(1), 24)
	s56 := new(big.Int).Lsh(big.NewInt(1), 56)
	s88 := new(big.Int).Lsh(big.NewInt(1), 88)
	s120 := new(big.Int).Lsh(big.NewInt(1), 120)
	s152 := new(big.Int).Lsh(big.NewInt(1), 152)
	s160 := new(big.Int).Lsh(big.NewInt(1), 160)
	lo160 := api.Add(
		low24,
		api.Mul(wD, s24),
		api.Mul(wC, s56),
		api.Mul(wB, s88),
		api.Mul(wA, s120),
		api.Mul(byteTop, s152),
	)
	backend.assertSumEqual(v, []frontend.Variable{lo160, api.Mul(hi, s160)})

	// Canonical < r check: (hi < rHi) || (hi == rHi && lo160 <= rLo - 1).
	rHi := new(big.Int).Rsh(field, 160)
	mask160 := new(big.Int).Sub(s160, big.NewInt(1))
	rLoMinus1 := new(big.Int).Sub(new(big.Int).And(field, mask160), big.NewInt(1))

	diffHi := api.Sub(rHi, hi)
	if err := rangeCheckNativeLimbs(api, backend, diffHi, hiBits); err != nil {
		return byteBits{}, nil, err
	}
	isEq := api.IsZero(diffHi)
	diffLo := api.Mul(isEq, api.Sub(rLoMinus1, lo160))
	if err := rangeCheckNativeLimbs(api, backend, diffLo, 160); err != nil {
		return byteBits{}, nil, err
	}

	return topByte, overrides, nil
}

type compactTokenTypeCacheKey struct{}

type compactTokenTypeDecomp struct {
	v     frontend.Variable
	top3  [3]byteBits
	words [5]spreadWord32
	low3  [3]byteBits
}

// decomposeCompactTokenType splits a full-field tokenType ∈ [0, r) once per
// compiled circuit (cached on the compiler KV store) into its canonical low
// 208 bits (26 bytes) aligned to offset 1 mod 4:
//   - top3 (bytes 0..2, bits 184..207) as 3 byteBits
//   - words[0..4] (bytes 3..22, bits 24..183) as 5 σ0-aligned spreadWord32s
//   - low3 (bytes 23..25, bits 0..23) as 3 byteBits
//
// Shared across all NoteCommitments and TypeCommitment in ActionCircuit.
func decomposeCompactTokenType(
	api frontend.API,
	backend *nativeSHA256Tables,
	v frontend.Variable,
) (*compactTokenTypeDecomp, error) {
	var cache *[]*compactTokenTypeDecomp
	if kv, ok := api.Compiler().(compilerKVStore); ok {
		if existing := kv.GetKeyValue(compactTokenTypeCacheKey{}); existing != nil {
			if ptr, ok := existing.(*[]*compactTokenTypeDecomp); ok {
				cache = ptr
			}
		}
		if cache == nil {
			s := make([]*compactTokenTypeDecomp, 0, 4)
			cache = &s
			kv.SetKeyValue(compactTokenTypeCacheKey{}, cache)
		}
		for _, e := range *cache {
			if reflect.DeepEqual(e.v, v) {
				return e, nil
			}
		}
	}

	field := api.Compiler().Field()
	fieldBits := field.BitLen()
	hiBits := fieldBits - 208

	out, err := api.Compiler().NewHint(sha256SplitLimbsHint, 8, v, 24, 32, 32, 32, 32, 32, 24)
	if err != nil {
		return nil, errors.Wrap(err, "gadgets: decomposeCompactTokenType hint failed")
	}
	low24, w4, w3, w2, w1, w0, top24, hi := out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]

	top24Bits := api.ToBinary(top24, 24)
	low24Bits := api.ToBinary(low24, 24)
	var d compactTokenTypeDecomp
	d.v = v
	for i := range 3 {
		copy(d.top3[i][:], top24Bits[(2-i)*8:(3-i)*8])
		copy(d.low3[i][:], low24Bits[(2-i)*8:(3-i)*8])
	}
	for i, w := range []frontend.Variable{w0, w1, w2, w3, w4} {
		sw, serr := buildSigma0SpreadWord32(api, backend, w)
		if serr != nil {
			return nil, serr
		}
		d.words[i] = sw
	}

	if err := rangeCheckNativeLimbs(api, backend, hi, hiBits); err != nil {
		return nil, err
	}
	s24 := new(big.Int).Lsh(big.NewInt(1), 24)
	s56 := new(big.Int).Lsh(big.NewInt(1), 56)
	s88 := new(big.Int).Lsh(big.NewInt(1), 88)
	s120 := new(big.Int).Lsh(big.NewInt(1), 120)
	s152 := new(big.Int).Lsh(big.NewInt(1), 152)
	s184 := new(big.Int).Lsh(big.NewInt(1), 184)
	s208 := new(big.Int).Lsh(big.NewInt(1), 208)
	lo208 := api.Add(
		low24,
		api.Mul(w4, s24),
		api.Mul(w3, s56),
		api.Mul(w2, s88),
		api.Mul(w1, s120),
		api.Mul(w0, s152),
		api.Mul(top24, s184),
	)
	backend.assertSumEqual(v, []frontend.Variable{lo208, api.Mul(hi, s208)})

	// Canonical < r check: (hi < rHi) || (hi == rHi && lo208 <= rLo - 1).
	rHi := new(big.Int).Rsh(field, 208)
	mask208 := new(big.Int).Sub(s208, big.NewInt(1))
	rLoMinus1 := new(big.Int).Sub(new(big.Int).And(field, mask208), big.NewInt(1))

	diffHi := api.Sub(rHi, hi)
	if err := rangeCheckNativeLimbs(api, backend, diffHi, hiBits); err != nil {
		return nil, err
	}
	isEq := api.IsZero(diffHi)
	diffLo := api.Mul(isEq, api.Sub(rLoMinus1, lo208))
	if err := rangeCheckNativeLimbs(api, backend, diffLo, 208); err != nil {
		return nil, err
	}

	if cache != nil {
		*cache = append(*cache, &d)
	}

	return &d, nil
}

func sha256CompactNoteCommitment(api frontend.API, opts HashOptions, value, tokenType, randomness frontend.Variable) (frontend.Variable, error) {
	fieldBits := api.Compiler().FieldBitLen()
	valBits, err := compactValueBits(opts.ValueBits)
	if err != nil {
		return nil, err
	}
	vBits := toBinaryCached(api, value, valBits)

	msg := make([]byteBits, 0, 1+8+compactTokenTypeBytes+compactRandomnessBytes)
	msg = append(msg, constByteBits(compactTagNoteCommit))
	msg = appendLowBytesBE(msg, vBits, 8)

	if opts.NativeLookup != nil {
		backend := getNativeSHA256TablesWithK(api, opts.NativeLookup, nativeUnspreadKCompact)
		td, terr := decomposeCompactTokenType(api, backend, tokenType)
		if terr != nil {
			return nil, terr
		}
		topByte, overrides, derr := decomposeCompactRandomness(api, backend, randomness, 9)
		if derr != nil {
			return nil, derr
		}
		for i := range 5 {
			overrides[3+i] = td.words[i]
		}
		msg = append(msg, td.top3[:]...)
		for range 20 {
			msg = append(msg, constByteBits(0))
		}
		msg = append(msg, td.low3[:]...)
		msg = append(msg, topByte)
		// Pad remaining 19 message bytes with zeros so packSingleBlockWords
		// places the 0x80 terminator and 440-bit length accurately; words 3..7
		// and 9..13 are supplied by overrides.
		for range compactRandomnessBytes - 1 {
			msg = append(msg, constByteBits(0))
		}

		return sha256CompactHashBlockWithOverrides(api, opts, msg, overrides)
	}

	tBits := toBinaryCached(api, tokenType, fieldBits)
	rBits := toBinaryCached(api, randomness, fieldBits)
	msg = appendLowBytesBE(msg, tBits, compactTokenTypeBytes)
	msg = appendLowBytesBE(msg, rBits, compactRandomnessBytes)

	return sha256CompactHashBlock(api, opts, msg)
}

func sha256CompactTypeCommitment(api frontend.API, opts HashOptions, tokenType, typeRandomness frontend.Variable) (frontend.Variable, error) {
	fieldBits := api.Compiler().FieldBitLen()

	msg := make([]byteBits, 0, 1+compactTokenTypeBytes+compactRandomnessBytes)
	msg = append(msg, constByteBits(compactTagTypeCommit))

	if opts.NativeLookup != nil {
		backend := getNativeSHA256TablesWithK(api, opts.NativeLookup, nativeUnspreadKCompact)
		td, terr := decomposeCompactTokenType(api, backend, tokenType)
		if terr != nil {
			return nil, terr
		}
		topByte, overrides, derr := decomposeCompactRandomness(api, backend, typeRandomness, 7)
		if derr != nil {
			return nil, derr
		}
		for i := range 5 {
			overrides[1+i] = td.words[i]
		}
		msg = append(msg, td.top3[:]...)
		for range 20 {
			msg = append(msg, constByteBits(0))
		}
		msg = append(msg, td.low3[:]...)
		msg = append(msg, topByte)
		for range compactRandomnessBytes - 1 {
			msg = append(msg, constByteBits(0))
		}

		return sha256CompactHashBlockWithOverrides(api, opts, msg, overrides)
	}

	tBits := toBinaryCached(api, tokenType, fieldBits)
	rBits := toBinaryCached(api, typeRandomness, fieldBits)
	msg = appendLowBytesBE(msg, tBits, compactTokenTypeBytes)
	msg = appendLowBytesBE(msg, rBits, compactRandomnessBytes)

	return sha256CompactHashBlock(api, opts, msg)
}

func sha256CompactValueHash(api frontend.API, opts HashOptions, value, salt frontend.Variable) (frontend.Variable, error) {
	fieldBits := api.Compiler().FieldBitLen()
	valBits, err := compactValueBits(opts.ValueBits)
	if err != nil {
		return nil, err
	}
	vBits := toBinaryCached(api, value, valBits)
	sBits := toBinaryCached(api, salt, fieldBits)

	msg := make([]byteBits, 0, 1+8+compactRandomnessBytes)
	msg = append(msg, constByteBits(compactTagValueHash))
	msg = appendLowBytesBE(msg, vBits, 8)
	msg = appendLowBytesBE(msg, sBits, compactRandomnessBytes)

	return sha256CompactHashBlock(api, opts, msg)
}
