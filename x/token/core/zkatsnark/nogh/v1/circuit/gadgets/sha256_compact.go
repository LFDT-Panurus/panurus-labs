/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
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
			if c, ok := wordIsAllConst(api, rawWords[i]); ok {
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

func sha256CompactNoteCommitment(api frontend.API, opts HashOptions, value, tokenType, randomness frontend.Variable) (frontend.Variable, error) {
	fieldBits := api.Compiler().FieldBitLen()
	valBits, err := compactValueBits(opts.ValueBits)
	if err != nil {
		return nil, err
	}
	vBits := toBinaryCached(api, value, valBits)
	tBits := toBinaryCached(api, tokenType, fieldBits)
	rBits := toBinaryCached(api, randomness, fieldBits)

	msg := make([]byteBits, 0, 1+8+compactTokenTypeBytes+compactRandomnessBytes)
	msg = append(msg, constByteBits(compactTagNoteCommit))
	msg = appendLowBytesBE(msg, vBits, 8)
	msg = appendLowBytesBE(msg, tBits, compactTokenTypeBytes)
	msg = appendLowBytesBE(msg, rBits, compactRandomnessBytes)

	return sha256CompactHashBlock(api, opts, msg)
}

func sha256CompactTypeCommitment(api frontend.API, opts HashOptions, tokenType, typeRandomness frontend.Variable) (frontend.Variable, error) {
	fieldBits := api.Compiler().FieldBitLen()
	tBits := toBinaryCached(api, tokenType, fieldBits)
	rBits := toBinaryCached(api, typeRandomness, fieldBits)

	msg := make([]byteBits, 0, 1+compactTokenTypeBytes+compactRandomnessBytes)
	msg = append(msg, constByteBits(compactTagTypeCommit))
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
