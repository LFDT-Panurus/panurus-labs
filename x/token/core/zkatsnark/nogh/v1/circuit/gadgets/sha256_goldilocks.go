/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/consensys/gnark/frontend"
)

// GoldilocksSHA256TokenTypeBytes computes the deterministic 32-byte token type
// digest for Goldilocks SHA-256 commitment schemes.
func GoldilocksSHA256TokenTypeBytes(tokenType string) [32]byte {
	h := sha256.New()
	h.Write([]byte("zkatsnark/token-type/v1"))
	h.Write([]byte(tokenType))
	var out [32]byte
	copy(out[:], h.Sum(nil))

	return out
}

// GoldilocksSHA256CompactNoteCommitment computes the full 32-byte (256-bit,
// zero modular reduction) 1-block SHA-256 note commitment:
//
//	SHA256(0x01 || BE64(value) || tokenType[6:32] || rand[12:32])   (55 bytes)
func GoldilocksSHA256CompactNoteCommitment(value uint64, tokenType32, rand32 [32]byte) [32]byte {
	var msg [55]byte
	msg[0] = compactTagNoteCommit
	binary.BigEndian.PutUint64(msg[1:9], value)
	copy(msg[9:35], tokenType32[6:32])
	copy(msg[35:55], rand32[12:32])

	return sha256.Sum256(msg[:])
}

// GoldilocksSHA256CompactTypeCommitment computes the full 32-byte 1-block
// SHA-256 type commitment:
//
//	SHA256(0x02 || tokenType[6:32] || typeRand[12:32])   (47 bytes)
func GoldilocksSHA256CompactTypeCommitment(tokenType32, typeRand32 [32]byte) [32]byte {
	var msg [47]byte
	msg[0] = compactTagTypeCommit
	copy(msg[1:27], tokenType32[6:32])
	copy(msg[27:47], typeRand32[12:32])

	return sha256.Sum256(msg[:])
}

// GoldilocksSHA256NoteCommitment computes the full 32-byte (256-bit, zero
// truncation) 2-block SHA-256 note commitment:
//
//	SHA256(0x01 || BE64(value) || tokenType32 || rand32)   (73 bytes)
func GoldilocksSHA256NoteCommitment(value uint64, tokenType32, rand32 [32]byte) [32]byte {
	var msg [73]byte
	msg[0] = compactTagNoteCommit
	binary.BigEndian.PutUint64(msg[1:9], value)
	copy(msg[9:41], tokenType32[:])
	copy(msg[41:73], rand32[:])

	return sha256.Sum256(msg[:])
}

// GoldilocksSHA256TypeCommitment computes the full 32-byte 2-block SHA-256
// type commitment:
//
//	SHA256(0x02 || tokenType32 || typeRand32)   (65 bytes)
func GoldilocksSHA256TypeCommitment(tokenType32, typeRand32 [32]byte) [32]byte {
	var msg [65]byte
	msg[0] = compactTagTypeCommit
	copy(msg[1:33], tokenType32[:])
	copy(msg[33:65], typeRand32[:])

	return sha256.Sum256(msg[:])
}

func appendU32WordBytesBE(dst []byteBits, wordBits []frontend.Variable, nBytes int) []byteBits {
	return appendLowBytesBE(dst, wordBits, nBytes)
}

func sha256GoldilocksHashMessage(api frontend.API, msg []byteBits) [8]frontend.Variable {
	nBlocks := (len(msg) + 9 + 63) / 64
	padded := make([]byteBits, nBlocks*64)
	zeroByte := constByteBits(0)
	for i := range padded {
		padded[i] = zeroByte
	}
	copy(padded, msg)
	padded[len(msg)] = constByteBits(0x80)
	bitLen := uint64(len(msg)) * 8
	for i := range 8 {
		padded[len(padded)-8+i] = constByteBits(byte(bitLen >> uint(8*(7-i)))) // #nosec G115
	}

	words := make([]packedWord32, nBlocks*16)
	for w := range words {
		var wb word32
		for b := range 4 {
			src := padded[4*w+(3-b)]
			copy(wb[b*8:b*8+8], src[:])
		}
		if c, ok := wordIsAllConst(api, wb); ok {
			words[w] = constPackedWord32(c)
		} else {
			words[w] = packedWord32{
				bits: wb,
				val:  packBits(api, wb[:]),
			}
		}
	}

	return sha256CompressPlainWords(api, words)
}

// GoldilocksSHA256CompactNoteCommitmentCircuit computes the in-circuit 8-word
// (256-bit) 1-block SHA-256 note commitment over Goldilocks.
// tokenTypeWords holds the 8 BE uint32 words of tokenType32; randWords holds
// the 5 BE uint32 words of rand32[12:32].
func GoldilocksSHA256CompactNoteCommitmentCircuit(
	api frontend.API,
	valLo, valHi frontend.Variable,
	tokenTypeWords []frontend.Variable,
	randWords []frontend.Variable,
) [8]frontend.Variable {
	hiBits := toBinaryCached(api, valHi, 32)
	loBits := toBinaryCached(api, valLo, 32)

	msg := make([]byteBits, 0, 55)
	msg = append(msg, constByteBits(compactTagNoteCommit))
	msg = appendU32WordBytesBE(msg, hiBits, 4)
	msg = appendU32WordBytesBE(msg, loBits, 4)

	// tokenType32[6:32]: low 2 bytes of word 1 + full words 2..7 = 26 bytes.
	w1Bits := toBinaryCached(api, tokenTypeWords[1], 32)
	msg = appendU32WordBytesBE(msg, w1Bits, 2)
	for i := 2; i < 8; i++ {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, tokenTypeWords[i], 32), 4)
	}
	// rand32[12:32]: 5 full uint32 words = 20 bytes.
	for i := range 5 {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, randWords[i], 32), 4)
	}

	return sha256GoldilocksHashMessage(api, msg)
}

// GoldilocksSHA256CompactTypeCommitmentCircuit computes the in-circuit 8-word
// 1-block SHA-256 type commitment over Goldilocks.
func GoldilocksSHA256CompactTypeCommitmentCircuit(
	api frontend.API,
	tokenTypeWords []frontend.Variable,
	typeRandWords []frontend.Variable,
) [8]frontend.Variable {
	msg := make([]byteBits, 0, 47)
	msg = append(msg, constByteBits(compactTagTypeCommit))
	w1Bits := toBinaryCached(api, tokenTypeWords[1], 32)
	msg = appendU32WordBytesBE(msg, w1Bits, 2)
	for i := 2; i < 8; i++ {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, tokenTypeWords[i], 32), 4)
	}
	for i := range 5 {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, typeRandWords[i], 32), 4)
	}

	return sha256GoldilocksHashMessage(api, msg)
}

// GoldilocksSHA256NoteCommitmentCircuit computes the in-circuit 8-word (256-bit)
// 2-block SHA-256 note commitment over Goldilocks (zero truncation).
func GoldilocksSHA256NoteCommitmentCircuit(
	api frontend.API,
	valLo, valHi frontend.Variable,
	tokenTypeWords []frontend.Variable,
	randWords []frontend.Variable,
) [8]frontend.Variable {
	hiBits := toBinaryCached(api, valHi, 32)
	loBits := toBinaryCached(api, valLo, 32)

	msg := make([]byteBits, 0, 73)
	msg = append(msg, constByteBits(compactTagNoteCommit))
	msg = appendU32WordBytesBE(msg, hiBits, 4)
	msg = appendU32WordBytesBE(msg, loBits, 4)
	for i := range 8 {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, tokenTypeWords[i], 32), 4)
	}
	for i := range 8 {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, randWords[i], 32), 4)
	}

	return sha256GoldilocksHashMessage(api, msg)
}

// GoldilocksSHA256TypeCommitmentCircuit computes the in-circuit 8-word (256-bit)
// 2-block SHA-256 type commitment over Goldilocks (zero truncation).
func GoldilocksSHA256TypeCommitmentCircuit(
	api frontend.API,
	tokenTypeWords []frontend.Variable,
	typeRandWords []frontend.Variable,
) [8]frontend.Variable {
	msg := make([]byteBits, 0, 65)
	msg = append(msg, constByteBits(compactTagTypeCommit))
	for i := range 8 {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, tokenTypeWords[i], 32), 4)
	}
	for i := range 8 {
		msg = appendU32WordBytesBE(msg, toBinaryCached(api, typeRandWords[i], 32), 4)
	}

	return sha256GoldilocksHashMessage(api, msg)
}
