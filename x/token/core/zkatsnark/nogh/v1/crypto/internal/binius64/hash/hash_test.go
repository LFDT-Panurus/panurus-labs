// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package hash

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"
	"unsafe"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type hashKATFile struct {
	CompressLeft  string `json:"compress_left"`
	CompressRight string `json:"compress_right"`
	CompressOut   string `json:"compress_out"`
	Challenger    struct {
		SInit16    string `json:"s_init_16"`
		SAfter748  string `json:"s_after_7_48"`
		SBitsRaw4  string `json:"s_bits_raw_4"`
		SAfter4032 string `json:"s_after_40_32"`
	} `json:"challenger"`
}

func TestHashAndChallengerRustKATs(t *testing.T) {
	raw, err := os.ReadFile("../testdata/hash_kats.json")
	require.NoError(t, err)

	var kats hashKATFile
	require.NoError(t, json.Unmarshal(raw, &kats))

	leftB, err := hex.DecodeString(kats.CompressLeft)
	require.NoError(t, err)
	rightB, err := hex.DecodeString(kats.CompressRight)
	require.NoError(t, err)
	wantOutB, err := hex.DecodeString(kats.CompressOut)
	require.NoError(t, err)

	var left, right, want [32]byte
	copy(left[:], leftB)
	copy(right[:], rightB)
	copy(want[:], wantOutB)

	assert.Equal(t, want, Compress2To1(left, right))

	// Also verify 4-lane batch matches single-lane and generic bit-for-bit.
	var l4, r4, dst4 [4][32]byte
	l4[0], r4[0] = left, right
	rng := rand.New(rand.NewPCG(1, 2))
	for lane := 1; lane < 4; lane++ {
		for i := range 32 {
			l4[lane][i] = byte(rng.Uint32()) //nolint:gosec // random test byte
			r4[lane][i] = byte(rng.Uint32()) //nolint:gosec // random test byte
		}
	}
	Compress2To1Batch4(&dst4, &l4, &r4)
	assert.Equal(t, want, dst4[0])
	for lane := range 4 {
		assert.Equal(t, Compress2To1(l4[lane], r4[lane]), dst4[lane], "lane %d", lane)
	}

	// Verify 16-lane AVX-512 / fallback batch matches single-lane bit-for-bit.
	var l16, r16, dst16 [16][32]byte
	l16[0], r16[0] = left, right
	for lane := 1; lane < 16; lane++ {
		for i := range 32 {
			l16[lane][i] = byte(rng.Uint32()) //nolint:gosec // random test byte
			r16[lane][i] = byte(rng.Uint32()) //nolint:gosec // random test byte
		}
	}
	Compress2To1Batch16(&dst16, &l16, &r16)
	assert.Equal(t, want, dst16[0])
	var pairs [32][32]byte
	for lane := range 16 {
		assert.Equal(t, Compress2To1(l16[lane], r16[lane]), dst16[lane], "lane16 %d", lane)
		pairs[2*lane] = l16[lane]
		pairs[2*lane+1] = r16[lane]
	}
	var dstSlice16 [16][32]byte
	Compress2To1Slice16(&dstSlice16, &pairs)
	assert.Equal(t, dst16, dstSlice16, "Compress2To1Slice16 parity")

	// Verify StoreDigest16BE matches storeDigest16BEGeneric bit-for-bit.
	var soaStates [8][16]uint32
	for w := range 8 {
		for lane := range 16 {
			soaStates[w][lane] = rng.Uint32()
		}
	}
	var gotBE, wantBE [16][32]byte
	StoreDigest16BE(&gotBE, &soaStates)
	storeDigest16BEGeneric(&wantBE, &soaStates)
	assert.Equal(t, wantBE, gotBE, "StoreDigest16BE parity")

	// Verify StreamHasherChallenger exact multi-round sequence (including 33B counter ext).
	ch := NewStreamHasherChallenger()
	var sInit [16]byte
	ch.SampleBytes(sInit[:])
	assert.Equal(t, kats.Challenger.SInit16, hex.EncodeToString(sInit[:]))

	ch.Observe([]byte("hello7!"))
	var sAfter7 [48]byte
	ch.SampleBytes(sAfter7[:])
	assert.Equal(t, kats.Challenger.SAfter748, hex.EncodeToString(sAfter7[:]))

	var sBits [4]byte
	ch.SampleBytes(sBits[:])
	assert.Equal(t, kats.Challenger.SBitsRaw4, hex.EncodeToString(sBits[:]))

	var msg40 [40]byte
	for i := range msg40 {
		msg40[i] = 0xAB
	}
	ch.Observe(msg40[:])
	var sAfter40 [32]byte
	ch.SampleBytes(sAfter40[:])
	assert.Equal(t, kats.Challenger.SAfter4032, hex.EncodeToString(sAfter40[:]))
}

func TestTranscriptRoundTripAndTrailingRejection(t *testing.T) {
	pt := NewProverTranscript()
	pt.Observe([]byte("relation-tag"))
	pt.WriteMessageB128(field.B128{Lo: 0x11, Hi: 0x22})
	c1 := pt.SampleB128()
	pt.WriteDecommitment([]byte{0xde, 0xad, 0xbe, 0xef})
	b1 := pt.SampleBits(13)
	proof := pt.Finalize()

	vt := NewVerifierTranscript(proof)
	vt.Observe([]byte("relation-tag"))
	v, err := vt.ReadMessageB128()
	require.NoError(t, err)
	assert.Equal(t, field.B128{Lo: 0x11, Hi: 0x22}, v)
	assert.Equal(t, c1, vt.SampleB128())
	var dec [4]byte
	require.NoError(t, vt.ReadDecommitment(dec[:]))
	assert.Equal(t, [4]byte{0xde, 0xad, 0xbe, 0xef}, dec)
	assert.Equal(t, b1, vt.SampleBits(13))
	require.NoError(t, vt.Finalize())

	// Trailing advice byte MUST be rejected by Finalize.
	vtTrail := NewVerifierTranscript(append(append([]byte(nil), proof...), 0x00))
	vtTrail.Observe([]byte("relation-tag"))
	_, err = vtTrail.ReadMessageB128()
	require.NoError(t, err)
	_ = vtTrail.SampleB128()
	require.NoError(t, vtTrail.ReadDecommitment(dec[:]))
	_ = vtTrail.SampleBits(13)
	require.Error(t, vtTrail.Finalize())
}

func FuzzStreamChallengerNoPanic(f *testing.F) {
	f.Add([]byte{}, byte(0))
	f.Add([]byte("hello7!"), byte(48))
	f.Add(make([]byte, 40), byte(64))
	f.Fuzz(func(t *testing.T, data []byte, nSample byte) {
		ch := NewStreamHasherChallenger()
		ch.Observe(data)
		out := make([]byte, int(nSample))
		ch.SampleBytes(out)
		_ = ch.SampleB128()
		_ = ch.SampleBits(int(nSample) % 33)
	})
}

func TestCompressPad504AndTranspose16BEParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(3333, 4444))
	var stGot, stWant [8][16]uint32
	for w := range 8 {
		for lane := range 16 {
			v := rng.Uint32()
			stGot[w][lane] = v
			stWant[w][lane] = v
		}
	}
	CompressPad504Block16SoA(&stGot)
	compressPad504Block16SoAGeneric(&stWant)
	assert.Equal(t, stWant, stGot)

	if !HasAVX512SHA256BW() {
		return
	}
	for _, stride := range []int{64, 96, 128} {
		raw := make([]byte, 16*stride)
		for i := range raw {
			raw[i] = byte(rng.Uint32()) //nolint:gosec // random test byte
		}
		var gotFull, wantFull [16][16]uint32
		TransposeBlock16BE(&gotFull, &raw[0], uintptr(stride))
		for lane := range 16 {
			off := lane * stride
			for w := range 16 {
				wantFull[w][lane] = binary.BigEndian.Uint32(raw[off+4*w : off+4*(w+1)])
			}
		}
		assert.Equal(t, wantFull, gotFull, "TransposeBlock16BE stride=%d", stride)

		var gotHalf, wantHalf [8][16]uint32
		TransposeHalfBlock16BE(&gotHalf, (*byte)(unsafe.Pointer(&raw[0])), uintptr(stride))
		for lane := range 16 {
			off := lane * stride
			for w := range 8 {
				wantHalf[w][lane] = binary.BigEndian.Uint32(raw[off+4*w : off+4*(w+1)])
			}
		}
		assert.Equal(t, wantHalf, gotHalf, "TransposeHalfBlock16BE stride=%d", stride)
	}
}
