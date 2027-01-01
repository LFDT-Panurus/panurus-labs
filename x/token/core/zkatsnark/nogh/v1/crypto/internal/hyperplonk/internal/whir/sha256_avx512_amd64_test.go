//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/sha256"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/stretchr/testify/require"
)

func TestSHA256SixteenBlocksAVX512(t *testing.T) {
	if !hasAVX512SHA256 {
		t.Skip("AVX-512F+BW not supported on this CPU")
	}
	const stride = 9 * 64
	var msgs [16 * stride]byte
	var got [16]Digest
	var want [16]Digest

	for lane := range 16 {
		base := lane * stride
		msgLen := 545
		for i := range msgLen {
			msgs[base+i] = byte((lane*37 + i*13 + 7) & 0xff)
		}
		want[lane] = sha256.Sum256(msgs[base : base+msgLen])
		msgs[base+msgLen] = 0x80
		bitLen := uint64(msgLen * 8)
		msgs[base+stride-2] = byte((bitLen >> 8) & 0xff)
		msgs[base+stride-1] = byte(bitLen & 0xff)
	}

	sha256SixteenBlocksAVX512Asm(&got[0][0], &msgs[0], stride, 9)
	for lane := range 16 {
		require.Equal(t, want[lane], got[lane], "digest mismatch at lane %d", lane)
	}
}

func TestHashBitRevLeaves16AVX512MatchesSHANI(t *testing.T) {
	if !hasAVX512SHA256 || !hasHWSHA256 {
		t.Skip("requires both AVX-512F+BW and SHA-NI")
	}
	const logNb = 6 // 64 leaves
	nbLeaves := 1 << logNb
	cw := make([]fr.Element, nbLeaves*16)
	for i := range cw {
		cw[i] = fr.Element{uint64(i*97 + 13), uint64(i*17 + 3), uint64(i*5 + 1), 0}
	}
	salt := make([]byte, nbLeaves*SaltSize)
	for i := range salt {
		salt[i] = byte((i*29 + 5) & 0xff)
	}

	for _, useSalt := range []bool{false, true} {
		var s []byte
		if useSalt {
			s = salt
		}
		gotAVX := make([]Digest, nbLeaves)
		gotSHANI := make([]Digest, nbLeaves)

		require.True(t, hashBitRevLeaves16AVX512(gotAVX, cw, s, logNb, 0, nbLeaves))
		SetPreferAVX512SHA256(false)
		require.True(t, hashBitRevLeaves16Fast(gotSHANI, cw, s, logNb, 0, nbLeaves))
		require.Equal(t, gotSHANI, gotAVX, "salted=%v mismatch", useSalt)
	}
}

func BenchmarkHashBitRevLeaves16_SHANI_vs_AVX512(b *testing.B) {
	if !hasAVX512SHA256 || !hasHWSHA256 {
		b.Skip("requires both AVX-512F+BW and SHA-NI")
	}
	const logNb = 12 // 4096 leaves (one Round-0 sub-block)
	nbLeaves := 1 << logNb
	cw := make([]fr.Element, nbLeaves*16)
	for i := range cw {
		cw[i] = fr.Element{uint64(i*31 + 1), uint64(i*11 + 7), uint64(i*3 + 2), 0}
	}
	salt := make([]byte, nbLeaves*SaltSize)
	level := make([]Digest, nbLeaves)

	b.Run("SHANI-2way", func(b *testing.B) {
		SetPreferAVX512SHA256(false)
		b.ResetTimer()
		for range b.N {
			hashBitRevLeaves16Fast(level, cw, salt, logNb, 0, nbLeaves)
		}
	})
	b.Run("AVX512F-16way", func(b *testing.B) {
		SetPreferAVX512SHA256(true)
		defer SetPreferAVX512SHA256(false)
		b.ResetTimer()
		for range b.N {
			hashBitRevLeaves16Fast(level, cw, salt, logNb, 0, nbLeaves)
		}
	})
}
