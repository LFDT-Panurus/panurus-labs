// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package cs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type workloadMeta struct {
	Workload     string `json:"workload"`
	LogInvRate   int    `json:"log_inv_rate"`
	SecurityBits int    `json:"security_bits"`
	RelationTag  string `json:"relation_tag"`
	NTestQueries int    `json:"n_test_queries"`
	FoldArities  []int  `json:"fold_arities"`
	NPublicWords int    `json:"n_public_words"`
}

func TestUnmarshalRustZKVerifierV2Artifacts(t *testing.T) {
	for _, prefix := range []string{"compact_2x2", "full_2x2", "full_4x4"} {
		t.Run(prefix, func(t *testing.T) {
			vkRaw, err := os.ReadFile("../testdata/" + prefix + "_vk.bin")
			require.NoError(t, err)
			metaRaw, err := os.ReadFile("../testdata/" + prefix + "_meta.json")
			require.NoError(t, err)

			var meta workloadMeta
			require.NoError(t, json.Unmarshal(metaRaw, &meta))

			hdr, err := UnmarshalZKVerifierV2(vkRaw)
			require.NoError(t, err)
			assert.Equal(t, meta.LogInvRate, hdr.LogInvRate)
			assert.Equal(t, meta.SecurityBits, hdr.SecurityBits)
			assert.Equal(t, meta.NPublicWords, hdr.CS.NInOut)

			// Byte-for-byte round-trip parity on ConstraintSystem v10!
			reEncoded := hdr.CS.MarshalBytes()
			assert.Equal(t, hdr.CSBytes, reEncoded)

			// Verify relation_tag τ matches Rust bit-for-bit!
			h := sha256.New()
			_, _ = h.Write([]byte("binius64+1/relation-tag/v1"))
			var u64 [8]byte
			binary.LittleEndian.PutUint64(u64[:], uint64(len(reEncoded)))
			_, _ = h.Write(u64[:])
			_, _ = h.Write(reEncoded)
			binary.LittleEndian.PutUint64(u64[:], uint64(hdr.LogInvRate)) //nolint:gosec // non-negative test header value
			_, _ = h.Write(u64[:])
			binary.LittleEndian.PutUint64(u64[:], uint64(hdr.SecurityBits)) //nolint:gosec // non-negative test header value
			_, _ = h.Write(u64[:])
			binary.LittleEndian.PutUint64(u64[:], uint64(meta.NTestQueries)) //nolint:gosec // non-negative test header value
			_, _ = h.Write(u64[:])
			for _, a := range meta.FoldArities {
				binary.LittleEndian.PutUint64(u64[:], uint64(a)) //nolint:gosec // non-negative test header value
				_, _ = h.Write(u64[:])
			}
			assert.Equal(t, meta.RelationTag, hex.EncodeToString(h.Sum(nil)))
		})
	}
}

func FuzzUnmarshalZKVerifierV2NoPanic(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 24))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = UnmarshalZKVerifierV2(data)
	})
}
