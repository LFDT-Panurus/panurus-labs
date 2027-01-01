// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package spartan

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type workloadMeta struct {
	Workload             string `json:"workload"`
	LogInvRate           int    `json:"log_inv_rate"`
	SecurityBits         int    `json:"security_bits"`
	RelationTag          string `json:"relation_tag"`
	NTestQueries         int    `json:"n_test_queries"`
	FoldArities          []int  `json:"fold_arities"`
	OuterNPublic         int    `json:"outer_n_public"`
	OuterNConstants      int    `json:"outer_n_constants"`
	OuterNInOut          int    `json:"outer_n_inout"`
	OuterPrecommitLen    int    `json:"outer_precommit_len"`
	OuterNPrivate        int    `json:"outer_n_private"`
	OuterNMulConstraints int    `json:"outer_n_mul_constraints"`
	OuterFPSHA256        string `json:"outer_fp_sha256"`
	OuterMCSHA256        string `json:"outer_mc_sha256"`
	NPublicWords         int    `json:"n_public_words"`
}

func loadPublicWords(t *testing.T, path string) []uint64 {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Zero(t, len(raw)%8)
	words := make([]uint64, len(raw)/8)
	for i := range words {
		words[i] = binary.LittleEndian.Uint64(raw[8*i : 8*(i+1)])
	}
	return words
}

func TestCrossVerifyRustGate2BProofs(t *testing.T) {
	for _, prefix := range []string{"compact_2x2", "full_2x2", "full_4x4"} {
		t.Run(prefix, func(t *testing.T) {
			vkRaw, err := os.ReadFile("../testdata/" + prefix + "_vk.bin")
			require.NoError(t, err)
			proofRaw, err := os.ReadFile("../testdata/" + prefix + "_proof.bin")
			require.NoError(t, err)
			pubWords := loadPublicWords(t, "../testdata/"+prefix+"_pub.bin")
			metaRaw, err := os.ReadFile("../testdata/" + prefix + "_meta.json")
			require.NoError(t, err)

			var meta workloadMeta
			require.NoError(t, json.Unmarshal(metaRaw, &meta))

			v, err := UnmarshalV2(vkRaw)
			require.NoError(t, err)

			// 1. Check C_0^out structural fingerprint & relation_tag match Rust bit-for-bit!
			assert.Equal(t, meta.OuterNPublic, v.Outer.NPublic, "outer_n_public")
			assert.Equal(t, meta.OuterNConstants, len(v.Outer.Constants), "outer_n_constants")
			assert.Equal(t, meta.OuterNInOut, v.Outer.NInOut, "outer_n_inout")
			assert.Equal(t, meta.OuterPrecommitLen, v.Outer.PrecommitLen, "outer_precommit_len")
			assert.Equal(t, meta.OuterNPrivate, v.Outer.PrivateLen-6, "outer_n_private")
			assert.Equal(t, meta.OuterNMulConstraints, len(v.Outer.MulConstraints), "outer_n_mul_constraints")
			fp := v.Outer.StructuralFingerprint()
			assert.Equal(t, meta.OuterFPSHA256, hex.EncodeToString(fp[:]), "outer_fp_sha256")
			mcFP := v.Outer.MulConstraintsSHA256()
			assert.Equal(t, meta.OuterMCSHA256, hex.EncodeToString(mcFP[:]), "outer_mc_sha256")
			assert.Equal(t, meta.FoldArities, v.FRIParams.FoldArities, "fold_arities")
			assert.Equal(t, meta.RelationTag, hex.EncodeToString(v.RelationTag[:]), "relation_tag")

			// 2. Verify real Gate-2B Rust proof end-to-end in pure Go!
			require.NoError(t, v.Verify(pubWords, proofRaw))

			// 3. Negative soundness tests:
			// (a) Tampered public input (ActionHash bit flip).
			badPub := append([]uint64(nil), pubWords...)
			badPub[len(badPub)-1] ^= 1
			require.Error(t, v.Verify(badPub, proofRaw), "tampered public input must fail")

			// (b) Tampered canonical Merkle multiproof byte.
			badProof := append([]byte(nil), proofRaw...)
			badProof[len(badProof)-17] ^= 0x80
			require.Error(t, v.Verify(pubWords, badProof), "tampered proof must fail")

			// (c) Trailing unconsumed advice byte.
			trailProof := append(append([]byte(nil), proofRaw...), 0x00)
			require.Error(t, v.Verify(pubWords, trailProof), "trailing byte must fail")

			// (d) Truncated proof.
			require.Error(t, v.Verify(pubWords, proofRaw[:len(proofRaw)/2]), "truncated proof must fail")

			// (e) Cross-relation tag mismatch (different security_bits).
			altV, err := Setup(v.Inner.CS, nil, v.LogInvRate, 96)
			require.NoError(t, err)
			require.Error(t, altV.Verify(pubWords, proofRaw), "cross-relation replay must fail")
		})
	}
}

func BenchmarkVerifyFull2x2(b *testing.B) {
	vkRaw, err := os.ReadFile("../testdata/full_2x2_vk.bin")
	require.NoError(b, err)
	proofRaw, err := os.ReadFile("../testdata/full_2x2_proof.bin")
	require.NoError(b, err)
	pubRaw, err := os.ReadFile("../testdata/full_2x2_pub.bin")
	require.NoError(b, err)
	pubWords := make([]uint64, len(pubRaw)/8)
	for i := range pubWords {
		pubWords[i] = binary.LittleEndian.Uint64(pubRaw[8*i : 8*(i+1)])
	}
	v, err := UnmarshalV2(vkRaw)
	require.NoError(b, err)
	require.NoError(b, v.Verify(pubWords, proofRaw))

	b.ResetTimer()
	for range b.N {
		if err := v.Verify(pubWords, proofRaw); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzZKVerifierVerifyNoPanic(f *testing.F) {
	vkRaw, err := os.ReadFile("../testdata/compact_2x2_vk.bin")
	if err != nil {
		return
	}
	v, err := UnmarshalV2(vkRaw)
	if err != nil {
		return
	}
	pub := make([]uint64, v.Inner.CS.NInOut)
	f.Add([]byte{})
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, proof []byte) {
		_ = v.Verify(pub, proof)
	})
}
