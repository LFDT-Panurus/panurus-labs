// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package ntt

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nttKATFile struct {
	LogD  int      `json:"log_d"`
	Input []string `json:"input"`
	Fwd00 []string `json:"fwd_0_0"`
	Fwd10 []string `json:"fwd_1_0"`
}

func decodeHexVec(t *testing.T, xs []string) []field.B128 {
	t.Helper()
	out := make([]field.B128, len(xs))
	for i, s := range xs {
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		v, err := field.UnmarshalBytes(b)
		require.NoError(t, err)
		out[i] = v
	}

	return out
}

func TestNTTRustKATs(t *testing.T) {
	raw, err := os.ReadFile("../testdata/ntt_kats.json")
	require.NoError(t, err)

	var kats nttKATFile
	require.NoError(t, json.Unmarshal(raw, &kats))

	dom, err := NewDomain(kats.LogD)
	require.NoError(t, err)
	assert.Equal(t, field.One, dom.Basis[0])

	in := decodeHexVec(t, kats.Input)
	want00 := decodeHexVec(t, kats.Fwd00)
	want10 := decodeHexVec(t, kats.Fwd10)

	buf00 := append([]field.B128(nil), in...)
	require.NoError(t, dom.ForwardTransform(buf00, 0, 0))
	assert.Equal(t, want00, buf00)

	buf10 := append([]field.B128(nil), in...)
	require.NoError(t, dom.ForwardTransform(buf10, 1, 0))
	assert.Equal(t, want10, buf10)

	require.NoError(t, dom.InverseTransform(buf00, 0, 0))
	assert.Equal(t, in, buf00)

	// Verify ReconstructInfosetCodeword reproduces an RS codeword bit-for-bit.
	logInvRate := 3
	fullDom, err := NewDomain(kats.LogD + logInvRate)
	require.NoError(t, err)
	cw := make([]field.B128, len(in)<<logInvRate)
	copy(cw, in)
	require.NoError(t, fullDom.ForwardTransform(cw, 0, 0))

	reconstructed, err := ReconstructInfosetCodeword(cw[:len(in)], logInvRate)
	require.NoError(t, err)
	assert.Equal(t, cw, reconstructed)
}
