// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package fri

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type friKATFile struct {
	Queries []struct {
		SecurityBits int `json:"security_bits"`
		LogInvRate   int `json:"log_inv_rate"`
		NTestQueries int `json:"n_test_queries"`
	} `json:"queries"`
}

func TestCalculateNTestQueriesRustKATs(t *testing.T) {
	raw, err := os.ReadFile("../testdata/fri_kats.json")
	require.NoError(t, err)

	var kats friKATFile
	require.NoError(t, json.Unmarshal(raw, &kats))
	require.NotEmpty(t, kats.Queries)

	for _, tc := range kats.Queries {
		got, err := CalculateNTestQueries(tc.SecurityBits, tc.LogInvRate)
		require.NoError(t, err)
		assert.Equal(t, tc.NTestQueries, got, "sec=%d rate=%d", tc.SecurityBits, tc.LogInvRate)
	}
}
