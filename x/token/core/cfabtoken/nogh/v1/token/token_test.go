/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package token_test

import (
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToClear(t *testing.T) {
	op, err := token.NewOpening("USD", 42)
	require.NoError(t, err)
	c, err := token.Commit(op)
	require.NoError(t, err)
	tok := &token.Token{Owner: []byte("owner"), Data: c}

	clear, err := token.ToClear(tok, op, 64)
	require.NoError(t, err)
	assert.Equal(t, "USD", string(clear.Type))
	assert.Equal(t, "0x2a", clear.Quantity)
	assert.Equal(t, []byte("owner"), clear.Owner)
}

func TestToClearRejects(t *testing.T) {
	op, err := token.NewOpening("USD", 42)
	require.NoError(t, err)
	c, err := token.Commit(op)
	require.NoError(t, err)
	tok := &token.Token{Owner: []byte("owner"), Data: c}

	other := op.Clone()
	other.Value = 43
	tests := map[string]struct {
		tok       *token.Token
		op        *token.Opening
		precision uint64
	}{
		"wrong value":    {tok, other, 64},
		"nil opening":    {tok, nil, 64},
		"nil token":      {nil, op, 64},
		"short data":     {&token.Token{Data: c[:31]}, op, 64},
		"value too wide": {tok, op, 4},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := token.ToClear(tc.tok, tc.op, tc.precision)
			require.Error(t, err)
		})
	}
}

func TestVerify(t *testing.T) {
	op, err := token.NewOpening("USD", 1)
	require.NoError(t, err)
	c, err := token.Commit(op)
	require.NoError(t, err)
	require.NoError(t, token.Verify(c, op))

	op.BF[0] ^= 1
	require.Error(t, token.Verify(c, op))
}
