/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package pp_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
)

func TestPublicParams_Validate_PQIdemixKeys(t *testing.T) {
	tests := []struct {
		name    string
		keys    []*pp.PQIdemixIssuerPublicKey
		wantErr bool
	}{
		{"none is invalid", nil, true},
		{"valid", []*pp.PQIdemixIssuerPublicKey{{PublicKey: []byte{1}}}, false},
		{"nil entry", []*pp.PQIdemixIssuerPublicKey{nil}, true},
		{"empty key", []*pp.PQIdemixIssuerPublicKey{{PublicKey: nil}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := defaultValidPP()
			p.PQIdemixIssuerPublicKeys = tt.keys
			if tt.wantErr {
				require.Error(t, p.Validate())
			} else {
				require.NoError(t, p.Validate())
			}
		})
	}
}

func TestPublicParams_PQIdemixKeys_RoundTrip(t *testing.T) {
	p := defaultValidPP()
	p.PQIdemixIssuerPublicKeys = []*pp.PQIdemixIssuerPublicKey{{PublicKey: []byte("k1")}, {PublicKey: []byte("k2")}}

	raw, err := p.Serialize()
	require.NoError(t, err)
	got, err := pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, p.PQIdemixIssuerPublicKeys, got.PQIdemixIssuerPublicKeys)
}

func TestPublicParams_PQIdemixKeys_DefaultRoundTrip(t *testing.T) {
	p := defaultValidPP()
	raw, err := p.Serialize()
	require.NoError(t, err)
	got, err := pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, p.PQIdemixIssuerPublicKeys, got.PQIdemixIssuerPublicKeys)
}
