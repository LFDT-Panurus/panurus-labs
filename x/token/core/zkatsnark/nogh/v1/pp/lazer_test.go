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

func TestPublicParams_Validate_LazerKeys(t *testing.T) {
	tests := []struct {
		name    string
		keys    []*pp.LazerIssuerPublicKey
		wantErr bool
	}{
		{"none is valid", nil, false},
		{"valid", []*pp.LazerIssuerPublicKey{{PublicKey: []byte{1}}}, false},
		{"nil entry", []*pp.LazerIssuerPublicKey{nil}, true},
		{"empty key", []*pp.LazerIssuerPublicKey{{PublicKey: nil}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := defaultValidPP()
			p.LazerIssuerPublicKeys = tt.keys
			if tt.wantErr {
				require.Error(t, p.Validate())
			} else {
				require.NoError(t, p.Validate())
			}
		})
	}
}

func TestPublicParams_LazerKeys_RoundTrip(t *testing.T) {
	p := defaultValidPP()
	p.LazerIssuerPublicKeys = []*pp.LazerIssuerPublicKey{{PublicKey: []byte("k1")}, {PublicKey: []byte("k2")}}

	raw, err := p.Serialize()
	require.NoError(t, err)
	got, err := pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Equal(t, p.LazerIssuerPublicKeys, got.LazerIssuerPublicKeys)
}

func TestPublicParams_LazerKeys_AbsentRoundTrip(t *testing.T) {
	raw, err := defaultValidPP().Serialize()
	require.NoError(t, err)
	got, err := pp.DeserializePublicParams(raw)
	require.NoError(t, err)
	require.Empty(t, got.LazerIssuerPublicKeys)
}
