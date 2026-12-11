/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package setup

import (
	"crypto/sha256"
	"testing"

	mathlib "github.com/IBM/mathlib"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLegacyDLog(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		p, err := Setup(32)
		require.NoError(t, err)
		require.NoError(t, p.Validate())

		_, err = p.LegacyDLog()
		require.ErrorIs(t, err, ErrNoLegacyDLog)
	})

	for _, curve := range []mathlib.CurveID{mathlib.BN254, mathlib.BLS12_381_BBS_GURVY} {
		t.Run("roundtrip/"+mathlib.CurveIDToString(curve), func(t *testing.T) {
			dlogPP, err := dlogsetup.Setup(32, []byte("dummy-idemix-pk"), curve)
			require.NoError(t, err)
			dlogRaw, err := dlogPP.Serialize()
			require.NoError(t, err)

			p, err := Setup(64)
			require.NoError(t, err)
			p.LegacyDLogPublicParams = dlogRaw
			require.NoError(t, p.Validate())

			got, err := p.LegacyDLog()
			require.NoError(t, err)
			assert.Equal(t, curve, got.PP.Curve)
			assert.Equal(t, uint64(32), got.PP.BitLength())
			wantHash := sha256.Sum256(dlogRaw)
			assert.Equal(t, wantHash[:], []byte(got.Hash))

			// round-trip through Serialize/Deserialize
			raw, err := p.Serialize()
			require.NoError(t, err)
			p2, err := NewPublicParamsFromBytes(raw, DriverName, ProtocolV1)
			require.NoError(t, err)
			require.NoError(t, p2.Validate())
			assert.Equal(t, dlogRaw, p2.LegacyDLogPublicParams)
		})
	}

	t.Run("malformed rejected by Validate", func(t *testing.T) {
		p, err := Setup(64)
		require.NoError(t, err)
		p.LegacyDLogPublicParams = []byte("not-valid-dlog-pp")
		require.Error(t, p.Validate())
		_, err = p.LegacyDLog()
		require.Error(t, err)
	})
}
