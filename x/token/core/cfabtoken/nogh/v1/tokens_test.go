/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1_test

import (
	"testing"

	cfab "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	"github.com/LFDT-Panurus/panurus/token/services/tokens"
	"github.com/LFDT-Panurus/panurus/token/services/tokens/core/comm"
	"github.com/LFDT-Panurus/panurus/token/services/tokens/core/fabtoken"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokensService(t *testing.T) {
	f := newFixture(t)
	alice := f.newParty("alice")
	a, md := f.issue("USD", []uint64{7}, alice.owner)
	out := a.Outputs[0]
	ledger, err := out.Serialize()
	require.NoError(t, err)
	opRaw := md.Outputs[0].OutputMetadata

	s, err := cfab.NewTokensService(f.pp, f.des)
	require.NoError(t, err)

	t.Run("deobfuscate", func(t *testing.T) {
		tok, issuer, recipients, format, err := s.Deobfuscate(t.Context(), ledger, opRaw)
		require.NoError(t, err)
		assert.Equal(t, token.Type("USD"), tok.Type)
		assert.Equal(t, alice.owner, tok.Owner)
		q, err := token.ToQuantity(tok.Quantity, testPrecision)
		require.NoError(t, err)
		assert.Equal(t, uint64(7), q.ToBigInt().Uint64())
		assert.Equal(t, f.issuer, issuer)
		assert.Len(t, recipients, 1)
		assert.Equal(t, s.SupportedTokenFormats()[0], format)
	})

	t.Run("typed with the hash-commitment type", func(t *testing.T) {
		tt, err := hashcomm.UnmarshalTypedToken(ledger)
		require.NoError(t, err)
		assert.Equal(t, hashcomm.Type, tt.Type)
		tm, err := hashcomm.UnmarshalTypedMetadata(opRaw)
		require.NoError(t, err)
		assert.Equal(t, hashcomm.Type, tm.Type)
		assert.Len(t, out.Data, hashcomm.DigestSize)
	})

	t.Run("other token types", func(t *testing.T) {
		// a ledger token or an opening of another representation (comm or fabtoken) is not accepted
		tt, err := hashcomm.UnmarshalTypedToken(ledger)
		require.NoError(t, err)
		tm, err := hashcomm.UnmarshalTypedMetadata(opRaw)
		require.NoError(t, err)
		for name, typ := range map[string]int32{"comm": comm.Type, "fabtoken": fabtoken.Type} {
			otherLedger, err := tokens.WrapWithType(typ, tt.Token)
			require.NoError(t, err)
			otherMD, err := tokens.WrapMetadataWithType(typ, tm.Metadata)
			require.NoError(t, err)
			_, _, _, _, err = s.Deobfuscate(t.Context(), otherLedger.Bytes(), opRaw)
			require.Error(t, err, name)
			_, _, _, _, err = s.Deobfuscate(t.Context(), ledger, otherMD.Bytes())
			require.Error(t, err, name)
			_, err = s.Recipients(otherLedger.Bytes())
			require.Error(t, err, name)
		}
	})

	t.Run("failures", func(t *testing.T) {
		other := out.Op.Clone()
		other.Value++
		otherBF := out.Op.Clone()
		otherBF.BF = f.rand()
		otherType := out.Op.Clone()
		otherType.Type = "EUR"
		for name, raw := range map[string][]byte{
			"wrong value": opBytes(t, other),
			"wrong bf":    opBytes(t, otherBF),
			"wrong type":  opBytes(t, otherType),
			"garbage":     []byte("junk"),
			"empty":       nil,
		} {
			_, _, _, _, err := s.Deobfuscate(t.Context(), ledger, raw)
			require.Error(t, err, name)
		}
		_, _, _, _, err := s.Deobfuscate(t.Context(), []byte("junk"), opRaw)
		require.Error(t, err)
	})

	t.Run("recipients", func(t *testing.T) {
		r, err := s.Recipients(ledger)
		require.NoError(t, err)
		assert.Equal(t, alice.owner, []byte(r[0]))

		redeem := &ctoken.Token{Data: out.Data}
		raw, err := redeem.Serialize()
		require.NoError(t, err)
		r, err = s.Recipients(raw)
		require.NoError(t, err)
		assert.Empty(t, r)

		_, err = s.Recipients([]byte("junk"))
		require.Error(t, err)
	})

	t.Run("formats", func(t *testing.T) {
		// testPrecision is 32: native hashcomm + fabtoken 16-bit + fabtoken 32-bit
		assert.Len(t, s.SupportedTokenFormats(), 3)
		pp64, err := setup.Setup(64)
		require.NoError(t, err)
		f1, err := cfab.SupportedTokenFormat(f.pp)
		require.NoError(t, err)
		f2, err := cfab.SupportedTokenFormat(f.pp)
		require.NoError(t, err)
		f3, err := cfab.SupportedTokenFormat(pp64)
		require.NoError(t, err)
		assert.Equal(t, f1, f2)
		assert.NotEqual(t, f1, f3)
	})

	_, err = cfab.NewTokensService(nil, f.des)
	require.Error(t, err)

	u, err := cfab.NewTokensUpgradeService(nil, f.des, nil, s.SupportedTokenFormats(), nil)
	require.NoError(t, err)
	ch, err := u.NewUpgradeChallenge()
	require.NoError(t, err)
	assert.Len(t, ch, 32)
}
