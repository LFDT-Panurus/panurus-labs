/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package token_test

import (
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	fabactions "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1/actions"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	dlogtoken "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeFabtokenBytes(tb testing.TB, owner []byte, typ token.Type, qty string) []byte {
	tb.Helper()
	out := &fabactions.Output{Owner: owner, Type: typ, Quantity: qty}
	raw, err := out.Serialize()
	require.NoError(tb, err)

	return raw
}

func makeDLogBytes(tb testing.TB, pp *dlogsetup.PublicParams, owner []byte, typ token.Type, val uint64) ([]byte, []byte) {
	tb.Helper()
	curve := mathlib.Curves[pp.Curve]
	toks, metas, err := dlogtoken.GetTokensWithWitness([]uint64{val}, typ, pp.PedersenGenerators, curve, pp.HashID)
	require.NoError(tb, err)
	dt := &dlogtoken.Token{Owner: owner, Data: toks[0]}
	rawTok, err := dt.Serialize()
	require.NoError(tb, err)
	rawMeta, err := metas[0].Serialize()
	require.NoError(tb, err)

	return rawTok, rawMeta
}

func TestParseFabtokenOutput(t *testing.T) {
	x509Owner, err := identity.WrapWithType(driver.X509IdentityType, []byte("cert"))
	require.NoError(t, err)
	htlcOwner, err := identity.WrapWithType(htlc.ScriptType, []byte(`{}`))
	require.NoError(t, err)

	raw := makeFabtokenBytes(t, x509Owner, "USD", "0x2a")
	assert.True(t, ctoken.IsFabtokenOutput(raw))
	assert.False(t, ctoken.IsDLogOutput(raw))

	parsed, err := ctoken.ParseFabtokenOutput(raw, 64)
	require.NoError(t, err)
	assert.Equal(t, x509Owner, parsed.Owner)
	assert.Equal(t, token.Type("USD"), parsed.Type)
	assert.Equal(t, uint64(42), parsed.Value)

	up, err := ctoken.ParseUpgradeFabtokenInput(raw, 64)
	require.NoError(t, err)
	assert.Equal(t, parsed, up)

	// script owner is accepted by ParseFabtokenOutput (in-place) but rejected by ParseUpgradeFabtokenInput
	rawHTLC := makeFabtokenBytes(t, htlcOwner, "USD", "0x5")
	_, err = ctoken.ParseFabtokenOutput(rawHTLC, 64)
	require.NoError(t, err)
	_, err = ctoken.ParseUpgradeFabtokenInput(rawHTLC, 64)
	require.ErrorIs(t, err, ctoken.ErrInvalidLegacyInput)

	// error cases
	for name, bad := range map[string][]byte{
		"empty":         nil,
		"garbage":       []byte("junk"),
		"empty owner":   makeFabtokenBytes(t, nil, "USD", "0x1"),
		"empty type":    makeFabtokenBytes(t, x509Owner, "", "0x1"),
		"zero quantity": makeFabtokenBytes(t, x509Owner, "USD", "0x0"),
		"bad quantity":  makeFabtokenBytes(t, x509Owner, "USD", "not-a-num"),
	} {
		_, err := ctoken.ParseFabtokenOutput(bad, 64)
		require.Error(t, err, name)
	}
}

func TestOpenDLogOutput(t *testing.T) {
	x509Owner, err := identity.WrapWithType(driver.X509IdentityType, []byte("cert"))
	require.NoError(t, err)
	htlcOwner, err := identity.WrapWithType(htlc.ScriptType, []byte(`{}`))
	require.NoError(t, err)

	for _, curve := range []mathlib.CurveID{mathlib.BN254, mathlib.BLS12_381_BBS_GURVY} {
		t.Run(mathlib.CurveIDToString(curve), func(t *testing.T) {
			dlogPP, err := dlogsetup.Setup(32, []byte("dummy-idemix-pk"), curve)
			require.NoError(t, err)

			rawTok, rawMeta := makeDLogBytes(t, dlogPP, x509Owner, "EUR", 100)
			assert.True(t, ctoken.IsDLogOutput(rawTok))
			assert.False(t, ctoken.IsFabtokenOutput(rawTok))

			opened, err := ctoken.OpenDLogOutput(rawTok, rawMeta, dlogPP, 200)
			require.NoError(t, err)
			assert.Equal(t, x509Owner, opened.Owner)
			assert.Equal(t, token.Type("EUR"), opened.Type)
			assert.Equal(t, uint64(100), opened.Value)

			// exceeds maxValue
			_, err = ctoken.OpenDLogOutput(rawTok, rawMeta, dlogPP, 50)
			require.ErrorIs(t, err, ctoken.ErrInvalidLegacyInput)

			// upgrade accepts plain owner without maxValue cap
			up, err := ctoken.OpenUpgradeDLogOutput(rawTok, rawMeta, dlogPP)
			require.NoError(t, err)
			assert.Equal(t, opened, up)

			// script owner rejected for upgrade
			rawHTLC, rawHTLCMeta := makeDLogBytes(t, dlogPP, htlcOwner, "EUR", 10)
			_, err = ctoken.OpenDLogOutput(rawHTLC, rawHTLCMeta, dlogPP, 100)
			require.NoError(t, err)
			_, err = ctoken.OpenUpgradeDLogOutput(rawHTLC, rawHTLCMeta, dlogPP)
			require.ErrorIs(t, err, ctoken.ErrInvalidLegacyInput)

			// nil legacyPP fails closed
			_, err = ctoken.OpenDLogOutput(rawTok, rawMeta, nil, 200)
			require.ErrorIs(t, err, ctoken.ErrInvalidLegacyInput)

			// mismatched metadata fails
			_, otherMeta := makeDLogBytes(t, dlogPP, x509Owner, "EUR", 101)
			_, err = ctoken.OpenDLogOutput(rawTok, otherMeta, dlogPP, 200)
			require.Error(t, err)
		})
	}
}

func TestInPlaceFormatsAndResolver(t *testing.T) {
	pp32, err := setup.Setup(32)
	require.NoError(t, err)
	assert.Equal(t, []uint64{16, 32}, ctoken.InPlaceFabtokenPrecisions(pp32))

	pp64, err := setup.Setup(64)
	require.NoError(t, err)
	assert.Equal(t, []uint64{16, 32, 64}, ctoken.InPlaceFabtokenPrecisions(pp64))

	// reduced MaxToken prevents 32-bit in-place
	ppCapped, err := setup.Setup(32)
	require.NoError(t, err)
	ppCapped.MaxToken = 70000
	assert.Equal(t, []uint64{16}, ctoken.InPlaceFabtokenPrecisions(ppCapped))

	dlogPP64, err := dlogsetup.Setup(64, []byte("dummy-idemix-pk"), mathlib.BN254)
	require.NoError(t, err)
	dlogRaw, err := dlogPP64.Serialize()
	require.NoError(t, err)
	pp32.LegacyDLogPublicParams = dlogRaw
	legacy, err := pp32.LegacyDLog()
	require.NoError(t, err)

	inPlace, err := ctoken.InPlaceDLogFormats(pp32, legacy.PP)
	require.NoError(t, err)
	assert.Len(t, inPlace, 2) // 16 and 32; 64 is upgrade-only

	resolver, err := ctoken.NewLegacyDLogResolver(legacy)
	require.NoError(t, err)
	assert.Len(t, resolver.Formats(), 3) // 16, 32, 64

	f64, err := dlogtoken.SupportedTokenFormat(legacy.PP, 64)
	require.NoError(t, err)
	gotPP, gotHash, err := resolver.ByFormat(t.Context(), f64)
	require.NoError(t, err)
	assert.Equal(t, legacy.PP, gotPP)
	assert.Equal(t, legacy.Hash, gotHash)

	gotPP2, err := resolver.ByHashAndFormat(t.Context(), legacy.Hash, f64)
	require.NoError(t, err)
	assert.Equal(t, legacy.PP, gotPP2)

	_, err = resolver.ByHashAndFormat(t.Context(), []byte("wrong-hash"), f64)
	require.Error(t, err)
	_, _, err = resolver.ByFormat(t.Context(), "unknown-format")
	require.Error(t, err)
}

func FuzzParseFabtokenOutput(f *testing.F) {
	x509Owner, err := identity.WrapWithType(driver.X509IdentityType, []byte("cert"))
	require.NoError(f, err)
	raw := makeFabtokenBytes(f, x509Owner, "USD", "0x2a")
	f.Add(raw)
	f.Add([]byte{})
	f.Add(raw[:len(raw)/2])
	f.Add([]byte("junk"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ctoken.ParseFabtokenOutput(data, 64)
		_, _ = ctoken.ParseUpgradeFabtokenInput(data, 64)
	})
}

func FuzzOpenDLogOutput(f *testing.F) {
	dlogPP, err := dlogsetup.Setup(32, []byte("dummy-idemix-pk"), mathlib.BN254)
	require.NoError(f, err)
	x509Owner, err := identity.WrapWithType(driver.X509IdentityType, []byte("cert"))
	require.NoError(f, err)
	rawTok, rawMeta := makeDLogBytes(f, dlogPP, x509Owner, "USD", 7)
	f.Add(rawTok, rawMeta)
	f.Add([]byte{}, []byte{})
	f.Add(rawTok[:len(rawTok)/2], rawMeta)
	f.Add(rawTok, rawMeta[:len(rawMeta)/2])

	f.Fuzz(func(_ *testing.T, tokRaw, metaRaw []byte) {
		_, _ = ctoken.OpenDLogOutput(tokRaw, metaRaw, dlogPP, 1000)
		_, _ = ctoken.OpenUpgradeDLogOutput(tokRaw, metaRaw, dlogPP)
	})
}
