/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package setup

import (
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/core"
	encoding "github.com/LFDT-Panurus/panurus/token/core/common/encoding/pp"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1/pp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewWith(t *testing.T) {
	tests := []struct {
		name      string
		precision uint64
		wantErr   string
		wantMax   uint64
	}{
		{"zero", 0, "greater than 0", 0},
		{"too big", 65, "smaller or equal than 64", 0},
		{"16", 16, "", 65535},
		{"64", 64, "", ^uint64(0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pp, err := NewWith(DriverName, ProtocolV1, tt.precision)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)

				return
			}
			require.NoError(t, err)
			require.NoError(t, pp.Validate())
			assert.Equal(t, tt.wantMax, pp.MaxTokenValue())
			assert.Equal(t, tt.precision, pp.Precision())
		})
	}
}

func TestProperties(t *testing.T) {
	pp, err := Setup(DefaultPrecision)
	require.NoError(t, err)
	assert.Equal(t, DriverName, pp.TokenDriverName())
	assert.Equal(t, ProtocolV1, pp.TokenDriverVersion())
	assert.True(t, pp.TokenDataHiding())
	assert.False(t, pp.GraphHiding())
	assert.Empty(t, pp.CertificationDriver())
	assert.NotEmpty(t, pp.String())
	assert.NotNil(t, pp.Extras())

	v, err := WithVersion(8, 2)
	require.NoError(t, err)
	assert.Equal(t, driver.TokenDriverVersion(2), v.TokenDriverVersion())
}

func TestIssuersAuditors(t *testing.T) {
	pp, err := Setup(16)
	require.NoError(t, err)
	assert.Empty(t, pp.Auditors())
	require.Error(t, pp.SetAuditors(nil))
	pp.AddAuditor(driver.Identity("a"))
	assert.Equal(t, []driver.Identity{driver.Identity("a")}, pp.Auditors())
	assert.Equal(t, driver.Identity("a"), pp.AuditorIdentity())
	require.Error(t, pp.SetAuditors([]driver.Identity{driver.Identity("b"), driver.Identity("c")}))
	require.NoError(t, pp.SetAuditors([]driver.Identity{driver.Identity("b")}))
	assert.Equal(t, []driver.Identity{driver.Identity("b")}, pp.Auditors())
	pp.AddIssuer(driver.Identity("i1"))
	pp.AddIssuer(driver.Identity("i2"))
	assert.Len(t, pp.Issuers(), 2)
	pp.SetIssuers([]driver.Identity{driver.Identity("i3")})
	assert.Equal(t, []driver.Identity{driver.Identity("i3")}, pp.Issuers())
}

func TestSerializeRoundTrip(t *testing.T) {
	pp, err := Setup(32)
	require.NoError(t, err)
	pp.AddIssuer(driver.Identity("issuer"))
	pp.AddAuditor(driver.Identity("auditor"))
	pp.ExtraData["k"] = []byte("v")

	raw, err := pp.Serialize()
	require.NoError(t, err)

	got, err := NewPublicParamsFromBytes(raw, DriverName, ProtocolV1)
	require.NoError(t, err)
	require.NoError(t, got.Validate())
	assert.Equal(t, pp.Precision(), got.Precision())
	assert.Equal(t, pp.MaxToken, got.MaxToken)
	assert.Equal(t, pp.Issuers(), got.Issuers())
	assert.Equal(t, pp.Auditors(), got.Auditors())
	assert.Equal(t, pp.Extras(), got.Extras())
	raw2, err := got.Serialize()
	require.NoError(t, err)
	assert.Equal(t, raw, raw2)
}

func TestDeserializeErrors(t *testing.T) {
	pp, err := Setup(32)
	require.NoError(t, err)
	raw, err := pp.Serialize()
	require.NoError(t, err)

	tests := []struct {
		name string
		raw  []byte
		ver  driver.TokenDriverVersion
	}{
		{"nil", nil, ProtocolV1},
		{"garbage", []byte("garbage"), ProtocolV1},
		{"truncated", raw[:len(raw)/2], ProtocolV1},
		{"wrong version", raw, 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewPublicParamsFromBytes(tt.raw, DriverName, tt.ver)
			require.Error(t, err)
		})
	}
}

func TestDeserializeRejectsInnerMismatch(t *testing.T) {
	params, err := Setup(32)
	require.NoError(t, err)
	for name, mutate := range map[string]func(*PublicParams){
		"version": func(p *PublicParams) { p.DriverVersion = 2 },
		"name":    func(p *PublicParams) { p.DriverName = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			inner := *params
			mutate(&inner)
			rawInner, err := inner.Bytes()
			require.NoError(t, err)
			// identifier says cfabtoken.v1, the inner JSON says otherwise
			raw, err := encoding.Marshal(&pp.PublicParameters{
				Identifier: string(core.DriverIdentifier(DriverName, ProtocolV1)),
				Raw:        rawInner,
			})
			require.NoError(t, err)
			_, err = NewPublicParamsFromBytes(raw, DriverName, ProtocolV1)
			require.ErrorContains(t, err, "does not match")
		})
	}
}

func TestValidateRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(p *PublicParams)
	}{
		{"precision zero", func(p *PublicParams) { p.QuantityPrecision = 0 }},
		{"precision too big", func(p *PublicParams) { p.QuantityPrecision = 65 }},
		{"max token too big", func(p *PublicParams) { p.MaxToken = 1 << 40 }},
		{"max token zero", func(p *PublicParams) { p.MaxToken = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Setup(16)
			require.NoError(t, err)
			tt.mutate(p)
			require.Error(t, p.Validate())
		})
	}
}

func TestValidatePrecisionMessage(t *testing.T) {
	p, err := Setup(16)
	require.NoError(t, err)
	p.QuantityPrecision = 65
	err = p.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at most 64")
}

// Public parameters with a curve, generators or any unknown field must not load.
func TestDeserializeRejectsUnknownFields(t *testing.T) {
	pp, err := Setup(16)
	require.NoError(t, err)
	good, err := pp.Bytes()
	require.NoError(t, err)

	for _, tc := range []struct{ name, field string }{
		{"curve", `"curve":1`},
		{"token generators", `"token_gens":[]`},
		{"eid generators", `"eid_gens":[]`},
		{"unknown", `"x":1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := append([]byte(`{`+tc.field+`,`), good[1:]...)
			require.Error(t, (&PublicParams{}).FromBytes(raw))
		})
	}
	t.Run("trailing", func(t *testing.T) {
		require.Error(t, (&PublicParams{}).FromBytes(append(append([]byte{}, good...), []byte(` {}`)...)))
		require.Error(t, (&PublicParams{}).FromBytes(append(append([]byte{}, good...), '}')))
		require.Error(t, (&PublicParams{}).FromBytes(append(append([]byte{}, good...), ']')))
	})
	require.NoError(t, (&PublicParams{}).FromBytes(good))
}

func FuzzPublicParams(f *testing.F) {
	pp, err := Setup(32)
	require.NoError(f, err)
	pp.AddIssuer(driver.Identity("issuer"))
	raw, err := pp.Serialize()
	require.NoError(f, err)
	dlogPP, err := dlogsetup.Setup(32, []byte("dummy-idemix-pk"), mathlib.BN254)
	require.NoError(f, err)
	dlogRaw, err := dlogPP.Serialize()
	require.NoError(f, err)
	ppWithLegacy := *pp
	ppWithLegacy.LegacyDLogPublicParams = dlogRaw
	rawWithLegacy, err := ppWithLegacy.Serialize()
	require.NoError(f, err)
	f.Add(raw)
	f.Add(rawWithLegacy)
	f.Add([]byte{})
	f.Add(raw[:len(raw)/2])
	f.Add(raw[:len(raw)-1])
	f.Add([]byte("{}"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		p := &PublicParams{DriverName: DriverName, DriverVersion: ProtocolV1}
		if err := p.Deserialize(data); err != nil {
			return
		}
		_ = p.Validate()
		_ = p.String()
	})
}

func FuzzPublicParamsFromBytes(f *testing.F) {
	pp, err := Setup(32)
	require.NoError(f, err)
	raw, err := pp.Bytes()
	require.NoError(f, err)
	dlogPP, err := dlogsetup.Setup(32, []byte("dummy-idemix-pk"), mathlib.BN254)
	require.NoError(f, err)
	dlogRaw, err := dlogPP.Serialize()
	require.NoError(f, err)
	ppWithLegacy := *pp
	ppWithLegacy.LegacyDLogPublicParams = dlogRaw
	rawWithLegacy, err := ppWithLegacy.Bytes()
	require.NoError(f, err)
	f.Add(raw)
	f.Add(rawWithLegacy)
	f.Add(append(append([]byte(nil), raw...), '}'))
	f.Add([]byte("{}"))
	f.Add([]byte{})

	f.Fuzz(func(_ *testing.T, data []byte) {
		p := &PublicParams{}
		if err := p.FromBytes(data); err != nil {
			return
		}
		_ = p.Validate()
		_ = p.String()
	})
}
