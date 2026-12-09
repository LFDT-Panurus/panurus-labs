/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package setup

import (
	"testing"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/driver"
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
			assert.Len(t, pp.TokenGenerators(), NumTokenGens)
			assert.Len(t, pp.EIDGenerators(), NumEIDGens)
			assert.Equal(t, math.Curves[math.BN254], pp.Curve())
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

func TestGeneratorsDeterministicAndDistinct(t *testing.T) {
	a, err := Setup(32)
	require.NoError(t, err)
	b, err := Setup(8)
	require.NoError(t, err)
	all := append(append([]*math.G1{}, a.TokenGens...), a.EIDGens...)
	for i := range a.TokenGens {
		assert.True(t, a.TokenGens[i].Equals(b.TokenGens[i]))
	}
	for i := range a.EIDGens {
		assert.True(t, a.EIDGens[i].Equals(b.EIDGens[i]))
	}
	for i := range all {
		assert.False(t, all[i].IsInfinity())
		for j := i + 1; j < len(all); j++ {
			assert.False(t, all[i].Equals(all[j]))
		}
	}
}

func TestIssuersAuditors(t *testing.T) {
	pp, err := Setup(16)
	require.NoError(t, err)
	assert.Empty(t, pp.Auditors())
	require.Error(t, pp.SetAuditors(nil))
	pp.AddAuditor(driver.Identity("a"))
	assert.Equal(t, []driver.Identity{driver.Identity("a")}, pp.Auditors())
	assert.Equal(t, driver.Identity("a"), pp.AuditorIdentity())
	require.NoError(t, pp.SetAuditors([]driver.Identity{driver.Identity("b"), driver.Identity("c")}))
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

func TestValidateRejects(t *testing.T) {
	c := math.Curves[DefaultCurve]
	tests := []struct {
		name   string
		mutate func(p *PublicParams)
	}{
		{"precision zero", func(p *PublicParams) { p.QuantityPrecision = 0 }},
		{"precision too big", func(p *PublicParams) { p.QuantityPrecision = 65 }},
		{"max token too big", func(p *PublicParams) { p.MaxToken = 1 << 40 }},
		{"max token zero", func(p *PublicParams) { p.MaxToken = 0 }},
		{"wrong curve", func(p *PublicParams) { p.CurveID = math.BLS12_381 }},
		{"altered token gen", func(p *PublicParams) { p.TokenGens[1] = c.GenG1.Copy() }},
		{"altered eid gen", func(p *PublicParams) { p.EIDGens[0] = p.EIDGens[1] }},
		{"swapped token gens", func(p *PublicParams) { p.TokenGens[0], p.TokenGens[1] = p.TokenGens[1], p.TokenGens[0] }},
		{"missing token gen", func(p *PublicParams) { p.TokenGens = p.TokenGens[:2] }},
		{"nil eid gen", func(p *PublicParams) { p.EIDGens[1] = nil }},
		{"extra eid gen", func(p *PublicParams) { p.EIDGens = append(p.EIDGens, c.GenG1.Copy()) }},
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

func TestDeserializedAlteredGeneratorRejected(t *testing.T) {
	p, err := Setup(16)
	require.NoError(t, err)
	p.TokenGens[2] = math.Curves[DefaultCurve].GenG1.Copy()
	raw, err := p.Serialize()
	require.NoError(t, err)
	got, err := NewPublicParamsFromBytes(raw, DriverName, ProtocolV1)
	require.NoError(t, err)
	require.Error(t, got.Validate())
}

func FuzzPublicParams(f *testing.F) {
	pp, err := Setup(32)
	require.NoError(f, err)
	pp.AddIssuer(driver.Identity("issuer"))
	raw, err := pp.Serialize()
	require.NoError(f, err)
	f.Add(raw)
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
