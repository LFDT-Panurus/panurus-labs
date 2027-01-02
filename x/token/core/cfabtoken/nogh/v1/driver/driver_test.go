/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	cdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/driver"
	cid "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/core"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/identity/multisig"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto/x509test"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/platform/view"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type env struct {
	pp   *setup.PublicParams
	root *x509test.TestCertificate
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pp, err := setup.Setup(16)
	require.NoError(t, err)
	root := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("root"), nil)
	require.NoError(t, cdriver.SetOwnerCAs(pp, [][]byte{root.PEM}, nil))

	return &env{pp: pp, root: root}
}

func (e *env) owner(t *testing.T, eid string) (driver.Identity, *cid.Signer) {
	t.Helper()
	r, err := cid.NewRandomness()
	require.NoError(t, err)
	com, err := cid.Commit(eid, r)
	require.NoError(t, err)
	id, err := identity.WrapWithType(cid.IdentityType, com)
	require.NoError(t, err)
	cert := x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate(eid), e.root)
	s, err := cid.NewSigner(crypto.NewEcdsaSigner(cert.Key), cert.PEM, r)
	require.NoError(t, err)

	return id, s
}

func TestPublicParamsRoundTrip(t *testing.T) {
	e := newEnv(t)
	raw, err := e.pp.Serialize()
	require.NoError(t, err)

	pp, err := (&cdriver.PublicParamsDeserializer{}).DeserializePublicParams(raw, setup.DriverName, setup.ProtocolV1)
	require.NoError(t, err)
	require.NoError(t, pp.Validate())
	assert.Equal(t, e.pp.Precision(), pp.Precision())
	_, err = cdriver.OwnerCAsFromPP(pp)
	require.NoError(t, err)

	got, err := cdriver.PublicParametersDeserializer{}.PublicParametersFromBytes(raw)
	require.NoError(t, err)
	assert.Equal(t, setup.DriverName, got.TokenDriverName())

	_, err = cdriver.PublicParametersDeserializer{}.PublicParametersFromBytes([]byte("garbage"))
	require.Error(t, err)
	_, err = (&cdriver.PublicParamsDeserializer{}).DeserializePublicParams(raw, "other", setup.ProtocolV1)
	require.Error(t, err)
}

func TestPPMFactory(t *testing.T) {
	e := newEnv(t)
	f := cdriver.NewPPMFactory()
	assert.Equal(t, core.DriverIdentifier(setup.DriverName, setup.ProtocolV1), f.Name)

	ppm, err := f.Driver.NewPublicParametersManager(e.pp)
	require.NoError(t, err)
	assert.Equal(t, setup.DriverName, ppm.PublicParameters().TokenDriverName())

	_, err = f.Driver.NewPublicParametersManager(nil)
	require.Error(t, err)
}

func TestValidatorDriver(t *testing.T) {
	limits := utils.DefaultResourceLimits()
	vd := cdriver.NewValidatorDriver()
	assert.Equal(t, core.DriverIdentifier(setup.DriverName, setup.ProtocolV1), vd.Name)

	e := newEnv(t)
	v, err := vd.Driver.NewValidator(e.pp, limits)
	require.NoError(t, err)
	assert.NotNil(t, v)

	t.Run("invalid public parameters", func(t *testing.T) {
		bad := newEnv(t)
		bad.pp.MaxToken = 0
		_, err := vd.Driver.NewValidator(bad.pp, limits)
		require.Error(t, err)
	})
	t.Run("no owner CAs", func(t *testing.T) {
		pp, err := setup.Setup(16)
		require.NoError(t, err)
		_, err = vd.Driver.NewValidator(pp, limits)
		require.Error(t, err)
	})
	t.Run("nil", func(t *testing.T) {
		_, err := vd.Driver.NewValidator(nil, limits)
		require.Error(t, err)
	})
}

func TestOwnerCAs(t *testing.T) {
	e := newEnv(t)
	inter := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("inter"), e.root)
	require.NoError(t, cdriver.SetOwnerCAs(e.pp, [][]byte{e.root.PEM}, [][]byte{inter.PEM}))
	_, err := cdriver.OwnerCAsFromPP(e.pp)
	require.NoError(t, err)

	require.Error(t, cdriver.SetOwnerCAs(e.pp, nil, nil))
	require.Error(t, cdriver.SetOwnerCAs(e.pp, [][]byte{[]byte("junk")}, nil))
	require.Error(t, cdriver.SetOwnerCAs(nil, [][]byte{e.root.PEM}, nil))

	e.pp.ExtraData[cdriver.OwnerRootsKey] = append(append([]byte{}, e.root.PEM...), "trailing"...)
	_, err = cdriver.OwnerCAsFromPP(e.pp)
	require.Error(t, err)

	e.pp.ExtraData[cdriver.OwnerRootsKey] = append([]byte("leading\n"), e.root.PEM...)
	_, err = cdriver.OwnerCAsFromPP(e.pp)
	require.Error(t, err)
}

func TestDeserializerRegistry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	cas, err := cdriver.OwnerCAsFromPP(e.pp)
	require.NoError(t, err)
	des, err := cdriver.NewDeserializer(e.pp, cas)
	require.NoError(t, err)
	msg := []byte("message")

	alice, aliceSigner := e.owner(t, "alice")
	bob, _ := e.owner(t, "bob")
	aliceSig, err := aliceSigner.Sign(msg)
	require.NoError(t, err)

	t.Run("committed eid", func(t *testing.T) {
		v, err := des.GetOwnerVerifier(ctx, alice)
		require.NoError(t, err)
		require.NoError(t, v.Verify(msg, aliceSig))
		require.Error(t, v.Verify([]byte("other"), aliceSig))
	})

	t.Run("htlc wrapped", func(t *testing.T) {
		raw, err := json.Marshal(&htlc.Script{
			Sender:    view.Identity(alice),
			Recipient: view.Identity(bob),
			Deadline:  time.Now().Add(time.Hour),
			HashInfo:  htlc.HashInfo{Hash: []byte("hash"), HashFunc: 5, HashEncoding: 1},
		})
		require.NoError(t, err)
		script, err := identity.WrapWithType(htlc.ScriptType, raw)
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, script)
		require.NoError(t, err)
		assert.NotNil(t, v)
		rec, err := des.Recipients(script)
		require.NoError(t, err)
		assert.Equal(t, []driver.Identity{bob}, rec)
	})

	t.Run("htlc wrapping x509 is deserialized for legacy inputs", func(t *testing.T) {
		cert := x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate("carol"), e.root)
		x, err := identity.WrapWithType(x509.IdentityType, cert.PEM)
		require.NoError(t, err)
		raw, err := json.Marshal(&htlc.Script{Sender: view.Identity(x), Recipient: view.Identity(alice), Deadline: time.Now().Add(time.Hour)})
		require.NoError(t, err)
		script, err := identity.WrapWithType(htlc.ScriptType, raw)
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, script)
		require.NoError(t, err)
		assert.NotNil(t, v)
	})

	t.Run("x509 issuer and auditor", func(t *testing.T) {
		cert := x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate("issuer"), e.root)
		x, err := identity.WrapWithType(x509.IdentityType, cert.PEM)
		require.NoError(t, err)
		sig, err := crypto.NewEcdsaSigner(cert.Key).Sign(msg)
		require.NoError(t, err)
		for _, get := range []func(context.Context, driver.Identity) (driver.Verifier, error){des.GetIssuerVerifier, des.GetAuditorVerifier} {
			v, err := get(ctx, x)
			require.NoError(t, err)
			require.NoError(t, v.Verify(msg, sig))
		}
		// role separation: committed-EID is rejected as issuer/auditor
		_, err = des.GetIssuerVerifier(ctx, alice)
		require.Error(t, err)
		_, err = des.GetAuditorVerifier(ctx, alice)
		require.Error(t, err)
	})

	t.Run("unknown type", func(t *testing.T) {
		unknown, err := identity.WrapWithType(99, []byte("payload"))
		require.NoError(t, err)
		_, err = des.GetOwnerVerifier(ctx, unknown)
		require.Error(t, err)
		_, err = des.GetOwnerVerifier(ctx, driver.Identity("not typed"))
		require.Error(t, err)
		_, err = des.GetOwnerVerifier(ctx, nil)
		require.Error(t, err)
	})

	t.Run("untrusted owner root", func(t *testing.T) {
		other := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("other"), nil)
		cert := x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate("mallory"), other)
		r, err := cid.NewRandomness()
		require.NoError(t, err)
		com, err := cid.Commit("mallory", r)
		require.NoError(t, err)
		id, err := identity.WrapWithType(cid.IdentityType, com)
		require.NoError(t, err)
		s, err := cid.NewSigner(crypto.NewEcdsaSigner(cert.Key), cert.PEM, r)
		require.NoError(t, err)
		sig, err := s.Sign(msg)
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, id)
		require.NoError(t, err)
		require.Error(t, v.Verify(msg, sig))
	})

	t.Run("nil args", func(t *testing.T) {
		_, err := cdriver.NewDeserializer(nil, cas)
		require.Error(t, err)
		_, err = cdriver.NewDeserializer(e.pp, nil)
		require.Error(t, err)
	})
}

func TestEIDRHDeserializer(t *testing.T) {
	d := cdriver.NewEIDRHDeserializer()
	_, err := d.GetEnrollmentID(context.Background(), []byte("junk"), []byte("junk"))
	require.Error(t, err)

	// Legacy multisig audit info must derive the common enrollment ID through the parent multiplex.
	id1, err := identity.WrapWithType(x509.IdentityType, []byte("cert1"))
	require.NoError(t, err)
	id2, err := identity.WrapWithType(x509.IdentityType, []byte("cert2"))
	require.NoError(t, err)
	mi, err := multisig.WrapIdentities(id1, id2)
	require.NoError(t, err)
	ai1, err := (&x509.AuditInfo{EID: "alice", RH: []byte("rh1")}).Bytes()
	require.NoError(t, err)
	ai2, err := (&x509.AuditInfo{EID: "alice", RH: []byte("rh2")}).Bytes()
	require.NoError(t, err)
	mai, err := (&multisig.AuditInfo{
		IdentityAuditInfos: []multisig.IdentityAuditInfo{{AuditInfo: ai1}, {AuditInfo: ai2}},
	}).Bytes()
	require.NoError(t, err)
	eid, err := d.GetEnrollmentID(context.Background(), mi, mai)
	require.NoError(t, err)
	assert.Equal(t, "alice", eid)
}

type fakeReader struct {
	out, meta [][]byte
	err       error
}

func (f *fakeReader) GetTokenOutputsAndMeta(context.Context, []*token.ID) ([][]byte, [][]byte, []token.Format, error) {
	return f.out, f.meta, nil, f.err
}

func TestVaultTokenLoader(t *testing.T) {
	ids := []*token.ID{{TxId: "tx", Index: 0}}
	tests := []struct {
		name string
		r    *fakeReader
		ok   bool
	}{
		{"ok", &fakeReader{out: [][]byte{{1}}, meta: [][]byte{{2}}}, true},
		{"vault error", &fakeReader{err: assert.AnError}, false},
		{"length mismatch", &fakeReader{out: [][]byte{{1}}}, false},
		{"missing metadata", &fakeReader{out: [][]byte{{1}}, meta: [][]byte{nil}}, false},
		{"missing output", &fakeReader{out: [][]byte{nil}, meta: [][]byte{{2}}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := cdriver.NewVaultTokenLoader(tc.r).LoadTokens(context.Background(), ids)
			if !tc.ok {
				require.Error(t, err)

				return
			}
			require.NoError(t, err)
			assert.Equal(t, []byte{1}, res[0].Token)
			assert.Equal(t, []byte{2}, res[0].Metadata)
		})
	}
}

func TestNewTokenDriver(t *testing.T) {
	f := cdriver.NewTokenDriver(nil, nil, nil, nil, nil, nil, nil, nil, nil)
	assert.Equal(t, core.DriverIdentifier(setup.DriverName, setup.ProtocolV1), f.Name)
	assert.Equal(t, core.TokenDriverIdentifier("cfabtoken.v1"), f.Name)
	require.NotNil(t, f.Driver)

	_, err := f.Driver.NewTokenService(driver.TMSID{}, nil)
	require.Error(t, err)
}

func TestSetOwnerCAs_NoTrailingNewline(t *testing.T) {
	pp, err := setup.Setup(32)
	require.NoError(t, err)
	ca1 := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("ca1"), nil)
	ca2 := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("ca2"), nil)
	p1 := make([]byte, len(ca1.PEM))
	copy(p1, ca1.PEM)
	for len(p1) > 0 && (p1[len(p1)-1] == '\n' || p1[len(p1)-1] == '\r') {
		p1 = p1[:len(p1)-1]
	}
	require.NoError(t, cdriver.SetOwnerCAs(pp, [][]byte{p1, ca2.PEM}, nil))
	cas, err := cdriver.OwnerCAsFromPP(pp)
	require.NoError(t, err)
	require.NotNil(t, cas)
}

func FuzzOwnerCAsFromPP(f *testing.F) {
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte("not a pem"), []byte(nil))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), []byte("trailing"))
	f.Fuzz(func(_ *testing.T, roots, intermediates []byte) {
		pp, err := setup.Setup(32)
		if err != nil {
			return
		}
		pp.ExtraData = driver.Extras{
			cdriver.OwnerRootsKey:         roots,
			cdriver.OwnerIntermediatesKey: intermediates,
		}
		_, _ = cdriver.OwnerCAsFromPP(pp)
	})
}
