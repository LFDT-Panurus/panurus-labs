/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"context"
	"testing"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	idriver "github.com/LFDT-Panurus/panurus/token/services/identity/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/membership"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fixture struct {
	curve *math.Curve
	gens  []*math.G1
	root  *crypto.TestCertificate
	cas   *crypto.OwnerCAs
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	curve := math.Curves[math.BN254]
	gens := []*math.G1{curve.HashToG1([]byte("h0")), curve.HashToG1([]byte("h1"))}
	root := crypto.NewTestCertificate(t, crypto.NewTestCATemplate("root"), nil)
	cas, err := crypto.NewOwnerCAs([][]byte{root.PEM}, nil)
	require.NoError(t, err)

	return &fixture{curve: curve, gens: gens, root: root, cas: cas}
}

func (f *fixture) leaf(t *testing.T, cn string) *crypto.TestCertificate {
	t.Helper()

	return crypto.NewTestCertificate(t, crypto.NewTestLeafTemplate(cn), f.root)
}

func (f *fixture) rand() *math.Zr {
	rng, _ := f.curve.Rand()

	return f.curve.NewRandomZr(rng)
}

// sign returns E and a Sig over msg by cert with the opening (eid, r).
func (f *fixture) sign(t *testing.T, cert *crypto.TestCertificate, eid string, r *math.Zr, msg []byte) ([]byte, []byte) {
	t.Helper()
	e, err := Commit(f.curve, f.gens, eid, r)
	require.NoError(t, err)
	s, err := NewSigner(crypto.NewEcdsaSigner(cert.Key), cert.PEM, r.Bytes())
	require.NoError(t, err)
	sig, err := s.Sign(msg)
	require.NoError(t, err)

	return e.Bytes(), sig
}

func TestEIDOpening(t *testing.T) {
	f := newFixture(t)
	o := &EIDOpening{EID: "alice", R: f.rand()}
	raw, err := o.Serialize()
	require.NoError(t, err)

	o2 := &EIDOpening{}
	require.NoError(t, o2.Deserialize(f.curve, raw))
	assert.Equal(t, "alice", o2.EID)
	assert.True(t, o.R.Equals(o2.R))

	tests := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"trailing", append(append([]byte{}, raw...), 0)},
		{"truncated", raw[:len(raw)-1]},
		{"garbage", []byte("garbage")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, (&EIDOpening{}).Deserialize(f.curve, tc.raw))
		})
	}

	// non-canonical R: the group order itself
	ncRaw, err := marshalDER(eidOpeningASN1{EID: []byte("alice"), R: f.curve.GroupOrder.Bytes()})
	require.NoError(t, err)
	require.Error(t, (&EIDOpening{}).Deserialize(f.curve, ncRaw))
	_, err = (&EIDOpening{EID: "", R: o.R}).Serialize()
	require.Error(t, err)
	_, err = (&EIDOpening{EID: "a", R: nil}).Serialize()
	require.Error(t, err)
}

func TestParseCommitment(t *testing.T) {
	f := newFixture(t)
	e, err := Commit(f.curve, f.gens, "alice", f.rand())
	require.NoError(t, err)
	_, err = ParseCommitment(f.curve, e.Bytes())
	require.NoError(t, err)

	inf := f.curve.NewG1()
	for name, raw := range map[string][]byte{
		"empty":      nil,
		"short":      e.Bytes()[:10],
		"trailing":   append(append([]byte{}, e.Bytes()...), 1),
		"off-curve":  append(append([]byte{}, e.Bytes()[:63]...), e.Bytes()[63]^1),
		"identity":   inf.Bytes(),
		"all-0xff":   bytesOf(len(e.Bytes()), 0xff),
		"compressed": e.Compressed(),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCommitment(f.curve, raw)
			require.Error(t, err)
		})
	}
}

func bytesOf(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}

	return out
}

func TestSigRoundTripAndMalformed(t *testing.T) {
	s := &Sig{Cert: []byte("c"), R: []byte("r"), Sigma: []byte("s")}
	raw, err := s.Serialize()
	require.NoError(t, err)
	s2, err := DeserializeSig(raw)
	require.NoError(t, err)
	assert.Equal(t, s, s2)

	for name, in := range map[string][]byte{
		"empty":     nil,
		"trailing":  append(append([]byte{}, raw...), 0),
		"truncated": raw[:len(raw)-1],
		"garbage":   []byte("xx"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DeserializeSig(in)
			require.Error(t, err)
		})
	}
	_, err = (&Sig{Cert: []byte("c"), R: []byte("r")}).Serialize()
	require.Error(t, err)
}

func TestVerifier(t *testing.T) {
	f := newFixture(t)
	alice := f.leaf(t, "alice@org1")
	bob := f.leaf(t, "bob")
	msg := []byte("message")
	r := f.rand()
	e, sig := f.sign(t, alice, "alice", r, msg)

	otherRoot := crypto.NewTestCertificate(t, crypto.NewTestCATemplate("other"), nil)
	otherCAs, err := crypto.NewOwnerCAs([][]byte{otherRoot.PEM}, nil)
	require.NoError(t, err)

	_, sigBob := f.sign(t, bob, "bob", r, msg)
	_, sigWrongR := f.sign(t, alice, "alice", f.rand(), msg)
	eMallory, sigWrongEID := f.sign(t, alice, "mallory", r, msg) // committed eid != cert eid
	noCN := f.leaf(t, "")
	eNoCN, sigNoCN := f.sign(t, noCN, "x", r, msg)
	_ = eNoCN
	untrusted := crypto.NewTestCertificate(t, crypto.NewTestLeafTemplate("alice"), nil)
	_, sigUntrusted := f.sign(t, untrusted, "alice", r, msg)

	parsed, err := DeserializeSig(sig)
	require.NoError(t, err)
	badCert := &Sig{Cert: []byte("not a cert"), R: parsed.R, Sigma: parsed.Sigma}
	badCertRaw, _ := badCert.Serialize()
	shortR := &Sig{Cert: parsed.Cert, R: parsed.R[:31], Sigma: parsed.Sigma}
	shortRRaw, _ := shortR.Serialize()
	ncR := append([]byte{}, f.curve.GroupOrder.Bytes()...) // R == group order: non-canonical
	ncRRaw, _ := (&Sig{Cert: parsed.Cert, R: ncR, Sigma: parsed.Sigma}).Serialize()
	badSigma := &Sig{Cert: parsed.Cert, R: parsed.R, Sigma: []byte{1, 2, 3}}
	badSigmaRaw, _ := badSigma.Serialize()
	nonLeaf, _ := (&Sig{Cert: f.root.PEM, R: parsed.R, Sigma: parsed.Sigma}).Serialize()

	tests := []struct {
		name  string
		owner []byte
		cas   *crypto.OwnerCAs
		msg   []byte
		sig   []byte
		ok    bool
	}{
		{"valid", e, f.cas, msg, sig, true},
		{"wrong message", e, f.cas, []byte("other"), sig, false},
		{"cert of another eid", e, f.cas, msg, sigBob, false},
		{"wrong R", e, f.cas, msg, sigWrongR, false},
		{"committed eid differs from cert", eMallory, f.cas, msg, sigWrongEID, false},
		{"untrusted root (verifier cas)", e, otherCAs, msg, sig, false},
		{"self-signed cert", e, f.cas, msg, sigUntrusted, false},
		{"cert without CN", e, f.cas, msg, sigNoCN, false},
		{"CA cert", e, f.cas, msg, nonLeaf, false},
		{"malformed cert", e, f.cas, msg, badCertRaw, false},
		{"short R", e, f.cas, msg, shortRRaw, false},
		{"non-canonical R", e, f.cas, msg, ncRRaw, false},
		{"bad sigma", e, f.cas, msg, badSigmaRaw, false},
		{"trailing bytes", e, f.cas, msg, append(append([]byte{}, sig...), 0), false},
		{"empty sig", e, f.cas, msg, nil, false},
		{"truncated sig", e, f.cas, msg, sig[:len(sig)-2], false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewVerifier(f.curve, f.gens, tc.owner, tc.cas)
			require.NoError(t, err)
			err = v.Verify(tc.msg, tc.sig)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}

	t.Run("bad owner", func(t *testing.T) {
		for name, o := range map[string][]byte{
			"empty":    nil,
			"identity": f.curve.NewG1().Bytes(),
			"garbage":  []byte("garbage"),
			"trailing": append(append([]byte{}, e...), 0),
		} {
			_, err := NewVerifier(f.curve, f.gens, o, f.cas)
			require.Error(t, err, name)
		}
		_, err := NewVerifier(f.curve, f.gens, e, nil)
		require.Error(t, err)
	})
}

func TestAuditInfo(t *testing.T) {
	ai := &AuditInfo{EID: "alice", R: []byte("r"), Cert: []byte("c")}
	raw, err := ai.Bytes()
	require.NoError(t, err)
	ai2, err := DeserializeAuditInfo(raw)
	require.NoError(t, err)
	assert.Equal(t, ai, ai2)
	assert.Equal(t, "alice", ai2.EnrollmentID())
	assert.Empty(t, ai2.RevocationHandle())

	for name, in := range map[string][]byte{
		"empty":    nil,
		"trailing": append(append([]byte{}, raw...), 0),
		"short":    raw[:len(raw)-1],
		"garbage":  []byte("{}"),
	} {
		_, err := DeserializeAuditInfo(in)
		require.Error(t, err, name)
	}
	_, err = (&AuditInfo{R: []byte("r"), Cert: []byte("c")}).Bytes()
	require.Error(t, err)
}

func TestDeserializerAndMatcher(t *testing.T) {
	f := newFixture(t)
	alice := f.leaf(t, "alice")
	bob := f.leaf(t, "bob")
	msg := []byte("m")
	r := f.rand()
	e, sig := f.sign(t, alice, "alice", r, msg)

	d, err := NewDeserializer(f.curve, f.gens, f.cas)
	require.NoError(t, err)
	td := NewTypedDeserializer(d)
	typed, err := identity.WrapWithType(IdentityType, e)
	require.NoError(t, err)
	assert.Greater(t, len(typed), len(e), "Deserializer.payload tells the forms apart by length")

	// verifier: payload, typed, and typed-level
	for _, id := range []driver.Identity{e, typed} {
		v, err := d.DeserializeVerifier(t.Context(), id)
		require.NoError(t, err)
		require.NoError(t, v.Verify(msg, sig))
	}
	v, err := td.DeserializeVerifier(t.Context(), IdentityType, e)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg, sig))
	_, err = td.DeserializeVerifier(t.Context(), 7, e)
	require.Error(t, err)
	wrongTyped, _ := identity.WrapWithType(7, e)
	_, err = d.DeserializeVerifier(t.Context(), wrongTyped)
	require.Error(t, err)

	rec, err := td.Recipients(typed, IdentityType, e)
	require.NoError(t, err)
	assert.Equal(t, []driver.Identity{typed}, rec)

	ai := &AuditInfo{EID: "alice", R: r.Bytes(), Cert: alice.PEM}
	aiRaw, err := ai.Bytes()
	require.NoError(t, err)

	other, _ := Commit(f.curve, f.gens, "alice", f.rand())
	wrongEIDCom, _ := Commit(f.curve, f.gens, "bob", r)
	bobAI, _ := (&AuditInfo{EID: "alice", R: r.Bytes(), Cert: bob.PEM}).Bytes() // cert eid != EID
	untrusted := crypto.NewTestCertificate(t, crypto.NewTestLeafTemplate("alice"), nil)
	untrustedAI, _ := (&AuditInfo{EID: "alice", R: r.Bytes(), Cert: untrusted.PEM}).Bytes()
	wrongR, _ := (&AuditInfo{EID: "alice", R: f.rand().Bytes(), Cert: alice.PEM}).Bytes()
	ncR, _ := (&AuditInfo{EID: "alice", R: f.curve.GroupOrder.Bytes(), Cert: alice.PEM}).Bytes()

	tests := []struct {
		name string
		id   []byte
		ai   []byte
		ok   bool
	}{
		{"valid payload", e, aiRaw, true},
		{"valid typed", typed, aiRaw, true},
		{"other randomness commitment", other.Bytes(), aiRaw, false},
		{"commitment to other eid", wrongEIDCom.Bytes(), aiRaw, false},
		{"wrong R", e, wrongR, false},
		{"non-canonical R", e, ncR, false},
		{"cert eid differs from EID", e, bobAI, false},
		{"untrusted cert", e, untrustedAI, false},
		{"malformed identity", []byte("junk"), aiRaw, false},
		{"empty identity", nil, aiRaw, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := td.GetAuditInfoMatcher(t.Context(), tc.id, tc.ai)
			require.NoError(t, err)
			err = m.Match(t.Context(), tc.id)
			err2 := d.MatchIdentity(t.Context(), tc.id, tc.ai)
			if tc.ok {
				require.NoError(t, err)
				require.NoError(t, err2)
			} else {
				require.Error(t, err)
				require.Error(t, err2)
			}
		})
	}
	_, err = td.GetAuditInfoMatcher(t.Context(), e, []byte("junk"))
	require.Error(t, err)

	// audit info deserializers
	got, err := (&AuditInfoDeserializer{}).DeserializeAuditInfo(t.Context(), nil, aiRaw)
	require.NoError(t, err)
	assert.Equal(t, "alice", got.EnrollmentID())
	got, err = d.DeserializeAuditInfo(t.Context(), e, aiRaw)
	require.NoError(t, err)
	assert.Equal(t, "alice", got.EnrollmentID())
	_, err = d.DeserializeAuditInfo(t.Context(), other.Bytes(), aiRaw)
	require.Error(t, err)
	_, err = (&AuditInfoDeserializer{}).DeserializeAuditInfo(t.Context(), nil, []byte("junk"))
	require.Error(t, err)

	// typed audit info provider
	p := &provider{ai: aiRaw}
	res, err := td.GetAuditInfo(t.Context(), typed, IdentityType, e, p)
	require.NoError(t, err)
	assert.Equal(t, aiRaw, res)

	_, err = NewDeserializer(f.curve, f.gens, nil)
	require.Error(t, err)
	_, err = NewDeserializer(f.curve, f.gens[:1], f.cas)
	require.Error(t, err)
}

type provider struct{ ai []byte }

func (p *provider) GetAuditInfo(context.Context, driver.Identity) ([]byte, error) { return p.ai, nil }

// TestHTLCComposition checks the deserializer under the HTLC wrapper.
func TestHTLCComposition(t *testing.T) {
	f := newFixture(t)
	alice := f.leaf(t, "alice")
	r := f.rand()
	e, sig := f.sign(t, alice, "alice", r, []byte("m"))
	typed, err := identity.WrapWithType(IdentityType, e)
	require.NoError(t, err)
	d, err := NewDeserializer(f.curve, f.gens, f.cas)
	require.NoError(t, err)

	h := htlc.NewTypedIdentityDeserializer(d)
	// not a script type
	_, err = h.DeserializeVerifier(t.Context(), IdentityType, e)
	require.Error(t, err)

	aiRaw, _ := (&AuditInfo{EID: "alice", R: r.Bytes(), Cert: alice.PEM}).Bytes()
	m := &htlc.AuditInfoMatcher{AuditInfo: []byte(`{"Sender":null,"Recipient":null}`), Deserializer: d}
	require.Error(t, m.Match(t.Context(), []byte("junk")))
	require.NoError(t, d.MatchIdentity(t.Context(), typed, aiRaw))
	v, err := d.DeserializeVerifier(t.Context(), typed)
	require.NoError(t, err)
	require.NoError(t, v.Verify([]byte("m"), sig))
}

type stubKM struct {
	cert   *crypto.TestCertificate
	eid    string
	remote bool
}

func (s *stubKM) DeserializeVerifier(context.Context, []byte) (driver.Verifier, error) {
	return crypto.DeserializeVerifier(s.cert.PEM)
}
func (s *stubKM) DeserializeSigner(context.Context, []byte) (driver.Signer, error) {
	return crypto.NewEcdsaSigner(s.cert.Key), nil
}
func (s *stubKM) EnrollmentID() string               { return s.eid }
func (s *stubKM) IsRemote() bool                     { return s.remote }
func (s *stubKM) Anonymous() bool                    { return false }
func (s *stubKM) IdentityType() idriver.IdentityType { return 1 }
func (s *stubKM) Identity(context.Context, []byte) (*idriver.IdentityDescriptor, error) {
	return &idriver.IdentityDescriptor{Identity: s.cert.PEM, Signer: crypto.NewEcdsaSigner(s.cert.Key)}, nil
}

type store map[string][]byte

func (s store) GetSignerInfo(_ context.Context, id []byte) ([]byte, error) { return s[string(id)], nil }

func TestKeyManager(t *testing.T) {
	f := newFixture(t)
	alice := f.leaf(t, "alice")
	st := store{}
	km, err := NewKeyManager(&stubKM{cert: alice, eid: "alice"}, f.curve, f.gens, st)
	require.NoError(t, err)
	assert.True(t, km.Anonymous())
	assert.False(t, km.IsRemote())
	assert.Equal(t, "alice", km.EnrollmentID())
	assert.Equal(t, IdentityType, km.IdentityType())

	d1, err := km.Identity(t.Context(), nil)
	require.NoError(t, err)
	d2, err := km.Identity(t.Context(), nil)
	require.NoError(t, err)
	assert.NotEqual(t, d1.Identity, d2.Identity, "fresh r per identity")

	des, err := NewDeserializer(f.curve, f.gens, f.cas)
	require.NoError(t, err)
	msg := []byte("hello")
	sig, err := d1.Signer.Sign(msg)
	require.NoError(t, err)
	v, err := des.DeserializeVerifier(t.Context(), d1.Identity)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg, sig))
	// the signature of identity 1 does not verify under identity 2
	v2, err := des.DeserializeVerifier(t.Context(), d2.Identity)
	require.NoError(t, err)
	require.Error(t, v2.Verify(msg, sig))

	require.NoError(t, des.MatchIdentity(t.Context(), d1.Identity, d1.AuditInfo))
	require.Error(t, des.MatchIdentity(t.Context(), d2.Identity, d1.AuditInfo))
	ai, err := DeserializeAuditInfo(d1.AuditInfo)
	require.NoError(t, err)
	assert.Equal(t, "alice", ai.EnrollmentID())

	// DeserializeSigner from stored signer info
	st[string(d1.Identity)] = d1.SignerInfo
	s, err := km.DeserializeSigner(t.Context(), d1.Identity)
	require.NoError(t, err)
	sig, err = s.Sign(msg)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg, sig))
	_, err = km.DeserializeSigner(t.Context(), d2.Identity)
	require.Error(t, err)
	st[string(d2.Identity)] = d1.SignerInfo // mismatching info
	_, err = km.DeserializeSigner(t.Context(), d2.Identity)
	require.Error(t, err)

	remote, err := NewKeyManager(&stubKM{cert: alice, eid: "alice", remote: true}, f.curve, f.gens, st)
	require.NoError(t, err)
	_, err = remote.Identity(t.Context(), nil)
	require.Error(t, err)
}

func TestKeyManagerProvider(t *testing.T) {
	f := newFixture(t)
	_, err := NewKeyManagerProvider(nil, f.curve, f.gens, nil)
	require.Error(t, err)
	p, err := NewKeyManagerProvider(kmp{&stubKM{cert: f.leaf(t, "alice"), eid: "alice"}}, f.curve, f.gens, nil)
	require.NoError(t, err)
	km, err := p.Get(t.Context(), &driver.IdentityConfiguration{ID: "x"})
	require.NoError(t, err)
	assert.Equal(t, "alice", km.EnrollmentID())
}

type kmp struct{ km *stubKM }

func (k kmp) Get(context.Context, *driver.IdentityConfiguration) (membership.KeyManager, error) {
	return k.km, nil
}
