/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"bytes"
	"context"
	"testing"

	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	idriver "github.com/LFDT-Panurus/panurus/token/services/identity/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/membership"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto/x509test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fixture struct {
	root *x509test.TestCertificate
	cas  *crypto.OwnerCAs
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("root"), nil)
	cas, err := crypto.NewOwnerCAs([][]byte{root.PEM}, nil, nil)
	require.NoError(t, err)

	return &fixture{root: root, cas: cas}
}

func (f *fixture) leaf(t *testing.T, cn string) *x509test.TestCertificate {
	t.Helper()

	return x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate(cn), f.root)
}

func (f *fixture) rand(t *testing.T) []byte {
	t.Helper()
	r, err := NewRandomness()
	require.NoError(t, err)

	return r
}

// rawSig encodes s without the checks of Sig.Serialize, to feed Verify with malformed signatures.
func rawSig(t *testing.T, s *Sig) []byte {
	t.Helper()
	raw, err := marshalDER(*s)
	require.NoError(t, err)

	return raw
}

// sign returns E and a Sig over msg by cert with the opening (eid, r).
func (f *fixture) sign(t *testing.T, cert *x509test.TestCertificate, eid string, r []byte, msg []byte) ([]byte, []byte) {
	t.Helper()
	e, err := Commit(eid, r)
	require.NoError(t, err)
	s, err := NewSigner(crypto.NewEcdsaSigner(cert.Key), cert.PEM, r)
	require.NoError(t, err)
	sig, err := s.Sign(msg)
	require.NoError(t, err)

	return e, sig
}

func TestEIDOpening(t *testing.T) {
	f := newFixture(t)
	o := &EIDOpening{EID: "alice", R: f.rand(t)}
	raw, err := o.Serialize()
	require.NoError(t, err)

	o2 := &EIDOpening{}
	require.NoError(t, o2.Deserialize(raw))
	assert.Equal(t, "alice", o2.EID)
	assert.Equal(t, o.R, o2.R)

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
			require.Error(t, (&EIDOpening{}).Deserialize(tc.raw))
		})
	}

	// R of the wrong length
	for _, n := range []int{0, 31, 33, 64} {
		badR, err := marshalDER(eidOpeningASN1{EID: []byte("alice"), R: make([]byte, n)})
		require.NoError(t, err)
		require.Error(t, (&EIDOpening{}).Deserialize(badR), n)
		_, err = (&EIDOpening{EID: "alice", R: make([]byte, n)}).Serialize()
		require.Error(t, err, n)
	}
	_, err = (&EIDOpening{EID: "", R: o.R}).Serialize()
	require.Error(t, err)
	_, err = (&EIDOpening{EID: "a", R: nil}).Serialize()
	require.Error(t, err)
}

func TestParseCommitment(t *testing.T) {
	f := newFixture(t)
	e, err := Commit("alice", f.rand(t))
	require.NoError(t, err)
	got, err := ParseCommitment(e)
	require.NoError(t, err)
	assert.Equal(t, e, got)

	for name, raw := range map[string][]byte{
		"empty":    nil,
		"short":    e[:31],
		"trailing": append(bytes.Clone(e), 1),
		"64 bytes": make([]byte, 64),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCommitment(raw)
			require.Error(t, err)
		})
	}
}

func TestCommit(t *testing.T) {
	f := newFixture(t)
	r := f.rand(t)
	e, err := Commit("alice", r)
	require.NoError(t, err)
	require.Len(t, e, 32)

	again, err := Commit("alice", r)
	require.NoError(t, err)
	assert.Equal(t, e, again, "deterministic")
	other, err := Commit("alice", f.rand(t))
	require.NoError(t, err)
	assert.NotEqual(t, e, other, "hiding: a fresh r gives a fresh commitment")
	bob, err := Commit("bob", r)
	require.NoError(t, err)
	assert.NotEqual(t, e, bob, "binding to the enrollment id")

	for name, tc := range map[string]struct {
		eid string
		r   []byte
	}{
		"empty eid":     {"", r},
		"long eid":      {string(make([]byte, MaxEIDLength+1)), r},
		"invalid utf-8": {"\xff", r},
		"nil r":         {"alice", nil},
		"short r":       {"alice", r[:31]},
		"long r":        {"alice", append(bytes.Clone(r), 0)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Commit(tc.eid, tc.r)
			require.Error(t, err)
		})
	}
}

func TestSigRoundTripAndMalformed(t *testing.T) {
	s := &Sig{Cert: []byte("c"), R: make([]byte, 32), Sigma: []byte("s")}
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
	_, err = (&Sig{Cert: []byte("c"), R: make([]byte, 32)}).Serialize()
	require.Error(t, err)
	_, err = (&Sig{Cert: []byte("c"), R: make([]byte, 31), Sigma: []byte("s")}).Serialize()
	require.Error(t, err)
	_, err = DeserializeSig(rawSig(t, &Sig{Cert: []byte("c"), R: make([]byte, 33), Sigma: []byte("s")}))
	require.Error(t, err)
}

func TestVerifier(t *testing.T) {
	f := newFixture(t)
	alice := f.leaf(t, "alice@org1")
	bob := f.leaf(t, "bob")
	msg := []byte("message")
	r := f.rand(t)
	e, sig := f.sign(t, alice, "alice", r, msg)

	otherRoot := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("other"), nil)
	otherCAs, err := crypto.NewOwnerCAs([][]byte{otherRoot.PEM}, nil, nil)
	require.NoError(t, err)

	_, sigBob := f.sign(t, bob, "bob", r, msg)
	_, sigWrongR := f.sign(t, alice, "alice", f.rand(t), msg)
	eMallory, sigWrongEID := f.sign(t, alice, "mallory", r, msg) // committed eid != cert eid
	noCN := f.leaf(t, "")
	eNoCN, sigNoCN := f.sign(t, noCN, "x", r, msg)
	_ = eNoCN
	untrusted := x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate("alice"), nil)
	_, sigUntrusted := f.sign(t, untrusted, "alice", r, msg)

	parsed, err := DeserializeSig(sig)
	require.NoError(t, err)
	badCertRaw := rawSig(t, &Sig{Cert: []byte("not a cert"), R: parsed.R, Sigma: parsed.Sigma})
	shortRRaw := rawSig(t, &Sig{Cert: parsed.Cert, R: parsed.R[:31], Sigma: parsed.Sigma})
	longRRaw := rawSig(t, &Sig{Cert: parsed.Cert, R: append(bytes.Clone(parsed.R), 0), Sigma: parsed.Sigma})
	badSigmaRaw := rawSig(t, &Sig{Cert: parsed.Cert, R: parsed.R, Sigma: []byte{1, 2, 3}})
	nonLeaf := rawSig(t, &Sig{Cert: f.root.PEM, R: parsed.R, Sigma: parsed.Sigma})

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
		{"long R", e, f.cas, msg, longRRaw, false},
		{"bad sigma", e, f.cas, msg, badSigmaRaw, false},
		{"trailing bytes", e, f.cas, msg, append(append([]byte{}, sig...), 0), false},
		{"empty sig", e, f.cas, msg, nil, false},
		{"truncated sig", e, f.cas, msg, sig[:len(sig)-2], false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewVerifier(tc.owner, tc.cas)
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
			"64 bytes": make([]byte, 64),
			"garbage":  []byte("garbage"),
			"trailing": append(append([]byte{}, e...), 0),
		} {
			_, err := NewVerifier(o, f.cas)
			require.Error(t, err, name)
		}
		_, err := NewVerifier(e, nil)
		require.Error(t, err)
	})
}

func TestAuditInfo(t *testing.T) {
	ai := &AuditInfo{EID: "alice", R: make([]byte, 32), Cert: []byte("c")}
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
	_, err = (&AuditInfo{R: make([]byte, 32), Cert: []byte("c")}).Bytes()
	require.Error(t, err)
	_, err = (&AuditInfo{EID: "alice", R: make([]byte, 31), Cert: []byte("c")}).Bytes()
	require.Error(t, err)
}

func TestDeserializerAndMatcher(t *testing.T) {
	f := newFixture(t)
	alice := f.leaf(t, "alice")
	bob := f.leaf(t, "bob")
	msg := []byte("m")
	r := f.rand(t)
	e, sig := f.sign(t, alice, "alice", r, msg)

	d, err := NewDeserializer(f.cas)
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
	wrongTyped, err := identity.WrapWithType(7, e)
	require.NoError(t, err)
	_, err = d.DeserializeVerifier(t.Context(), wrongTyped)
	require.Error(t, err)

	// nil guards on TypedDeserializer
	_, err = NewTypedDeserializer(nil).DeserializeVerifier(t.Context(), IdentityType, e)
	require.Error(t, err)
	_, err = NewTypedDeserializer(nil).GetAuditInfoMatcher(t.Context(), typed, nil)
	require.Error(t, err)
	_, err = td.GetAuditInfo(t.Context(), typed, IdentityType, e, nil)
	require.Error(t, err)

	// nil receiver and oversized input on EIDOpening.Deserialize
	var nilOpening *EIDOpening
	require.Error(t, nilOpening.Deserialize([]byte{0x30, 0x00}))
	require.Error(t, (&EIDOpening{}).Deserialize(make([]byte, MaxEIDLength+maxRLen+65)))

	rec, err := td.Recipients(typed, IdentityType, e)
	require.NoError(t, err)
	assert.Equal(t, []driver.Identity{typed}, rec)

	ai := &AuditInfo{EID: "alice", R: r, Cert: alice.PEM}
	aiRaw, err := ai.Bytes()
	require.NoError(t, err)

	other, err := Commit("alice", f.rand(t))
	require.NoError(t, err)
	wrongEIDCom, err := Commit("bob", r)
	require.NoError(t, err)
	bobAI, err := (&AuditInfo{EID: "alice", R: r, Cert: bob.PEM}).Bytes() // cert eid != EID
	require.NoError(t, err)
	untrusted := x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate("alice"), nil)
	untrustedAI, err := (&AuditInfo{EID: "alice", R: r, Cert: untrusted.PEM}).Bytes()
	require.NoError(t, err)
	wrongR, err := (&AuditInfo{EID: "alice", R: f.rand(t), Cert: alice.PEM}).Bytes()
	require.NoError(t, err)
	shortR := marshalAuditInfo(t, &AuditInfo{EID: "alice", R: r[:31], Cert: alice.PEM})

	tests := []struct {
		name string
		id   []byte
		ai   []byte
		ok   bool
	}{
		{"valid payload", e, aiRaw, true},
		{"valid typed", typed, aiRaw, true},
		{"other randomness commitment", other, aiRaw, false},
		{"commitment to other eid", wrongEIDCom, aiRaw, false},
		{"wrong R", e, wrongR, false},
		{"short R", e, shortR, false},
		{"cert eid differs from EID", e, bobAI, false},
		{"untrusted cert", e, untrustedAI, false},
		{"malformed identity", []byte("junk"), aiRaw, false},
		{"empty identity", nil, aiRaw, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := td.GetAuditInfoMatcher(t.Context(), tc.id, tc.ai)
			if err != nil {
				// the audit info itself is malformed
				require.False(t, tc.ok)
				require.Error(t, d.MatchIdentity(t.Context(), tc.id, tc.ai))

				return
			}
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
	_, err = d.DeserializeAuditInfo(t.Context(), other, aiRaw)
	require.Error(t, err)
	_, err = (&AuditInfoDeserializer{}).DeserializeAuditInfo(t.Context(), nil, []byte("junk"))
	require.Error(t, err)

	// typed audit info provider
	p := &provider{ai: aiRaw}
	res, err := td.GetAuditInfo(t.Context(), typed, IdentityType, e, p)
	require.NoError(t, err)
	assert.Equal(t, aiRaw, res)

	_, err = NewDeserializer(nil)
	require.Error(t, err)
}

func marshalAuditInfo(t *testing.T, a *AuditInfo) []byte {
	t.Helper()
	raw, err := marshalDER(auditInfoASN1{EID: []byte(a.EID), R: a.R, Cert: a.Cert})
	require.NoError(t, err)

	return raw
}

type provider struct{ ai []byte }

func (p *provider) GetAuditInfo(context.Context, driver.Identity) ([]byte, error) { return p.ai, nil }

// TestHTLCComposition checks the deserializer under the HTLC wrapper.
func TestHTLCComposition(t *testing.T) {
	f := newFixture(t)
	alice := f.leaf(t, "alice")
	r := f.rand(t)
	e, sig := f.sign(t, alice, "alice", r, []byte("m"))
	typed, err := identity.WrapWithType(IdentityType, e)
	require.NoError(t, err)
	d, err := NewDeserializer(f.cas)
	require.NoError(t, err)

	h := htlc.NewTypedIdentityDeserializer(d)
	// not a script type
	_, err = h.DeserializeVerifier(t.Context(), IdentityType, e)
	require.Error(t, err)

	aiRaw, err := (&AuditInfo{EID: "alice", R: r, Cert: alice.PEM}).Bytes()
	require.NoError(t, err)
	m := &htlc.AuditInfoMatcher{AuditInfo: []byte(`{"Sender":null,"Recipient":null}`), Deserializer: d}
	require.Error(t, m.Match(t.Context(), []byte("junk")))
	require.NoError(t, d.MatchIdentity(t.Context(), typed, aiRaw))
	v, err := d.DeserializeVerifier(t.Context(), typed)
	require.NoError(t, err)
	require.NoError(t, v.Verify([]byte("m"), sig))
}

type stubKM struct {
	cert   *x509test.TestCertificate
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
	km, err := NewKeyManager(&stubKM{cert: alice, eid: "alice"}, st)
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
	assert.Len(t, d1.Identity, 32, "an identity is a SHA-256 commitment")

	des, err := NewDeserializer(f.cas)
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

	remote, err := NewKeyManager(&stubKM{cert: alice, eid: "alice", remote: true}, st)
	require.NoError(t, err)
	_, err = remote.Identity(t.Context(), nil)
	require.Error(t, err)
}

func TestKeyManagerProvider(t *testing.T) {
	f := newFixture(t)
	_, err := NewKeyManagerProvider(nil, nil)
	require.Error(t, err)
	p, err := NewKeyManagerProvider(kmp{&stubKM{cert: f.leaf(t, "alice"), eid: "alice"}}, nil)
	require.NoError(t, err)
	km, err := p.Get(t.Context(), &driver.IdentityConfiguration{ID: "x"})
	require.NoError(t, err)
	assert.Equal(t, "alice", km.EnrollmentID())
}

type kmp struct{ km *stubKM }

func (k kmp) Get(context.Context, *driver.IdentityConfiguration) (membership.KeyManager, error) {
	return k.km, nil
}
