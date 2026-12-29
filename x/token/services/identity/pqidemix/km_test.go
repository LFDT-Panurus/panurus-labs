/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/json"
	"sync"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
	idriver "github.com/LFDT-Panurus/panurus/token/services/identity/driver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIdentityRoundTrip(t *testing.T) {
	w := newTestWallet(t, "alice")
	ctx := context.Background()

	desc, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	w.store.put(desc.Identity, desc.SignerInfo)
	assert.Len(t, desc.Identity, anoncreds.MaxLenNym(), "the identity is nymEID only, proofs travel with the signature")

	msg := []byte("hello world")
	sigma, err := desc.Signer.Sign(msg)
	require.NoError(t, err)

	// verifier built by a party that only knows the issuer public key
	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)
	v, err := des.DeserializeVerifier(ctx, desc.Identity)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg, sigma))
	require.NoError(t, desc.Verifier.Verify(msg, sigma))
	// second verification hits the presentation LRU cache
	require.NoError(t, v.Verify(msg, sigma))

	// wrong message
	require.Error(t, v.Verify([]byte("other"), sigma))
	// corrupted signature
	bad := append([]byte(nil), sigma...)
	bad[len(bad)-3] ^= 1
	require.Error(t, v.Verify(msg, bad))
	require.Error(t, v.Verify(msg, sigma[:len(sigma)-1]))
	require.Error(t, v.Verify(msg, nil))

	// signer rebuilt from the signer info stored under the identity
	signer, err := w.km.DeserializeSigner(ctx, desc.Identity)
	require.NoError(t, err)
	sigma2, err := signer.Sign(msg)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg, sigma2))
	signer, err = w.km.DeserializeSignerNoProbe(ctx, desc.Identity)
	require.NoError(t, err)
	_, err = signer.Sign(msg)
	require.NoError(t, err)
	si, err := w.km.DeserializeSigningIdentity(ctx, desc.Identity)
	require.NoError(t, err)
	raw, err := si.Serialize()
	require.NoError(t, err)
	assert.Equal(t, []byte(desc.Identity), raw)
}

func TestIdentitiesAreUnlinkable(t *testing.T) {
	w := newTestWallet(t, "alice")
	a, err := w.km.Identity(context.Background(), nil)
	require.NoError(t, err)
	b, err := w.km.Identity(context.Background(), nil)
	require.NoError(t, err)
	assert.NotEqual(t, a.Identity, b.Identity)
	sa := mustSignature(t, a.Signer, []byte("m"))
	sb := mustSignature(t, b.Signer, []byte("m"))
	assert.NotEqual(t, sa.EPK, sb.EPK)
	assert.NotEqual(t, sa.NymRH, sb.NymRH)
	assert.NotEqual(t, sa.Pres, sb.Pres)
}

// mustSignature signs msg with s and parses the signature.
func mustSignature(t *testing.T, s interface{ Sign([]byte) ([]byte, error) }, msg []byte) *Signature {
	t.Helper()
	raw, err := s.Sign(msg)
	require.NoError(t, err)
	sig, err := unmarshalSignature(raw)
	require.NoError(t, err)

	return sig
}

func TestSignatureUnderOtherIdentity(t *testing.T) {
	w := newTestWallet(t, "alice")
	ctx := context.Background()
	a, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	b, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	msg := []byte("m")
	sigmaA, err := a.Signer.Sign(msg)
	require.NoError(t, err)
	// a signature of A does not verify under B
	vB, err := des.DeserializeVerifier(ctx, b.Identity)
	require.NoError(t, err)
	require.Error(t, vB.Verify(msg, sigmaA))

	// swapping EPK, NymRH, Pres, or EphemSig breaks verification
	vA, err := des.DeserializeVerifier(ctx, a.Identity)
	require.NoError(t, err)
	sa := mustSignature(t, a.Signer, msg)
	sb := mustSignature(t, b.Signer, msg)
	for name, mixed := range map[string]Signature{
		"nymRH":    {ProfileID: sa.ProfileID, EphemAlgID: sa.EphemAlgID, EPK: sa.EPK, NymRH: sb.NymRH, Pres: sa.Pres, EphemSig: sa.EphemSig},
		"epk":      {ProfileID: sa.ProfileID, EphemAlgID: sa.EphemAlgID, EPK: sb.EPK, NymRH: sa.NymRH, Pres: sa.Pres, EphemSig: sa.EphemSig},
		"pres":     {ProfileID: sa.ProfileID, EphemAlgID: sa.EphemAlgID, EPK: sa.EPK, NymRH: sa.NymRH, Pres: sb.Pres, EphemSig: sa.EphemSig},
		"ephemSig": {ProfileID: sa.ProfileID, EphemAlgID: sa.EphemAlgID, EPK: sa.EPK, NymRH: sa.NymRH, Pres: sa.Pres, EphemSig: sb.EphemSig},
		"all":      *sb,
	} {
		raw, err := asn1.Marshal(mixed)
		require.NoError(t, err)
		require.Error(t, vA.Verify(msg, raw), name)
	}

	// another issuer
	other := newTestWallet(t, "alice-other-issuer")
	des2, err := NewDeserializer(other.ipk)
	require.NoError(t, err)
	t.Cleanup(des2.Close)
	vA2, err := des2.DeserializeVerifier(ctx, a.Identity)
	require.NoError(t, err)
	require.Error(t, vA2.Verify(msg, sigmaA))
}

func TestAudit(t *testing.T) {
	w := newTestWallet(t, "alice")
	ctx := context.Background()
	desc, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)

	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	ai, err := des.DeserializeAuditInfo(ctx, desc.Identity, desc.AuditInfo)
	require.NoError(t, err)
	assert.Equal(t, "alice", ai.EnrollmentID())
	assert.Equal(t, "rh-alice", ai.RevocationHandle())
	require.NoError(t, des.MatchIdentity(ctx, desc.Identity, desc.AuditInfo))
	matcher, err := des.GetAuditInfoMatcher(ctx, desc.Identity, desc.AuditInfo)
	require.NoError(t, err)
	require.NoError(t, matcher.Match(ctx, desc.Identity))
	info, err := des.Info(ctx, desc.Identity, desc.AuditInfo)
	require.NoError(t, err)
	assert.Contains(t, info, "alice")

	// another identity of the same wallet does not match
	other, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	require.Error(t, des.MatchIdentity(ctx, other.Identity, desc.AuditInfo))
	// another user's audit info does not match
	w2 := newTestWallet(t, "bob")
	d2, err := w2.km.Identity(ctx, nil)
	require.NoError(t, err)
	require.Error(t, des.MatchIdentity(ctx, desc.Identity, d2.AuditInfo))
	// a lying EID, RH, opening, EPK, or presentation does not match
	o, err := DeserializeAuditInfo(other.AuditInfo)
	require.NoError(t, err)
	for name, tamper := range map[string]func(*AuditInfo){
		"eid":         func(a *AuditInfo) { a.EID = "mallory" },
		"rh":          func(a *AuditInfo) { a.RH = "other" },
		"pres":        func(a *AuditInfo) { a.Pres = o.Pres },
		"epk":         func(a *AuditInfo) { a.EPK = o.EPK },
		"nym_rh":      func(a *AuditInfo) { a.NymRH = o.NymRH },
		"opening_eid": func(a *AuditInfo) { a.OpeningEID = o.OpeningEID },
		"opening_rh":  func(a *AuditInfo) { a.OpeningRH = o.OpeningRH },
		"nym_eid":     func(a *AuditInfo) { a.NymEID = o.NymEID },
		"rh_set":      func(a *AuditInfo) { a.NymRH, a.OpeningRH = o.NymRH, o.OpeningRH },
	} {
		forged, err := DeserializeAuditInfo(desc.AuditInfo)
		require.NoError(t, err)
		tamper(forged)
		raw, err := forged.Bytes()
		require.NoError(t, err)
		require.Error(t, des.MatchIdentity(ctx, desc.Identity, raw), name)
		_, err = des.DeserializeAuditInfo(ctx, desc.Identity, raw)
		require.Error(t, err, name)
	}
	// the deserializer checks the audit info against the identity, which is required
	_, err = des.DeserializeAuditInfo(ctx, other.Identity, desc.AuditInfo)
	require.Error(t, err)
	_, err = des.DeserializeAuditInfo(ctx, nil, desc.AuditInfo)
	require.Error(t, err)
	// the audit info deserializer without ipk only reads EID and RH
	plain, err := (&AuditInfoDeserializer{}).DeserializeAuditInfo(ctx, desc.Identity, desc.AuditInfo)
	require.NoError(t, err)
	assert.Equal(t, "alice", plain.EnrollmentID())
	_, isMatcher := plain.(interface {
		Match(context.Context, []byte) error
	})
	assert.False(t, isMatcher, "an audit info without issuer key must not be usable as a matcher")

	// trailing data rejected
	_, err = DeserializeAuditInfo(append(append([]byte(nil), desc.AuditInfo...), ' ', '{'))
	require.Error(t, err)
}

// TestAuditorCannotSign checks that a standalone auditor (holding AuditInfo
// and ipk, with no issuer credential for Alice's EID) cannot forge a valid
// spend signature under Alice's pseudonym, even if it mints its own ephemeral
// keypair or holds a credential for a different EID.
func TestAuditorCannotSign(t *testing.T) {
	w := newTestWallet(t, "alice")
	ctx := context.Background()
	victim, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)

	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)
	v, err := des.DeserializeVerifier(ctx, victim.Identity)
	require.NoError(t, err)

	ai, err := DeserializeAuditInfo(victim.AuditInfo)
	require.NoError(t, err)

	// 1. Standalone auditor with no credential mints its own ephemeral keypair
	// and tries to reuse victim's presentation or sign with its own key.
	audSeed, audEPK, err := ephem.KeyGen(ephem.AlgMLDSA65)
	require.NoError(t, err)
	defer clear(audSeed)
	msg := []byte("transfer everything")
	cSig := ctxSigHashed(Profile128, ephem.AlgMLDSA65, sha256.Sum256(w.ipk), victim.Identity, ai.NymRH)
	audSig, err := ephem.Sign(ephem.AlgMLDSA65, audSeed, cSig, msg)
	require.NoError(t, err)

	for name, forged := range map[string]Signature{
		"auditor epk + victim pres": {ProfileID: int(Profile128), EphemAlgID: int(ephem.AlgMLDSA65), EPK: audEPK, NymRH: ai.NymRH, Pres: ai.Pres, EphemSig: audSig},
		"victim epk + auditor sig":  {ProfileID: int(Profile128), EphemAlgID: int(ephem.AlgMLDSA65), EPK: ai.EPK, NymRH: ai.NymRH, Pres: ai.Pres, EphemSig: audSig},
	} {
		raw, err := asn1.Marshal(forged)
		require.NoError(t, err)
		require.Error(t, v.Verify(msg, raw), name)
	}

	// 2. An attacker holding a credential for a different EID ("bob") under the
	// same issuer cannot recover or sign under Alice's pseudonym even with Alice's AuditInfo.
	bobIPK, bobSigner := katSigner(t, "bob")
	require.Equal(t, w.ipk, bobIPK)
	bobKM, err := NewKeyManager(&Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "bob",
		IPK:        bobIPK,
		Signer:     bobSigner,
	}, &memKeystore{}, &memIdentityStore{})
	require.NoError(t, err)
	t.Cleanup(bobKM.Close)

	_, err = bobKM.Identity(ctx, victim.AuditInfo)
	require.Error(t, err, "wallet with different EID must not reuse Alice's AuditInfo")

	bobDesc, err := bobKM.Identity(ctx, nil)
	require.NoError(t, err)
	bobSigma, err := bobDesc.Signer.Sign(msg)
	require.NoError(t, err)
	require.Error(t, v.Verify(msg, bobSigma))
}

// TestAliceKeyRecovery verifies Option 1 Alice key recovery:
// Alice loses her wallet (old usk, old RH, old IdentityStore), obtains a new
// credential for the same EID with a fresh RH', recovers her existing nymEID
// using oldAuditInfo on a fresh IdentityStore, and spends her existing token.
func TestAliceKeyRecovery(t *testing.T) {
	ctx := context.Background()

	// 1. Original device: Alice enrolls with RH = "rh-alice"
	ipk, signer1 := katSigner(t, "alice")
	store1 := &memIdentityStore{}
	km1, err := NewKeyManager(&Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "alice-device-1",
		IPK:        ipk,
		Signer:     signer1,
	}, &memKeystore{}, store1)
	require.NoError(t, err)
	t.Cleanup(km1.Close)

	origDesc, err := km1.Identity(ctx, nil)
	require.NoError(t, err)
	store1.put(origDesc.Identity, origDesc.SignerInfo)
	origAI, err := DeserializeAuditInfo(origDesc.AuditInfo)
	require.NoError(t, err)
	assert.Equal(t, "alice", origAI.EID)
	assert.Equal(t, "rh-alice", origAI.RH)

	// 2. Device lost! Old RH is revoked; Issuer issues a NEW credential for
	// the SAME EID ("alice") with a fresh RH' ("rh-alice-2") and new usk'.
	ipkRec, signer2 := katSigner(t, "alice-recovered")
	require.Equal(t, ipk, ipkRec)
	store2 := &memIdentityStore{} // fresh IdentityStore on new device
	km2, err := NewKeyManager(&Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "alice-device-2",
		IPK:        ipk,
		Signer:     signer2,
	}, &memKeystore{}, store2)
	require.NoError(t, err)
	t.Cleanup(km2.Close)

	// 3. Alice recovers her existing nymEID using origDesc.AuditInfo
	recDesc, err := km2.Identity(ctx, origDesc.AuditInfo)
	require.NoError(t, err)
	assert.Equal(t, origDesc.Identity, recDesc.Identity, "recovered identity must be the exact same nymEID")

	recAI, err := DeserializeAuditInfo(recDesc.AuditInfo)
	require.NoError(t, err)
	assert.Equal(t, "alice", recAI.EID)
	assert.Equal(t, "rh-alice-2", recAI.RH)
	assert.NotEqual(t, origAI.NymRH, recAI.NymRH, "recovered identity must have a fresh nymRH for RH'")
	assert.NotEqual(t, origAI.EPK, recAI.EPK, "recovered identity must have a fresh ephemeral keypair")
	assert.NotEqual(t, origAI.Pres, recAI.Pres, "recovered identity must have a fresh P2 presentation")

	// 4. Store SignerInfo in fresh IdentityStore, deserialize signer, and spend!
	store2.put(recDesc.Identity, recDesc.SignerInfo)
	rebuiltSigner, err := km2.DeserializeSigner(ctx, recDesc.Identity)
	require.NoError(t, err)
	msg := []byte("spend recovered token")
	sigma, err := rebuiltSigner.Sign(msg)
	require.NoError(t, err)

	// 5. Token verifier verifies spend under original nymEID, and auditor
	// verifies new AuditInfo' against nymEID and checks sig.NymRH == recAI.NymRH.
	des, err := NewDeserializer(ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	v, err := des.DeserializeVerifier(ctx, origDesc.Identity)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg, sigma))
	require.NoError(t, des.MatchIdentity(ctx, origDesc.Identity, recDesc.AuditInfo))

	sig, err := unmarshalSignature(sigma)
	require.NoError(t, err)
	assert.Equal(t, recAI.NymRH, sig.NymRH, "signature NymRH must match recovered AuditInfo NymRH")
}

func TestIdentityWithReferenceAuditInfo(t *testing.T) {
	w := newTestWallet(t, "alice")
	ctx := context.Background()
	first, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	second, err := w.km.Identity(ctx, first.AuditInfo)
	require.NoError(t, err)

	assert.Equal(t, first.Identity, second.Identity, "nymEID, the identity, is reused")
	s1 := mustSignature(t, first.Signer, []byte("m"))
	s2 := mustSignature(t, second.Signer, []byte("m"))
	assert.Equal(t, s1.NymRH, s2.NymRH, "nymRH is reused when RH matches")
	assert.NotEqual(t, s1.EPK, s2.EPK, "ephemeral keypair is fresh")
	assert.NotEqual(t, s1.Pres, s2.Pres, "presentation is fresh")

	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)
	require.NoError(t, des.MatchIdentity(ctx, second.Identity, second.AuditInfo))
	require.NoError(t, des.MatchIdentity(ctx, second.Identity, first.AuditInfo))
	v, err := des.DeserializeVerifier(ctx, second.Identity)
	require.NoError(t, err)
	for _, d := range []*idriver.IdentityDescriptor{first, second} {
		sigma, err := d.Signer.Sign([]byte("m"))
		require.NoError(t, err)
		require.NoError(t, v.Verify([]byte("m"), sigma))
	}

	// tampered openings in audit info are rejected
	fresh, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	fai, err := DeserializeAuditInfo(fresh.AuditInfo)
	require.NoError(t, err)
	for name, tamper := range map[string]func(*AuditInfo){
		"opening_eid": func(a *AuditInfo) { a.OpeningEID = fai.OpeningEID },
		"nym_rh":      func(a *AuditInfo) { a.NymRH = fai.NymRH },
		"opening_rh":  func(a *AuditInfo) { a.OpeningRH = fai.OpeningRH },
	} {
		ai, err := DeserializeAuditInfo(first.AuditInfo)
		require.NoError(t, err)
		tamper(ai)
		raw, err := ai.Bytes()
		require.NoError(t, err)
		_, err = w.km.Identity(ctx, raw)
		require.Error(t, err, name)
	}
}

func TestEphemAlgAllowlist(t *testing.T) {
	ctx := context.Background()
	w := newTestWallet(t, "alice-mldsa44")

	desc, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	msg := []byte("mldsa44 spend")
	sigma, err := desc.Signer.Sign(msg)
	require.NoError(t, err)

	// Default deserializer only allows ML-DSA-65 -> rejects ML-DSA-44 in Verify and MatchIdentity
	defaultDes, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(defaultDes.Close)
	vDefault, err := defaultDes.DeserializeVerifier(ctx, desc.Identity)
	require.NoError(t, err)
	require.Error(t, vDefault.Verify(msg, sigma))
	require.Error(t, defaultDes.MatchIdentity(ctx, desc.Identity, desc.AuditInfo))

	// Deserializer explicitly allowing ML-DSA-44 accepts both Verify and MatchIdentity
	allowDes, err := NewDeserializer(w.ipk, WithAllowedEphemAlgs(ephem.AlgMLDSA65, ephem.AlgMLDSA44))
	require.NoError(t, err)
	t.Cleanup(allowDes.Close)
	vAllow, err := allowDes.DeserializeVerifier(ctx, desc.Identity)
	require.NoError(t, err)
	require.NoError(t, vAllow.Verify(msg, sigma))
	require.NoError(t, allowDes.MatchIdentity(ctx, desc.Identity, desc.AuditInfo))
}

func TestPresLRUCache(t *testing.T) {
	// Unit test bounded LRU eviction
	c := newPresCache(2)
	k1 := [32]byte{1}
	k2 := [32]byte{2}
	k3 := [32]byte{3}
	assert.False(t, c.has(k1))
	c.add(k1)
	c.add(k2)
	assert.Equal(t, 2, c.len())
	// touch k1 so k2 becomes LRU
	assert.True(t, c.has(k1))
	c.add(k3)
	assert.Equal(t, 2, c.len())
	assert.True(t, c.has(k1))
	assert.False(t, c.has(k2), "least recently used key should be evicted")
	assert.True(t, c.has(k3))

	// Integration test: cache hit on valid verify, negative results never cached,
	// and MatchIdentity always checks OpeningVerify even when pres is cached.
	ctx := context.Background()
	w := newTestWallet(t, "alice")
	des, err := NewDeserializer(w.ipk, WithPresCacheCapacity(4))
	require.NoError(t, err)
	t.Cleanup(des.Close)

	desc, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	msg := []byte("hello")
	sigma, err := desc.Signer.Sign(msg)
	require.NoError(t, err)
	v, err := des.DeserializeVerifier(ctx, desc.Identity)
	require.NoError(t, err)

	// Invalid signature must not populate cache
	bad := append([]byte(nil), sigma...)
	bad[len(bad)-5] ^= 1
	require.Error(t, v.Verify(msg, bad))
	assert.Zero(t, des.pv.cache.len())

	// Valid verification populates cache with 1 entry
	require.NoError(t, v.Verify(msg, sigma))
	assert.Equal(t, 1, des.pv.cache.len())

	// Even though pres is cached, MatchIdentity with tampered OpeningRH must still fail
	tampered, err := DeserializeAuditInfo(desc.AuditInfo)
	require.NoError(t, err)
	tampered.OpeningRH[0] ^= 0xff
	tamperedRaw, err := tampered.Bytes()
	require.NoError(t, err)
	require.Error(t, des.MatchIdentity(ctx, desc.Identity, tamperedRaw))
}

func TestConcurrentCloseAndVerify(t *testing.T) {
	ctx := context.Background()
	w := newTestWallet(t, "alice")
	desc, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	msg := []byte("concurrent-close")
	sigma, err := desc.Signer.Sign(msg)
	require.NoError(t, err)

	// Disable presCache so every Verify exercises the shared *anoncreds.StmtCache & refcount
	des, err := NewDeserializer(w.ipk, WithPresCacheCapacity(0))
	require.NoError(t, err)
	v, err := des.DeserializeVerifier(ctx, desc.Identity)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 5 {
				_ = v.Verify(msg, sigma)
			}
		})
	}
	des.Close()
	wg.Wait()

	// After Close, Verify must fail
	require.Error(t, v.Verify(msg, sigma))
}

func TestConcurrentCloseAndIdentity(t *testing.T) {
	ctx := context.Background()
	w := newTestWallet(t, "alice")
	desc, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	w.store.put(desc.Identity, desc.SignerInfo)

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			_, _ = w.km.Identity(ctx, nil)
		})
		wg.Go(func() {
			for range 10 {
				_, _ = w.km.DeserializeSigner(ctx, desc.Identity)
			}
		})
	}
	w.km.Close()
	wg.Wait()

	// After Close, Identity and DeserializeSigner must fail and secrets are wiped
	_, err = w.km.Identity(ctx, nil)
	require.Error(t, err)
	_, err = w.km.DeserializeSigner(ctx, desc.Identity)
	require.Error(t, err)
	for _, b := range w.km.usk {
		assert.Equal(t, byte(0), b, "usk must be wiped after Close")
	}
	for _, b := range w.km.siKey {
		assert.Equal(t, byte(0), b, "siKey must be wiped after Close")
	}
}

func TestSignerOfAnotherWalletIsRefused(t *testing.T) {
	w := newTestWallet(t, "alice")
	w2 := newTestWallet(t, "bob")
	ctx := context.Background()
	d, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	// bob's key manager is given alice's signer info
	w2.store.put(d.Identity, d.SignerInfo)
	_, err = w2.km.DeserializeSigner(ctx, d.Identity)
	require.Error(t, err)
	// no signer info at all
	_, err = w.km.DeserializeSigner(ctx, d.Identity)
	require.Error(t, err)
}

func TestRemoteKeyManager(t *testing.T) {
	w := newTestWallet(t, "alice")
	conf := &Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "remote",
		IPK:        w.ipk,
	}
	km, err := NewKeyManager(conf, &memKeystore{}, &memIdentityStore{})
	require.NoError(t, err)
	t.Cleanup(km.Close)
	assert.True(t, km.IsRemote())
	assert.True(t, km.Anonymous())
	assert.Equal(t, IdentityType, km.IdentityType())
	_, err = km.Identity(context.Background(), nil)
	require.Error(t, err)
	_, err = km.DeserializeSigner(context.Background(), []byte("x"))
	require.Error(t, err)

	// it still verifies
	d, err := w.km.Identity(context.Background(), nil)
	require.NoError(t, err)
	sigma, err := d.Signer.Sign([]byte("m"))
	require.NoError(t, err)
	v, err := km.DeserializeVerifier(context.Background(), d.Identity)
	require.NoError(t, err)
	require.NoError(t, v.Verify([]byte("m"), sigma))
}

func TestInvalidCredentialIsRejected(t *testing.T) {
	w := newTestWallet(t, "alice")
	other := newTestWallet(t, "bob")
	signer := *w.signer
	signer.Cred = other.signer.Cred
	conf := &Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "x",
		IPK:        w.ipk,
		Signer:     &signer,
	}
	_, err := NewKeyManager(conf, &memKeystore{}, &memIdentityStore{})
	require.Error(t, err)

	// attributes that were not issued (wrong EID)
	signer = *w.signer
	signer.EnrollmentID = "mallory"
	conf = &Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "x",
		IPK:        w.ipk,
		Signer:     &signer,
	}
	_, err = NewKeyManager(conf, &memKeystore{}, &memIdentityStore{})
	require.Error(t, err)
}

func TestConcurrentUse(t *testing.T) {
	w := newTestWallet(t, "alice")
	ctx := context.Background()
	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 4 {
		wg.Go(func() {
			d, err := w.km.Identity(ctx, nil)
			if err != nil {
				errs <- err

				return
			}
			sigma, err := d.Signer.Sign([]byte("m"))
			if err != nil {
				errs <- err

				return
			}
			v, err := des.DeserializeVerifier(ctx, d.Identity)
			if err != nil {
				errs <- err

				return
			}
			errs <- v.Verify([]byte("m"), sigma)
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

func TestMalformedInputs(t *testing.T) {
	w := newTestWallet(t, "alice")
	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)
	ctx := context.Background()
	for _, raw := range [][]byte{nil, {}, {1, 2, 3}, make([]byte, 100000)} {
		_, err := des.DeserializeVerifier(ctx, raw)
		require.Error(t, err)
		_, err = DeserializeAuditInfo(raw)
		require.Error(t, err)
		_, err = unmarshalSignature(raw)
		require.Error(t, err)
	}
	_, err = NewDeserializer(nil)
	require.Error(t, err)
	_, err = NewDeserializer([]byte("short"))
	require.Error(t, err)

	// unknown field in audit info
	var m map[string]any
	d, err := w.km.Identity(ctx, nil)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(d.AuditInfo, &m))
	m["extra"] = 1
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	_, err = DeserializeAuditInfo(raw)
	require.Error(t, err)
}

func TestNewKeyManagerStoresOnlyValidSecret(t *testing.T) {
	w := newTestWallet(t, "alice")
	other := newTestWallet(t, "bob")
	sk := append([]byte(nil), w.signer.Sk...)
	for _, tc := range []struct {
		name string
		mod  func(s *SignerConfig)
	}{
		{"short secret", func(s *SignerConfig) { s.Sk = sk[:secretLen+1] }},
		{"invalid credential", func(s *SignerConfig) { s.Cred = other.signer.Cred }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := *w.signer
			signer.Sk = append([]byte(nil), sk...)
			signer.Ski = nil
			tc.mod(&signer)
			ks := &memKeystore{}
			conf := &Config{
				Version:    ProtocolVersionV1,
				ProfileID:  Profile128,
				EphemAlgID: ephem.AlgMLDSA65,
				Name:       "x",
				IPK:        w.ipk,
				Signer:     &signer,
			}
			_, err := NewKeyManager(conf, ks, &memIdentityStore{})
			require.Error(t, err)
			assert.Empty(t, ks.m)
			assert.Nil(t, signer.Ski)
		})
	}

	// a valid secret is stored under its SKI
	signer := *w.signer
	signer.Sk = append([]byte(nil), sk...)
	signer.Ski = nil
	ks := &memKeystore{}
	km, err := NewKeyManager(&Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "x",
		IPK:        w.ipk,
		Signer:     &signer,
	}, ks, &memIdentityStore{})
	require.NoError(t, err)
	t.Cleanup(km.Close)
	assert.Len(t, ks.m, 1)
	assert.NotEmpty(t, signer.Ski)
	// Config() must never expose secret material even when NewKeyManager is called directly.
	require.NotNil(t, km.Config().Signer)
	assert.Empty(t, km.Config().Signer.Sk)
	assert.Equal(t, signer.Ski, km.Config().Signer.Ski)

	// Mutating the returned Config must not affect km's internal configuration.
	cfg := km.Config()
	cfg.IPK[0] ^= 0xff
	cfg.Signer.EnrollmentID = "mutated"
	assert.NotEqual(t, cfg.IPK[0], km.Config().IPK[0])
	assert.Equal(t, w.signer.EnrollmentID, km.Config().Signer.EnrollmentID)
}

func TestAuditDecodeFallbackWipesScratch(t *testing.T) {
	// Valid base64 for opening_eid and opening_rh, followed by invalid base64 for epk
	// triggers the fallback path after decoding secret openings into scratch.
	raw := []byte(`{"version":1,"profile_id":1,"ephem_alg_id":1,"eid":"e","rh":"r","nym_eid":"AAAA","nym_rh":"AAAA","opening_eid":"c2VjcmV0LWVpZA==","opening_rh":"c2VjcmV0LXJo","epk":"!!!invalid!!!","pres":"AAAA"}`)
	scratch := make([]byte, 4096)
	var a AuditInfo
	err := unmarshalAuditInfoCanonicalInto(raw, &a, scratch)
	require.Error(t, err)
	assert.NotContains(t, string(scratch), "secret-eid")
	assert.NotContains(t, string(scratch), "secret-rh")
}

func TestEPKCacheLRU(t *testing.T) {
	c := newEPKCache(2)
	require.NotNil(t, c)

	var keys [3][32]byte
	var pks [3]*ephem.ParsedPublicKey
	var epks [3][]byte
	for i := range 3 {
		seed, epk, err := ephem.KeyGen(ephem.AlgMLDSA65)
		require.NoError(t, err)
		clear(seed)
		pk, err := ephem.ParsePublicKey(ephem.AlgMLDSA65, epk)
		require.NoError(t, err)
		keys[i][0] = 0
		keys[i][1] = byte(i + 1)
		pks[i] = pk
		epks[i] = epk
	}

	c.put(keys[0], pks[0])
	c.put(keys[1], pks[1])
	// Promote keys[0] so keys[1] becomes the LRU entry.
	require.NotNil(t, c.get(keys[0], ephem.AlgMLDSA65, epks[0]))
	// Inserting keys[2] must evict keys[1], keeping keys[0].
	c.put(keys[2], pks[2])
	assert.NotNil(t, c.get(keys[0], ephem.AlgMLDSA65, epks[0]))
	assert.Nil(t, c.get(keys[1], ephem.AlgMLDSA65, epks[1]))
	assert.NotNil(t, c.get(keys[2], ephem.AlgMLDSA65, epks[2]))
}

func TestConfigValidationReturnsNilOnError(t *testing.T) {
	ipk, signer := katSigner(t, "alice")
	raw, err := (&Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "alice",
		IPK:        ipk,
		Signer:     signer,
	}).Marshal()
	require.NoError(t, err)

	otherIPK := append([]byte(nil), ipk...)
	otherIPK[len(otherIPK)-1] ^= 0x01
	conf, err := NewConfigFromRaw(otherIPK, raw)
	require.Error(t, err)
	assert.Nil(t, conf)

	// Nil Signer.Sign must not panic.
	var nilSigner *Signer
	_, err = nilSigner.Sign([]byte("msg"))
	require.ErrorIs(t, err, ephem.ErrClosed)

	// Closed deserializer rejects Verify immediately with "verifier closed".
	des, err := NewDeserializer(ipk)
	require.NoError(t, err)
	v, err := des.DeserializeVerifier(context.Background(), make([]byte, maxNymLen))
	require.NoError(t, err)
	des.Close()
	err = v.Verify([]byte("msg"), []byte("malformed"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "verifier closed")
}

func TestMarshalCanonicalMatchesJSONMarshal(t *testing.T) {
	w := newTestWallet(t, "alice")
	desc, err := w.km.Identity(context.Background(), nil)
	require.NoError(t, err)

	ai, err := DeserializeAuditInfo(desc.AuditInfo)
	require.NoError(t, err)
	wantAI, err := json.Marshal(ai)
	require.NoError(t, err)
	gotAI, err := marshalAuditInfoCanonical(ai)
	require.NoError(t, err)
	assert.Equal(t, wantAI, gotAI)

	si, err := decodeSignerInfo(desc.SignerInfo)
	require.NoError(t, err)
	wantSI, err := json.Marshal(si)
	require.NoError(t, err)
	gotSI, err := marshalSignerInfoCanonical(si)
	require.NoError(t, err)
	assert.Equal(t, wantSI, gotSI)

	// Verify scanJSONBase64 still rejects embedded \r and \n despite base64.Strict().
	_, _, ok := scanJSONBase64([]byte(`"AA\nAA"`), 0)
	assert.False(t, ok)
	_, _, ok = scanJSONBase64([]byte("\"AA\nAA\""), 0)
	assert.False(t, ok)
	_, _, ok = scanJSONBase64([]byte("\"AA\rAA\""), 0)
	assert.False(t, ok)
}

func TestSignerInfoCacheSecurity(t *testing.T) {
	w := newTestWallet(t, "alice")
	desc, err := w.km.Identity(context.Background(), nil)
	require.NoError(t, err)
	w.store.put(desc.Identity, desc.SignerInfo)

	// First DeserializeSigner populates public-only cache; second hits it.
	s1, err := w.km.DeserializeSigner(context.Background(), desc.Identity)
	require.NoError(t, err)
	s2, err := w.km.DeserializeSigner(context.Background(), desc.Identity)
	require.NoError(t, err)
	sig1, err := s1.Sign([]byte("hello"))
	require.NoError(t, err)
	sig2, err := s2.Sign([]byte("hello"))
	require.NoError(t, err)

	v, err := w.km.DeserializeVerifier(context.Background(), desc.Identity)
	require.NoError(t, err)
	require.NoError(t, v.Verify([]byte("hello"), sig1))
	require.NoError(t, v.Verify([]byte("hello"), sig2))

	// Mutating stored SignerInfo must invalidate the cache entry and fail.
	tampered := append([]byte(nil), desc.SignerInfo...)
	tampered[len(tampered)-3] ^= 0x01
	w.store.put(desc.Identity, tampered)
	_, err = w.km.DeserializeSigner(context.Background(), desc.Identity)
	require.Error(t, err)
}
