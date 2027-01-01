/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"context"
	"encoding/asn1"
	"encoding/json"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
	"github.com/stretchr/testify/require"
)

// fuzzSeeds is valid material generated once per fuzz target, with
// truncated and malformed variants of it.
type fuzzSeeds struct {
	w                   *testWallet
	id, sig, ai, info   []byte
	msg                 []byte
	conf, remoteConfRaw []byte
}

func newFuzzSeeds(f *testing.F) *fuzzSeeds {
	f.Helper()
	w := newTestWallet(f, "alice")
	d, err := w.km.Identity(f.Context(), nil)
	require.NoError(f, err)
	msg := []byte("m")
	sig, err := d.Signer.Sign(msg)
	require.NoError(f, err)
	conf, err := (&Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "alice",
		IPK:        w.ipk,
		Signer:     w.signer,
	}).Marshal()
	require.NoError(f, err)
	remote, err := (&Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		Name:       "remote",
		IPK:        w.ipk,
	}).Marshal()
	require.NoError(f, err)

	return &fuzzSeeds{w: w, id: d.Identity, sig: sig, ai: d.AuditInfo, info: d.SignerInfo, msg: msg, conf: conf, remoteConfRaw: remote}
}

// variants returns raw, empty, truncated and malformed versions of raw.
func variants(raw []byte) [][]byte {
	flipped := append([]byte(nil), raw...)
	flipped[len(flipped)/2] ^= 0x01
	out := [][]byte{
		raw,
		{},
		raw[:1],
		raw[:len(raw)/2],
		raw[:len(raw)-1],
		append(append([]byte(nil), raw...), 0),
		flipped,
	}
	if raw[0] == '{' {
		out = append(out,
			append(append([]byte(nil), raw...), '}'),
			append(append([]byte(nil), raw...), ']'),
			append([]byte(`{"x":1,`), raw[1:]...),
		)
	}

	return out
}

func FuzzDeserializers(f *testing.F) {
	s := newFuzzSeeds(f)
	des, err := NewDeserializer(s.w.ipk, WithAllowedEphemAlgs(ephem.AlgMLDSA65, ephem.AlgMLDSA44))
	require.NoError(f, err)
	f.Cleanup(des.Close)
	f.Add([]byte{0x30, 0x00}, []byte("{}"), []byte{0x30, 0x00})
	// identities of the right length: zero, a coefficient out of range, a bad end marker
	zero := make([]byte, len(s.id))
	high := append([]byte(nil), s.id...)
	high[0], high[1] = 0xff, 0xff
	marker := append([]byte(nil), s.id...)
	marker[len(marker)-1] = 0x03
	for _, id := range [][]byte{zero, high, marker} {
		f.Add(id, s.ai, s.sig)
	}
	// signatures with bad profile/alg IDs, short EPK, or extra elements
	sig, err := unmarshalSignature(s.sig)
	require.NoError(f, err)
	badAlg, err := asn1.Marshal(Signature{ProfileID: sig.ProfileID, EphemAlgID: 0x99, EPK: sig.EPK, NymRH: sig.NymRH, Pres: sig.Pres, EphemSig: sig.EphemSig})
	require.NoError(f, err)
	shortEPK, err := asn1.Marshal(Signature{ProfileID: sig.ProfileID, EphemAlgID: sig.EphemAlgID, EPK: sig.EPK[1:], NymRH: sig.NymRH, Pres: sig.Pres, EphemSig: sig.EphemSig})
	require.NoError(f, err)
	extra, err := asn1.Marshal(struct {
		A, B          int
		C, D, E, F, G []byte
	}{sig.ProfileID, sig.EphemAlgID, sig.EPK, sig.NymRH, sig.Pres, sig.EphemSig, []byte{0}})
	require.NoError(f, err)
	for _, sigma := range [][]byte{badAlg, shortEPK, extra} {
		f.Add(s.id, s.ai, sigma)
	}
	for _, id := range variants(s.id) {
		f.Add(id, s.ai, s.sig)
	}
	for _, ai := range variants(s.ai) {
		f.Add(s.id, ai, s.sig)
	}
	for _, sig := range variants(s.sig) {
		f.Add(s.id, s.ai, sig)
	}
	f.Fuzz(func(t *testing.T, id, ai, sig []byte) {
		ctx := context.Background()
		if v, err := des.DeserializeVerifier(ctx, id); err == nil {
			_ = v.Verify(s.msg, sig)
		}
		_, _ = DeserializeAuditInfo(ai)
		_ = des.MatchIdentity(ctx, id, ai)
		_, _ = des.DeserializeAuditInfo(ctx, id, ai)
		_, _ = des.Info(ctx, id, ai)
	})
}

func FuzzDeserializeAuditInfo(f *testing.F) {
	s := newFuzzSeeds(f)
	for _, ai := range variants(s.ai) {
		f.Add(ai)
	}
	if parsed, err := DeserializeAuditInfo(s.ai); err == nil {
		if jsonAI, err := json.Marshal(parsed); err == nil {
			f.Add(jsonAI)
		}
	}
	f.Add([]byte("{}"))
	f.Add([]byte(`{"version":1,"eid":"a","EID":"b"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ai, err := DeserializeAuditInfo(raw)
		if err != nil {
			return
		}
		// canonical: what is accepted re-encodes to the input in its own format
		var again []byte
		if isAuditInfoBinary(raw) {
			again, err = ai.Bytes()
		} else {
			again, err = json.Marshal(ai)
		}
		require.NoError(t, err)
		require.Equal(t, raw, again)
	})
}

func FuzzSignerInfoDecode(f *testing.F) {
	s := newFuzzSeeds(f)
	for _, info := range variants(s.info) {
		f.Add(s.id, info)
	}
	for _, id := range variants(s.id) {
		f.Add(id, s.info)
	}
	f.Add([]byte{}, []byte("{}"))
	f.Fuzz(func(t *testing.T, id, raw []byte) {
		info, err := decodeSignerInfo(raw)
		if err != nil {
			return
		}
		// canonical: what is accepted re-encodes to the input
		again, err := json.Marshal(info)
		require.NoError(t, err)
		require.Equal(t, raw, again)

		var adBuf [32]byte
		ad := signerInfoADInto(&adBuf, id, info.ProfileID, info.EphemAlgID, info.EPK, info.NymRH, info.Pres)
		var seed [32]byte
		if err := s.w.km.openESKInto(&seed, ad, info.EncESK); err != nil {
			return
		}
		defer clear(seed[:])

		// any ciphertext authenticated under this wallet's siKey must derive info.EPK
		derivedEPK, err := ephem.PublicKeyFromSeed(info.EphemAlgID, seed[:])
		require.NoError(t, err)
		require.Equal(t, info.EPK, derivedEPK)
	})
}

func FuzzNewConfigFromRaw(f *testing.F) {
	s := newFuzzSeeds(f)
	for _, c := range variants(s.conf) {
		f.Add(c)
	}
	for _, c := range variants(s.remoteConfRaw) {
		f.Add(c)
	}
	f.Add([]byte(`{"version":1,"VERSION":2}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = NewConfigFromRaw(s.w.ipk, raw)
	})
}

func FuzzUnmarshalSignature(f *testing.F) {
	s := newFuzzSeeds(f)
	for _, sig := range variants(s.sig) {
		f.Add(sig)
	}
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x80, 0x00, 0x00})
	f.Add([]byte{0x30, 0x81, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		sig, err := unmarshalSignature(raw)
		if err != nil {
			return
		}
		// Canonical DER invariant: every accepted signature re-encodes identically.
		again, err := marshalSignature(sig)
		require.NoError(t, err)
		require.Equal(t, raw, again)
	})
}
