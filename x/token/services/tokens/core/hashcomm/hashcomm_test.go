/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package hashcomm_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	"github.com/LFDT-Panurus/panurus/token/services/tokens"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMetadata(t *testing.T, typ string, value uint64) *hashcomm.Metadata {
	t.Helper()
	md, err := hashcomm.NewMetadata("USD", value)
	require.NoError(t, err)
	md.Type = token.Type(typ)

	return md
}

func TestCommitKnownAnswer(t *testing.T) {
	// the encoding is fixed: label, type, value and bf, each prefixed by its 4-byte length
	bf := bytes.Repeat([]byte{7}, hashcomm.RandomnessSize)
	md := &hashcomm.Metadata{Type: "USD", Value: 258, BF: bf}
	want := sha256.New()
	want.Write([]byte{0, 0, 0, 18})
	want.Write([]byte("cfabtoken.token.v1"))
	want.Write([]byte{0, 0, 0, 3})
	want.Write([]byte("USD"))
	want.Write([]byte{0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 1, 2})
	want.Write([]byte{0, 0, 0, 32})
	want.Write(bf)

	got, err := hashcomm.Commit(md)
	require.NoError(t, err)
	assert.Equal(t, want.Sum(nil), got)
}

func TestCommitIsBindingToEveryField(t *testing.T) {
	base := newMetadata(t, "USD", 10)
	c, err := hashcomm.Commit(base)
	require.NoError(t, err)
	require.NoError(t, hashcomm.Verify(c, base))

	otherBF := base.Clone()
	otherBF.BF[0] ^= 1
	tests := map[string]*hashcomm.Metadata{
		"type":  {Type: token.Type("EUR"), Value: 10, BF: base.BF},
		"value": {Type: "USD", Value: 11, BF: base.BF},
		"bf":    otherBF,
		// moving a byte from the type to the value must not give the same digest
		"type/value boundary": {Type: "USD\x00", Value: 10, BF: base.BF},
	}
	for name, md := range tests {
		t.Run(name, func(t *testing.T) {
			require.Error(t, hashcomm.Verify(c, md))
		})
	}
}

func TestIssuerIsNotCommitted(t *testing.T) {
	md := newMetadata(t, "USD", 5)
	c, err := hashcomm.Commit(md)
	require.NoError(t, err)
	md.Issuer = []byte("issuer")
	require.NoError(t, hashcomm.Verify(c, md))
}

func TestVerifyRejectsMalformed(t *testing.T) {
	md := newMetadata(t, "USD", 5)
	c, err := hashcomm.Commit(md)
	require.NoError(t, err)

	require.Error(t, hashcomm.Verify(nil, md))
	require.Error(t, hashcomm.Verify(c[:31], md))
	require.Error(t, hashcomm.Verify(append(bytes.Clone(c), 0), md))
	require.Error(t, hashcomm.Verify(c, nil))
	require.Error(t, hashcomm.Verify(c, &hashcomm.Metadata{Type: "USD", Value: 5, BF: md.BF[:31]}))
	require.Error(t, hashcomm.Verify(c, &hashcomm.Metadata{Value: 5, BF: md.BF}))
}

func TestHidingNeedsFreshRandomness(t *testing.T) {
	a, err := hashcomm.NewMetadata("USD", 5)
	require.NoError(t, err)
	b, err := hashcomm.NewMetadata("USD", 5)
	require.NoError(t, err)
	ca, err := hashcomm.Commit(a)
	require.NoError(t, err)
	cb, err := hashcomm.Commit(b)
	require.NoError(t, err)
	assert.NotEqual(t, a.BF, b.BF)
	assert.NotEqual(t, ca, cb)
}

func TestDigestDomainSeparation(t *testing.T) {
	assert.NotEqual(t, hashcomm.Digest("a", []byte("x")), hashcomm.Digest("b", []byte("x")))
	assert.NotEqual(t, hashcomm.Digest("a", []byte("xy")), hashcomm.Digest("a", []byte("x"), []byte("y")))
}

func TestMetadataRoundTrip(t *testing.T) {
	md := newMetadata(t, "USD", 42)
	md.Issuer = []byte("issuer")
	raw, err := md.Serialize()
	require.NoError(t, err)

	typed, err := hashcomm.UnmarshalTypedMetadata(raw)
	require.NoError(t, err)
	assert.Equal(t, hashcomm.Type, typed.Type)

	got := &hashcomm.Metadata{}
	require.NoError(t, got.Deserialize(raw))
	assert.Equal(t, md, got)

	// an empty issuer is nil after a round trip
	md.Issuer = nil
	raw, err = md.Serialize()
	require.NoError(t, err)
	require.NoError(t, got.Deserialize(raw))
	assert.Nil(t, got.Issuer)
	assert.True(t, md.Equal(got))
}

func TestMetadataDeserializeRejects(t *testing.T) {
	md := newMetadata(t, "USD", 42)
	good, err := md.Serialize()
	require.NoError(t, err)
	typed, err := hashcomm.UnmarshalTypedMetadata(good)
	require.NoError(t, err)

	wrap := func(typ int32, raw []byte) []byte {
		out, err := tokens.WrapMetadataWithType(typ, raw)
		require.NoError(t, err)

		return out
	}
	shortBF := &hashcomm.Metadata{Type: "USD", Value: 1, BF: make([]byte, 31)}
	_, err = shortBF.Serialize()
	require.Error(t, err)

	tests := map[string][]byte{
		"empty":           nil,
		"garbage":         {1, 2, 3},
		"trailing":        append(bytes.Clone(good), 0),
		"other type":      wrap(2, typed.Metadata),
		"fabtoken type":   wrap(1, typed.Metadata),
		"empty payload":   wrap(hashcomm.Type, nil),
		"bad version":     wrap(hashcomm.Type, append([]byte{9}, typed.Metadata[1:]...)),
		"truncated":       wrap(hashcomm.Type, typed.Metadata[:len(typed.Metadata)-1]),
		"trailing inside": wrap(hashcomm.Type, append(bytes.Clone(typed.Metadata), 0)),
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			require.Error(t, (&hashcomm.Metadata{}).Deserialize(raw))
		})
	}
}

func TestTokenRoundTrip(t *testing.T) {
	md := newMetadata(t, "USD", 42)
	c, err := hashcomm.Commit(md)
	require.NoError(t, err)

	tok := &hashcomm.Token{Owner: []byte("owner"), Data: c}
	raw, err := tok.Serialize()
	require.NoError(t, err)
	typed, err := hashcomm.UnmarshalTypedToken(raw)
	require.NoError(t, err)
	assert.Equal(t, hashcomm.Type, typed.Type)

	got := &hashcomm.Token{}
	require.NoError(t, got.Deserialize(raw))
	assert.Equal(t, tok, got)
	assert.False(t, got.IsRedeem())
	assert.Equal(t, []byte("owner"), got.GetOwner())

	redeem := &hashcomm.Token{Data: c}
	raw, err = redeem.Serialize()
	require.NoError(t, err)
	require.NoError(t, got.Deserialize(raw))
	assert.True(t, got.IsRedeem())
}

func TestTokenRejects(t *testing.T) {
	c := bytes.Repeat([]byte{1}, hashcomm.DigestSize)
	good, err := (&hashcomm.Token{Owner: []byte("o"), Data: c}).Serialize()
	require.NoError(t, err)
	typed, err := hashcomm.UnmarshalTypedToken(good)
	require.NoError(t, err)
	wrap := func(typ int32, raw []byte) []byte {
		out, err := tokens.WrapWithType(typ, raw)
		require.NoError(t, err)

		return out
	}

	for name, tok := range map[string]*hashcomm.Token{
		"nil data":     {Owner: []byte("o")},
		"short data":   {Owner: []byte("o"), Data: c[:31]},
		"long data":    {Owner: []byte("o"), Data: append(bytes.Clone(c), 0)},
		"long owner":   {Owner: make([]byte, hashcomm.MaxFieldLength+1), Data: c},
		"nil receiver": nil,
	} {
		t.Run("serialize "+name, func(t *testing.T) {
			_, err := tok.Serialize()
			require.Error(t, err)
		})
	}

	for name, raw := range map[string][]byte{
		"empty":         nil,
		"trailing":      append(bytes.Clone(good), 0),
		"comm type":     wrap(2, typed.Token),
		"fabtoken type": wrap(1, typed.Token),
		"bad version":   wrap(hashcomm.Type, append([]byte{9}, typed.Token[1:]...)),
		"truncated":     wrap(hashcomm.Type, typed.Token[:len(typed.Token)-1]),
		"inner trail":   wrap(hashcomm.Type, append(bytes.Clone(typed.Token), 0)),
		"short data":    wrap(hashcomm.Type, []byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0}),
	} {
		t.Run("deserialize "+name, func(t *testing.T) {
			require.Error(t, (&hashcomm.Token{}).Deserialize(raw))
		})
	}
	var nilTok *hashcomm.Token
	require.Error(t, nilTok.Deserialize(good))
}

// TestTokenRejectsNonCanonicalEncoding pins the seed from the nightly fuzz run for #28
// (FuzzTokenDeserialize/2dd0f355f8bea51a). The typed wrapper tolerates a sequence whose
// declared length is longer than its payload, so this input decodes to a token that
// re-encodes to different bytes. One token must have exactly one encoding.
func TestTokenRejectsNonCanonicalEncoding(t *testing.T) {
	seed := []byte{0x30, 0x30, 0x02, 0x01, 0x03, 0x04, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x01, 0x30, 0x00, 0x00, 0x00, 0x20}
	seed = append(seed, bytes.Repeat([]byte{0x30}, 33)...)
	require.Len(t, seed, 50)

	err := (&hashcomm.Token{}).Deserialize(seed)
	require.ErrorContains(t, err, "non-canonical")

	// The check sits in the wrapper, so a direct caller of UnmarshalTypedToken is covered too.
	_, err = hashcomm.UnmarshalTypedToken(seed)
	require.ErrorContains(t, err, "non-canonical")

	// The canonical encoding of the same token is still accepted and round trips.
	canonical := append([]byte{0x30, 0x2f, 0x02, 0x01, 0x03, 0x04, 0x2a, 0x01, 0x00, 0x00, 0x00, 0x01, 0x30, 0x00, 0x00, 0x00, 0x20}, bytes.Repeat([]byte{0x30}, 32)...)
	tok := &hashcomm.Token{}
	require.NoError(t, tok.Deserialize(canonical))
	out, err := tok.Serialize()
	require.NoError(t, err)
	require.Equal(t, canonical, out)
}

func TestToClear(t *testing.T) {
	md := newMetadata(t, "USD", 42)
	c, err := hashcomm.Commit(md)
	require.NoError(t, err)
	tok := &hashcomm.Token{Owner: []byte("owner"), Data: c}

	clear, err := hashcomm.ToClear(tok, md, "0x2a")
	require.NoError(t, err)
	assert.Equal(t, "USD", string(clear.Type))
	assert.Equal(t, "0x2a", clear.Quantity)
	assert.Equal(t, []byte("owner"), clear.Owner)

	wrong := md.Clone()
	wrong.Value = 43
	_, err = hashcomm.ToClear(tok, wrong, "0x2b")
	require.Error(t, err)
}

func FuzzMetadataDeserialize(f *testing.F) {
	md := &hashcomm.Metadata{Type: "USD", Value: 1, BF: bytes.Repeat([]byte{1}, hashcomm.RandomnessSize), Issuer: []byte("i")}
	good, err := md.Serialize()
	require.NoError(f, err)
	f.Add(good)
	f.Add([]byte{})
	f.Add(good[:len(good)/2])
	f.Add(append(bytes.Clone(good), 0))
	f.Fuzz(func(t *testing.T, in []byte) {
		m := &hashcomm.Metadata{}
		if err := m.Deserialize(in); err != nil {
			return
		}
		// what is accepted is valid and has one canonical encoding
		require.NoError(t, m.Validate())
		out, err := m.Serialize()
		require.NoError(t, err)
		require.Equal(t, in, out)
	})
}

func FuzzTokenDeserialize(f *testing.F) {
	tok := &hashcomm.Token{Owner: []byte("o"), Data: bytes.Repeat([]byte{1}, hashcomm.DigestSize)}
	good, err := tok.Serialize()
	require.NoError(f, err)
	f.Add(good)
	f.Add([]byte{})
	f.Add(good[:len(good)/2])
	f.Add(append(bytes.Clone(good), 0))
	f.Fuzz(func(t *testing.T, in []byte) {
		got := &hashcomm.Token{}
		if err := got.Deserialize(in); err != nil {
			return
		}
		require.NoError(t, got.Validate())
		out, err := got.Serialize()
		require.NoError(t, err)
		require.Equal(t, in, out)
	})
}
