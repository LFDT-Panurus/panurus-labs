/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func BenchmarkPQIdemix(b *testing.B) {
	w := newTestWallet(b, "alice")
	ctx := context.Background()

	var d any
	b.Run("Identity", func(b *testing.B) {
		for range b.N {
			desc, err := w.km.Identity(ctx, nil)
			require.NoError(b, err)
			d = desc
		}
	})
	desc, err := w.km.Identity(ctx, nil)
	require.NoError(b, err)
	_ = d

	msg := []byte("m")
	sigma, err := desc.Signer.Sign(msg)
	require.NoError(b, err)
	b.Run("Sign", func(b *testing.B) {
		for range b.N {
			sigma, err = desc.Signer.Sign(msg)
			require.NoError(b, err)
		}
	})
	b.Logf("sizes: identity=%dB signature=%dB auditinfo=%dB signerinfo=%dB",
		len(desc.Identity), len(sigma), len(desc.AuditInfo), len(desc.SignerInfo))

	b.Run("VerifyCold", func(b *testing.B) {
		des, err := NewDeserializer(w.ipk, WithPresCacheCapacity(0))
		require.NoError(b, err)
		b.Cleanup(des.Close)
		v, err := des.DeserializeVerifier(ctx, desc.Identity)
		require.NoError(b, err)
		b.ResetTimer()
		for range b.N {
			require.NoError(b, v.Verify(msg, sigma))
		}
	})

	b.Run("VerifyCached", func(b *testing.B) {
		des, err := NewDeserializer(w.ipk)
		require.NoError(b, err)
		b.Cleanup(des.Close)
		v, err := des.DeserializeVerifier(ctx, desc.Identity)
		require.NoError(b, err)
		// warm up presentation cache
		require.NoError(b, v.Verify(msg, sigma))
		b.ResetTimer()
		for range b.N {
			require.NoError(b, v.Verify(msg, sigma))
		}
	})

	b.Run("MatchIdentityCold", func(b *testing.B) {
		des, err := NewDeserializer(w.ipk, WithPresCacheCapacity(0))
		require.NoError(b, err)
		b.Cleanup(des.Close)
		b.ResetTimer()
		for range b.N {
			require.NoError(b, des.MatchIdentity(ctx, desc.Identity, desc.AuditInfo))
		}
	})

	b.Run("MatchIdentityCached", func(b *testing.B) {
		des, err := NewDeserializer(w.ipk)
		require.NoError(b, err)
		b.Cleanup(des.Close)
		// warm up presentation cache
		require.NoError(b, des.MatchIdentity(ctx, desc.Identity, desc.AuditInfo))
		b.ResetTimer()
		for range b.N {
			require.NoError(b, des.MatchIdentity(ctx, desc.Identity, desc.AuditInfo))
		}
	})
}
