/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"context"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func BenchmarkPQIdemix(b *testing.B) {
	w := newTestWallet(b, "alice")
	ctx := context.Background()

	var d any
	b.Run("Identity", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			desc, err := w.km.Identity(ctx, nil)
			require.NoError(b, err)
			d = desc
		}
	})
	_ = d

	// Pre-generate a pool of distinct single-use pseudonyms in parallel so
	// every benchmark cycles across distinct identities and signatures.
	const poolSize = 64
	type sample struct {
		identity  []byte
		auditInfo []byte
		sigma     []byte
		signer    *Signer
	}
	msg := []byte("m")
	samples := make([]sample, poolSize)
	errs := make([]error, poolSize)
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(runtime.NumCPU(), 1))
	for i := range poolSize {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			desc, err := w.km.Identity(ctx, nil)
			if err != nil {
				errs[i] = err

				return
			}
			sigma, err := desc.Signer.Sign(msg)
			if err != nil {
				errs[i] = err

				return
			}
			w.store.put(desc.Identity, desc.SignerInfo)
			samples[i] = sample{
				identity:  desc.Identity,
				auditInfo: desc.AuditInfo,
				sigma:     sigma,
				signer:    desc.Signer.(*Signer),
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(b, err)
	}
	b.Logf("sizes: identity=%dB signature=%dB auditinfo=%dB",
		len(samples[0].identity), len(samples[0].sigma), len(samples[0].auditInfo))

	// SpendSign reflects the real single-use UTXO spend path in Panurus/zkatsnark:
	// cold DeserializeSignerNoProbe followed by a single Sign.
	b.Run("SpendSign", func(b *testing.B) {
		b.ReportAllocs()
		for i := range b.N {
			s := &samples[i%poolSize]
			signer, err := w.km.DeserializeSignerNoProbe(ctx, s.identity)
			require.NoError(b, err)
			_, err = signer.Sign(msg)
			require.NoError(b, err)
		}
	})

	b.Run("DeserializeSigner", func(b *testing.B) {
		b.ReportAllocs()
		for i := range b.N {
			s := &samples[i%poolSize]
			_, err := w.km.DeserializeSignerNoProbe(ctx, s.identity)
			require.NoError(b, err)
		}
	})

	b.Run("Sign", func(b *testing.B) {
		b.ReportAllocs()
		for i := range b.N {
			s := &samples[i%poolSize]
			_, err := s.signer.Sign(msg)
			require.NoError(b, err)
		}
	})

	// Verify reflects the real Endorser/Validator path: DeserializeVerifier + Verify.
	b.Run("Verify", func(b *testing.B) {
		des, err := NewDeserializer(w.ipk)
		require.NoError(b, err)
		b.Cleanup(des.Close)
		b.ReportAllocs()
		b.ResetTimer()
		for i := range b.N {
			s := &samples[i%poolSize]
			v, err := des.DeserializeVerifier(ctx, s.identity)
			require.NoError(b, err)
			require.NoError(b, v.Verify(msg, s.sigma))
		}
	})

	// MatchIdentity reflects cold Auditor identity-to-audit-info verification.
	b.Run("MatchIdentity", func(b *testing.B) {
		des, err := NewDeserializer(w.ipk)
		require.NoError(b, err)
		b.Cleanup(des.Close)
		b.ReportAllocs()
		b.ResetTimer()
		for i := range b.N {
			s := &samples[i%poolSize]
			require.NoError(b, des.MatchIdentity(ctx, s.identity, s.auditInfo))
		}
	})
}
