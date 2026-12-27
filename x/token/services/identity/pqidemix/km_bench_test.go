/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"context"
	"math/rand"
	"runtime"
	"testing"
	"time"

	"github.com/LFDT-Panurus/panurus/token/driver"
	benchmark2 "github.com/LFDT-Panurus/panurus/token/services/benchmark"
	"github.com/stretchr/testify/require"
)

// BenchmarkKmIdentity benchmarks single-threaded identity creation.
func BenchmarkKmIdentity(b *testing.B) {
	b.ReportAllocs()
	w := newTestWallet(b, "alice")
	for b.Loop() {
		_, err := w.km.Identity(b.Context(), nil)
		require.NoError(b, err)
	}
}

// TestParallelBenchmarkPQIdemixKMIdentity benchmarks identity creation in parallel
// using the Panurus benchmark framework.
func TestParallelBenchmarkPQIdemixKMIdentity(t *testing.T) {
	w := newTestWallet(t, "alice")

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() *KeyManager { return w.km },
		func(km *KeyManager) error {
			_, err := km.Identity(t.Context(), nil)

			return err
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixSign benchmarks signing in parallel
// using the Panurus benchmark framework.
func TestParallelBenchmarkPQIdemixSign(t *testing.T) {
	w := newTestWallet(t, "alice")
	id, err := w.km.Identity(t.Context(), nil)
	require.NoError(t, err)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() driver.Signer { return id.Signer },
		func(s driver.Signer) error {
			_, err := s.Sign([]byte("hello world"))

			return err
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixVerifyCold benchmarks cold verification (no pres LRU cache)
// in parallel using the Panurus benchmark framework.
func TestParallelBenchmarkPQIdemixVerifyCold(t *testing.T) {
	benchmarkPQIdemixVerify(t, WithPresCacheCapacity(0))
}

// TestParallelBenchmarkPQIdemixVerifyCached benchmarks cached verification (default pres LRU cache)
// in parallel using the Panurus benchmark framework.
func TestParallelBenchmarkPQIdemixVerifyCached(t *testing.T) {
	benchmarkPQIdemixVerify(t)
}

func benchmarkPQIdemixVerify(t *testing.T, opts ...DeserializerOption) {
	t.Helper()
	w := newTestWallet(t, "alice")
	des, err := NewDeserializer(w.ipk, opts...)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	n := benchmark2.SetupSamples()
	if n == 0 {
		n = 128
	}
	type sample struct {
		verifier driver.Verifier
		sigma    []byte
	}
	samples := make([]sample, 0, n)
	for range n {
		id, err := w.km.Identity(t.Context(), nil)
		require.NoError(t, err)
		sigma, err := id.Signer.Sign([]byte("hello world"))
		require.NoError(t, err)
		v, err := des.DeserializeVerifier(t.Context(), id.Identity)
		require.NoError(t, err)
		samples = append(samples, sample{verifier: v, sigma: sigma})
	}

	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() sample { return samples[rand.Intn(len(samples))] },
		func(s sample) error {
			return s.verifier.Verify([]byte("hello world"), s.sigma)
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixDeserializeSigner benchmarks signer deserialization in parallel.
func TestParallelBenchmarkPQIdemixDeserializeSigner(t *testing.T) {
	benchmarkDeserializeSigner(t, func(ctx context.Context, km *KeyManager, raw []byte) error {
		_, err := km.DeserializeSigner(ctx, raw)

		return err
	})
}

// TestParallelBenchmarkPQIdemixDeserializeSignerNoProbe benchmarks probe-free signer deserialization in parallel.
func TestParallelBenchmarkPQIdemixDeserializeSignerNoProbe(t *testing.T) {
	benchmarkDeserializeSigner(t, func(ctx context.Context, km *KeyManager, raw []byte) error {
		_, err := km.DeserializeSignerNoProbe(ctx, raw)

		return err
	})
}

func benchmarkDeserializeSigner(t *testing.T, fn func(context.Context, *KeyManager, []byte) error) {
	t.Helper()
	w := newTestWallet(t, "alice")

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	n := benchmark2.SetupSamples()
	if n == 0 {
		n = 128
	}
	ids := make([][]byte, 0, n)
	for range n {
		id, err := w.km.Identity(t.Context(), nil)
		require.NoError(t, err)
		w.store.put(id.Identity, id.SignerInfo)
		ids = append(ids, id.Identity)
	}

	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() []byte { return ids[rand.Intn(len(ids))] },
		func(s []byte) error { return fn(t.Context(), w.km, s) },
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixMatchIdentityCold benchmarks cold MatchIdentity in parallel.
func TestParallelBenchmarkPQIdemixMatchIdentityCold(t *testing.T) {
	benchmarkMatchIdentity(t, WithPresCacheCapacity(0))
}

// TestParallelBenchmarkPQIdemixMatchIdentityCached benchmarks cached MatchIdentity in parallel.
func TestParallelBenchmarkPQIdemixMatchIdentityCached(t *testing.T) {
	benchmarkMatchIdentity(t)
}

func benchmarkMatchIdentity(t *testing.T, opts ...DeserializerOption) {
	t.Helper()
	w := newTestWallet(t, "alice")
	des, err := NewDeserializer(w.ipk, opts...)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	n := benchmark2.SetupSamples()
	if n == 0 {
		n = 128
	}
	type sample struct{ identity, auditInfo []byte }
	samples := make([]sample, 0, n)
	for range n {
		id, err := w.km.Identity(t.Context(), nil)
		require.NoError(t, err)
		samples = append(samples, sample{identity: id.Identity, auditInfo: id.AuditInfo})
	}

	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() sample { return samples[rand.Intn(len(samples))] },
		func(s sample) error {
			return des.MatchIdentity(t.Context(), s.identity, s.auditInfo)
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}
