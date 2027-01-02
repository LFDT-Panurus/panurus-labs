/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	benchmark2 "github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/internal/benchmark"
	"github.com/stretchr/testify/require"
)

type parallelBenchSample struct {
	identity  []byte
	auditInfo []byte
	sigma     []byte
	signer    *Signer
}

func generateParallelSamples(t *testing.T, w *testWallet, msg []byte) []parallelBenchSample {
	t.Helper()
	n := benchmark2.SetupSamples()
	if n == 0 {
		n = 256
	}
	samples := make([]parallelBenchSample, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(runtime.NumCPU(), 1))
	for i := range n {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			id, err := w.km.Identity(t.Context(), nil)
			if err != nil {
				errs[i] = err

				return
			}
			sigma, err := id.Signer.Sign(msg)
			if err != nil {
				errs[i] = err

				return
			}
			w.store.put(id.Identity, id.SignerInfo)
			samples[i] = parallelBenchSample{
				identity:  id.Identity,
				auditInfo: id.AuditInfo,
				sigma:     sigma,
				signer:    id.Signer.(*Signer),
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}

	return samples
}

// BenchmarkKmIdentity benchmarks single-threaded identity creation.
func BenchmarkKmIdentity(b *testing.B) {
	b.ReportAllocs()
	w := newTestWallet(b, "alice")
	for b.Loop() {
		_, err := w.km.Identity(b.Context(), nil)
		require.NoError(b, err)
	}
}

// TestParallelBenchmarkPQIdemixKMIdentity benchmarks fresh single-use identity
// creation in parallel using the Panurus benchmark framework.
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

// TestParallelBenchmarkPQIdemixSpendSign benchmarks the real single-use spend
// signing path in Panurus/zkatsnark: cold DeserializeSignerNoProbe + 1x Sign.
func TestParallelBenchmarkPQIdemixSpendSign(t *testing.T) {
	w := newTestWallet(t, "alice")
	msg := []byte("hello world")
	samples := generateParallelSamples(t, w, msg)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	var cursor atomic.Uint64
	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() *parallelBenchSample {
			idx := cursor.Add(1) - 1

			return &samples[idx%uint64(len(samples))]
		},
		func(s *parallelBenchSample) error {
			signer, err := w.km.DeserializeSignerNoProbe(t.Context(), s.identity)
			if err != nil {
				return err
			}
			_, err = signer.Sign(msg)

			return err
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixSign benchmarks Sign in parallel (decrypt,
// expand, check EPK, sign, and wipe per call; excludes DeserializeSigner).
func TestParallelBenchmarkPQIdemixSign(t *testing.T) {
	w := newTestWallet(t, "alice")
	msg := []byte("hello world")
	samples := generateParallelSamples(t, w, msg)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	var cursor atomic.Uint64
	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() *parallelBenchSample {
			idx := cursor.Add(1) - 1

			return &samples[idx%uint64(len(samples))]
		},
		func(s *parallelBenchSample) error {
			_, err := s.signer.Sign(msg)

			return err
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixVerify benchmarks end-to-end single-verify
// Endorser/Validator verification (DeserializeVerifier + Verify) in parallel.
func TestParallelBenchmarkPQIdemixVerify(t *testing.T) {
	w := newTestWallet(t, "alice")
	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	msg := []byte("hello world")
	samples := generateParallelSamples(t, w, msg)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	var cursor atomic.Uint64
	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() *parallelBenchSample {
			idx := cursor.Add(1) - 1

			return &samples[idx%uint64(len(samples))]
		},
		func(s *parallelBenchSample) error {
			v, err := des.DeserializeVerifier(t.Context(), s.identity)
			if err != nil {
				return err
			}

			return v.Verify(msg, s.sigma)
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixDeserializeSigner benchmarks cold signer
// deserialization (decode SignerInfo + AES-GCM ownership check) in parallel.
func TestParallelBenchmarkPQIdemixDeserializeSigner(t *testing.T) {
	w := newTestWallet(t, "alice")
	msg := []byte("hello world")
	samples := generateParallelSamples(t, w, msg)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	var cursor atomic.Uint64
	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() *parallelBenchSample {
			idx := cursor.Add(1) - 1

			return &samples[idx%uint64(len(samples))]
		},
		func(s *parallelBenchSample) error {
			_, err := w.km.DeserializeSignerNoProbe(t.Context(), s.identity)

			return err
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}

// TestParallelBenchmarkPQIdemixMatchIdentity benchmarks cold MatchIdentity in parallel.
func TestParallelBenchmarkPQIdemixMatchIdentity(t *testing.T) {
	w := newTestWallet(t, "alice")
	des, err := NewDeserializer(w.ipk)
	require.NoError(t, err)
	t.Cleanup(des.Close)

	msg := []byte("hello world")
	samples := generateParallelSamples(t, w, msg)

	workers, err := benchmark2.Workers(runtime.NumCPU())
	require.NoError(t, err)

	var cursor atomic.Uint64
	r := benchmark2.RunBenchmark(
		benchmark2.NewConfig(workers[0], benchmark2.Duration(), 3*time.Second),
		func() *parallelBenchSample {
			idx := cursor.Add(1) - 1

			return &samples[idx%uint64(len(samples))]
		},
		func(s *parallelBenchSample) error {
			return des.MatchIdentity(t.Context(), s.identity, s.auditInfo)
		},
	)
	require.Zero(t, r.ErrorCount, "benchmark operations failed")
	r.Print()
}
