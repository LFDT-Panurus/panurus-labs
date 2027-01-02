// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/cs"
	"github.com/stretchr/testify/require"
)

func makeValidAction(inVals, outVals []uint64, pubDelta uint64) (*PublicInputs, *Witness) {
	var tt, tr, ah [32]byte
	for i := range 32 {
		tt[i] = byte(0x10 + i)
		tr[i] = byte(0x50 + i)
		ah[i] = byte(0x90 + i)
	}
	inRand := make([][32]byte, len(inVals))
	cmIn := make([][32]byte, len(inVals))
	for i, v := range inVals {
		for k := range 32 {
			inRand[i][k] = byte(0x20 + i*13 + k)
		}
		cmIn[i] = NoteCommitmentBytes(v, tt, inRand[i])
	}
	outRand := make([][32]byte, len(outVals))
	cmOut := make([][32]byte, len(outVals))
	for j, v := range outVals {
		for k := range 32 {
			outRand[j][k] = byte(0x60 + j*17 + k)
		}
		cmOut[j] = NoteCommitmentBytes(v, tt, outRand[j])
	}
	pub := &PublicInputs{
		CommitmentsIn:    cmIn,
		CommitmentsOut:   cmOut,
		TypeCommitment:   TypeCommitmentBytes(tt, tr),
		PublicValueDelta: pubDelta,
		ActionHash:       ah,
	}
	wit := &Witness{
		InValues:  append([]uint64(nil), inVals...),
		InRand:    inRand,
		OutValues: append([]uint64(nil), outVals...),
		OutRand:   outRand,
		TokenType: tt,
		TypeRand:  tr,
	}

	return pub, wit
}

func TestActionCircuit2x2AndIssueEndToEnd(t *testing.T) {
	// 1. Full 2x2 transfer at production parameters (rate 1/8, 128-bit security).
	b2x2, err := NewBundle(2, 2, 64, DefaultLogInvRate, DefaultSecurityBits)
	require.NoError(t, err)
	t.Logf("ActionCircuit 2x2: nAnd=%d nZero=%d nPriv=%d nInOut=%d outerMuls=%d",
		len(b2x2.Circuit.Inner.CS.AndConstraints),
		len(b2x2.Circuit.Inner.CS.ZeroConstraints),
		b2x2.Circuit.Inner.CS.NPrivate,
		b2x2.Circuit.Inner.CS.NInOut,
		len(b2x2.Verifier.Outer.MulConstraints))

	pub, wit := makeValidAction([]uint64{700, 300}, []uint64{600, 400}, 0)
	proof, err := b2x2.Prove(pub, wit, rand.Reader)
	require.NoError(t, err)
	t.Logf("ActionCircuit 2x2 proof size: %d bytes", len(proof))
	require.NoError(t, b2x2.Verify(pub, proof))

	// 2. Pure issuance (snarkIn=0, out=2, PublicValueDelta=1000).
	bIssue, err := NewBundle(0, 2, 64, 1, 96)
	require.NoError(t, err)
	pubI, witI := makeValidAction(nil, []uint64{650, 350}, 1000)
	proofI, err := bIssue.Prove(pubI, witI, rand.Reader)
	require.NoError(t, err)
	require.NoError(t, bIssue.Verify(pubI, proofI))
}

func TestActionCircuitNegativeSoundness(t *testing.T) {
	b2x2, err := NewBundle(2, 2, 64, 1, 96)
	require.NoError(t, err)

	// N1: Unbalanced values.
	pub1, wit1 := makeValidAction([]uint64{700, 300}, []uint64{600, 401}, 0)
	_, err = b2x2.Prove(pub1, wit1, rand.Reader)
	require.Error(t, err, "N1: unbalanced values must fail")

	// N2: mod 2^64 overflow attack: (2^64 - 1) + 2 = 2^64 + 1 == 1 (mod 2^64), out = [1, 0]?
	// Use out = [1, 1] and in = [2^64 - 1, 3] => sumIn = 2^64 + 2, sumOut = 2 (same mod 2^64!).
	pub2, wit2 := makeValidAction([]uint64{^uint64(0), 3}, []uint64{1, 1}, 0)
	_, err = b2x2.Prove(pub2, wit2, rand.Reader)
	require.Error(t, err, "N2: mod 2^64 overflow must fail 128-bit conservation")

	// N3: Balanced zero output.
	pub3, wit3 := makeValidAction([]uint64{100, 50}, []uint64{150, 0}, 0)
	_, err = b2x2.Prove(pub3, wit3, rand.Reader)
	require.Error(t, err, "N3: zero output value must fail AssertNonZero")

	// N4: MaxBits < 64 range-check overflow.
	b40, err := NewBundle(1, 1, 40, 1, 96)
	require.NoError(t, err)
	pub4, wit4 := makeValidAction([]uint64{uint64(1) << 40}, []uint64{uint64(1) << 40}, 0)
	_, err = b40.Prove(pub4, wit4, rand.Reader)
	require.Error(t, err, "N4: value >= 2^40 must fail MaxBits=40 range check")

	// Generate a valid proof for verifier-side negative checks N5..N7.
	pubOk, witOk := makeValidAction([]uint64{500, 500}, []uint64{250, 750}, 0)
	proofOk, err := b2x2.Prove(pubOk, witOk, rand.Reader)
	require.NoError(t, err)
	require.NoError(t, b2x2.Verify(pubOk, proofOk))

	// N5: Tampered ActionHash.
	pubBadAH := *pubOk
	pubBadAH.ActionHash[31] ^= 0x01
	require.Error(t, b2x2.Verify(&pubBadAH, proofOk), "N5: tampered ActionHash must be rejected")

	// N6: Cross-relation relation_tag replay (2x2 maxBits=64 proof verified against 2x2 maxBits=40).
	b2x2_40, err := NewBundle(2, 2, 40, 1, 96)
	require.NoError(t, err)
	require.NotEqual(t, b2x2.Verifier.RelationTag, b2x2_40.Verifier.RelationTag)
	require.Error(t, b2x2_40.Verify(pubOk, proofOk), "N6: cross-relation replay must be rejected")

	// N7: Tampered proof byte AND trailing advice byte.
	badProof := append([]byte(nil), proofOk...)
	badProof[len(badProof)/3] ^= 0x80
	require.Error(t, b2x2.Verify(pubOk, badProof), "N7a: tampered proof byte must be rejected")

	trailing := append(append([]byte(nil), proofOk...), 0x00)
	require.Error(t, b2x2.Verify(pubOk, trailing), "N7b: trailing advice byte must be rejected")
}

func TestArityCacheConcurrentAndBounded(t *testing.T) {
	cache := NewArityCache(3)
	key := ArityKey{SnarkIn: 1, Out: 1, MaxBits: 64, LogInvRate: 1, SecurityBits: 96}

	var wg sync.WaitGroup
	bundles := make([]*Bundle, 8)
	errs := make([]error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			bundles[idx], errs[idx] = cache.GetOrBuild(key)
		}(i)
	}
	wg.Wait()
	for i := range 8 {
		require.NoError(t, errs[i])
	}
	for i := 1; i < 8; i++ {
		require.Same(t, bundles[0], bundles[i], "singleflight must return identical bundle")
	}

	// Add 3 non-pinned arities to trigger FIFO eviction while (1,1) stays pinned.
	for _, out := range []int{3, 4, 5} {
		_, err := cache.GetOrBuild(ArityKey{SnarkIn: 1, Out: out, MaxBits: 64, LogInvRate: 1, SecurityBits: 96})
		require.NoError(t, err)
	}
	require.LessOrEqual(t, cache.Len(), 3)
}

func TestExportActionProofForRust(t *testing.T) {
	dir := os.Getenv("BINIUS64_ACTION_EXPORT_DIR")
	if dir == "" {
		t.Skip("set BINIUS64_ACTION_EXPORT_DIR to export pure-Go ActionCircuit proof for Rust verification")
	}
	b2x2, err := NewBundle(2, 2, 64, DefaultLogInvRate, DefaultSecurityBits)
	require.NoError(t, err)
	pub, wit := makeValidAction([]uint64{700, 300}, []uint64{600, 400}, 0)
	proof, err := b2x2.Prove(pub, wit, rand.Reader)
	require.NoError(t, err)
	require.NoError(t, b2x2.Verify(pub, proof))

	require.NoError(t, os.MkdirAll(dir, 0o750)) //nolint:gosec // test-only export dir from env
	vkBytes := cs.MarshalZKVerifierV2(b2x2.Circuit.Inner.CS, DefaultLogInvRate, DefaultSecurityBits)
	pubWords, err := b2x2.Circuit.PackPublicInputs(pub)
	require.NoError(t, err)
	pubBytes := make([]byte, 8*len(pubWords))
	for i, w := range pubWords {
		binary.LittleEndian.PutUint64(pubBytes[8*i:8*i+8], w)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vk.bin"), vkBytes, 0o600))   //nolint:gosec // test-only export dir from env
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pub.bin"), pubBytes, 0o600)) //nolint:gosec // test-only export dir from env
	require.NoError(t, os.WriteFile(filepath.Join(dir, "proof.bin"), proof, 0o600))  //nolint:gosec // test-only export dir from env
}

func BenchmarkAction2x2Prove(b *testing.B) {
	bnd, err := NewBundle(2, 2, 64, DefaultLogInvRate, DefaultSecurityBits)
	require.NoError(b, err)
	pub, wit := makeValidAction([]uint64{700, 300}, []uint64{600, 400}, 0)
	b.ResetTimer()
	for range b.N {
		proof, err := bnd.Prove(pub, wit, rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		_ = proof
	}
}

func BenchmarkAction2x2Verify(b *testing.B) {
	bnd, err := NewBundle(2, 2, 64, DefaultLogInvRate, DefaultSecurityBits)
	require.NoError(b, err)
	pub, wit := makeValidAction([]uint64{700, 300}, []uint64{600, 400}, 0)
	proof, err := bnd.Prove(pub, wit, rand.Reader)
	require.NoError(b, err)
	b.ResetTimer()
	for range b.N {
		if err := bnd.Verify(pub, proof); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAction2x2ThroughputSweep(b *testing.B) {
	bnd, err := NewBundle(2, 2, 64, DefaultLogInvRate, DefaultSecurityBits)
	require.NoError(b, err)
	pub, wit := makeValidAction([]uint64{700, 300}, []uint64{600, 400}, 0)
	for _, workers := range []int{1, 2, 4, 8} {
		b.Run("W="+string(rune('0'+workers)), func(b *testing.B) { //nolint:gosec // workers in {1,2,4,8}
			var count atomic.Int64
			stop := make(chan struct{})
			var wg sync.WaitGroup
			start := time.Now()
			for range workers {
				wg.Go(func() {
					for {
						select {
						case <-stop:
							return
						default:
							if _, err := bnd.Prove(pub, wit, rand.Reader); err != nil {
								b.Error(err)

								return
							}
							count.Add(1)
						}
					}
				})
			}
			time.Sleep(3 * time.Second)
			close(stop)
			wg.Wait()
			elapsed := time.Since(start).Seconds()
			n := count.Load()
			b.ReportMetric(float64(n)/elapsed, "proofs/s")
		})
	}
}
