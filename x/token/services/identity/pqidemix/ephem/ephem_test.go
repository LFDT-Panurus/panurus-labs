/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ephem

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAlgMetadata(t *testing.T) {
	tests := []struct {
		name      string
		algID     uint8
		wantPK    int
		wantSig   int
		wantSeed  int
		wantError bool
	}{
		{
			name:     "ML-DSA-65",
			algID:    AlgMLDSA65,
			wantPK:   1952,
			wantSig:  3309,
			wantSeed: 32,
		},
		{
			name:     "ML-DSA-44",
			algID:    AlgMLDSA44,
			wantPK:   1312,
			wantSig:  2420,
			wantSeed: 32,
		},
		{
			name:      "unknown-zero",
			algID:     0x00,
			wantError: true,
		},
		{
			name:      "unknown-high",
			algID:     0xff,
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAlgID(tc.algID)
			pkLen, pkErr := PubKeyLen(tc.algID)
			sigLen, sigErr := SigLen(tc.algID)
			seedLen, seedErr := SeedLen(tc.algID)

			if tc.wantError {
				require.ErrorIs(t, err, ErrUnsupportedAlg)
				require.ErrorIs(t, pkErr, ErrUnsupportedAlg)
				require.ErrorIs(t, sigErr, ErrUnsupportedAlg)
				require.ErrorIs(t, seedErr, ErrUnsupportedAlg)

				return
			}

			require.NoError(t, err)
			require.NoError(t, pkErr)
			require.NoError(t, sigErr)
			require.NoError(t, seedErr)
			assert.Equal(t, tc.wantPK, pkLen)
			assert.Equal(t, tc.wantSig, sigLen)
			assert.Equal(t, tc.wantSeed, seedLen)
		})
	}
}

func TestKeyGenSignVerify(t *testing.T) {
	algs := []struct {
		name  string
		algID uint8
	}{
		{"ML-DSA-65", AlgMLDSA65},
		{"ML-DSA-44", AlgMLDSA44},
	}

	for _, tc := range algs {
		t.Run(tc.name, func(t *testing.T) {
			seed, epk, err := KeyGen(tc.algID)
			require.NoError(t, err)

			wantSeedLen, err := SeedLen(tc.algID)
			require.NoError(t, err)
			wantPKLen, err := PubKeyLen(tc.algID)
			require.NoError(t, err)
			wantSigLen, err := SigLen(tc.algID)
			require.NoError(t, err)

			assert.Len(t, seed, wantSeedLen)
			assert.Len(t, epk, wantPKLen)

			// Deterministic re-derivation from seed
			epk2, err := PublicKeyFromSeed(tc.algID, seed)
			require.NoError(t, err)
			assert.Equal(t, epk, epk2)

			ctx := []byte("panurus/pqidemix/sig/v1|test-ctx")
			msg := []byte("transfer 100 tokens")

			// One-shot Sign & Verify
			sig, err := Sign(tc.algID, seed, ctx, msg)
			require.NoError(t, err)
			assert.Len(t, sig, wantSigLen)
			require.NoError(t, Verify(tc.algID, epk, ctx, msg, sig))

			// Empty context and empty message
			sigEmpty, err := Sign(tc.algID, seed, nil, nil)
			require.NoError(t, err)
			require.NoError(t, Verify(tc.algID, epk, nil, nil, sigEmpty))
			require.NoError(t, Verify(tc.algID, epk, []byte{}, []byte{}, sigEmpty))

			// Max-length context (255 bytes)
			maxCtx := make([]byte, MaxContextLen)
			for i := range maxCtx {
				maxCtx[i] = byte(i)
			}
			sigMaxCtx, err := Sign(tc.algID, seed, maxCtx, msg)
			require.NoError(t, err)
			require.NoError(t, Verify(tc.algID, epk, maxCtx, msg, sigMaxCtx))

			// Negative checks
			require.ErrorIs(t, Verify(tc.algID, epk, []byte("wrong-ctx"), msg, sig), ErrInvalidSignature)
			require.ErrorIs(t, Verify(tc.algID, epk, ctx, []byte("wrong-msg"), sig), ErrInvalidSignature)

			tampered := append([]byte(nil), sig...)
			tampered[len(tampered)/2] ^= 0x01
			require.ErrorIs(t, Verify(tc.algID, epk, ctx, msg, tampered), ErrInvalidSignature)

			// Wrong public key
			_, otherEPK, err := KeyGen(tc.algID)
			require.NoError(t, err)
			require.ErrorIs(t, Verify(tc.algID, otherEPK, ctx, msg, sig), ErrInvalidSignature)

			// Truncated / oversized inputs
			require.ErrorIs(t, Verify(tc.algID, epk[:len(epk)-1], ctx, msg, sig), ErrInvalidKey)
			require.ErrorIs(t, Verify(tc.algID, epk, ctx, msg, sig[:len(sig)-1]), ErrInvalidSignature)
			require.ErrorIs(t, Verify(tc.algID, epk, ctx, msg, append(append([]byte(nil), sig...), 0)), ErrInvalidSignature)

			// Context too long (> 255 bytes)
			longCtx := make([]byte, MaxContextLen+1)
			_, err = Sign(tc.algID, seed, longCtx, msg)
			require.ErrorIs(t, err, ErrInvalidContext)
			require.ErrorIs(t, Verify(tc.algID, epk, longCtx, msg, sig), ErrInvalidContext)

			// Bad seed length
			_, err = PublicKeyFromSeed(tc.algID, seed[:16])
			require.ErrorIs(t, err, ErrInvalidKey)
			_, err = Sign(tc.algID, seed[:16], ctx, msg)
			require.ErrorIs(t, err, ErrInvalidKey)
		})
	}
}

func TestSignerCachedAndConcurrent(t *testing.T) {
	for _, algID := range []uint8{AlgMLDSA65, AlgMLDSA44} {
		seed, epk, err := KeyGen(algID)
		require.NoError(t, err)

		signer, err := NewSigner(algID, seed)
		require.NoError(t, err)

		ctx := []byte("panurus/pqidemix/sig/v1|concurrent")
		msg := []byte("concurrent payload")

		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				sig, signErr := signer.Sign(ctx, msg)
				require.NoError(t, signErr)
				require.NoError(t, Verify(algID, epk, ctx, msg, sig))
			})
		}
		wg.Wait()

		// Context too long on Signer
		_, err = signer.Sign(make([]byte, MaxContextLen+1), msg)
		require.ErrorIs(t, err, ErrInvalidContext)

		// Close is idempotent and prevents further signing
		signer.Close()
		signer.Close()
		_, err = signer.Sign(ctx, msg)
		require.ErrorIs(t, err, ErrClosed)
	}

	// Nil signer
	var nilSigner *Signer
	nilSigner.Close()
	_, err := nilSigner.Sign(nil, nil)
	require.ErrorIs(t, err, ErrClosed)

	// Invalid alg / seed in NewSigner
	_, err = NewSigner(0x99, make([]byte, 32))
	require.ErrorIs(t, err, ErrUnsupportedAlg)
	_, err = NewSigner(AlgMLDSA65, make([]byte, 16))
	require.ErrorIs(t, err, ErrInvalidKey)
}

func TestKeyGenWithSignerCheckedAndParsedPK(t *testing.T) {
	for _, algID := range []uint8{AlgMLDSA65, AlgMLDSA44} {
		seed, epk, signer, err := KeyGenWithSigner(algID)
		require.NoError(t, err)
		defer clear(seed)
		defer signer.Close()

		ctx := []byte("panurus/pqidemix/sig/v1|parsed-pk")
		msg := []byte("hello parsed pk")
		sig, err := signer.Sign(ctx, msg)
		require.NoError(t, err)

		pk, err := ParsePublicKey(algID, epk)
		require.NoError(t, err)
		require.True(t, pk.Matches(algID, epk))
		require.False(t, pk.Matches(algID^0x03, epk))
		badEPK := append([]byte(nil), epk...)
		badEPK[0] ^= 0x01
		require.False(t, pk.Matches(algID, badEPK))
		require.NoError(t, pk.Verify(ctx, msg, sig))

		// NewSignerChecked succeeds with matching EPK and rejects mismatched EPK.
		checked, err := NewSignerChecked(algID, seed, epk)
		require.NoError(t, err)
		checked.Close()
		_, err = NewSignerChecked(algID, seed, badEPK)
		require.ErrorIs(t, err, ErrInvalidKey)
	}
}

func FuzzParsePublicKeyAndVerify(f *testing.F) {
	for _, algID := range []uint8{AlgMLDSA65, AlgMLDSA44} {
		seed, epk, signer, err := KeyGenWithSigner(algID)
		require.NoError(f, err)
		ctx := []byte("panurus/pqidemix/sig/v1|fuzz")
		msg := []byte("fuzz message")
		sig, err := signer.Sign(ctx, msg)
		require.NoError(f, err)
		signer.Close()
		clear(seed)

		f.Add(algID, epk, ctx, msg, sig)
		f.Add(algID, epk[:len(epk)/2], ctx, msg, sig[:len(sig)/2])
	}
	f.Add(uint8(0x99), []byte{}, []byte{}, []byte{}, []byte{})
	f.Add(AlgMLDSA65, []byte{0xff}, make([]byte, MaxContextLen+1), []byte("m"), []byte{0x00})

	f.Fuzz(func(_ *testing.T, algID uint8, epk, ctx, msg, sig []byte) {
		_ = Verify(algID, epk, ctx, msg, sig)
		pk, err := ParsePublicKey(algID, epk)
		if err != nil {
			return
		}
		_ = pk.Matches(algID, epk)
		_ = pk.Verify(ctx, msg, sig)
	})
}

func TestSignCheckedTo(t *testing.T) {
	ctx := []byte("panurus-test-ctx")
	msg := []byte("hello world")

	for _, algID := range []uint8{AlgMLDSA65, AlgMLDSA44} {
		seed, epk, err := KeyGen(algID)
		require.NoError(t, err)
		sigLen, err := SigLen(algID)
		require.NoError(t, err)

		// Valid sign + verify.
		dst := make([]byte, sigLen)
		require.NoError(t, SignCheckedTo(algID, seed, epk, ctx, msg, dst))
		require.NoError(t, Verify(algID, epk, ctx, msg, dst))

		// Mismatched expectedEPK must fail with ErrInvalidKey.
		badEPK := append([]byte(nil), epk...)
		badEPK[0] ^= 0xff
		err = SignCheckedTo(algID, seed, badEPK, ctx, msg, dst)
		require.ErrorIs(t, err, ErrInvalidKey)

		// Context exceeding MaxContextLen must fail with ErrInvalidContext.
		err = SignCheckedTo(algID, seed, epk, make([]byte, MaxContextLen+1), msg, dst)
		require.ErrorIs(t, err, ErrInvalidContext)

		// Bad seed length must fail with ErrInvalidKey.
		err = SignCheckedTo(algID, seed[:len(seed)-1], epk, ctx, msg, dst)
		require.ErrorIs(t, err, ErrInvalidKey)

		// Bad dst length must fail with ErrInvalidSignature.
		err = SignCheckedTo(algID, seed, epk, ctx, msg, dst[:len(dst)-1])
		require.ErrorIs(t, err, ErrInvalidSignature)
	}

	// Unsupported algorithm ID must fail with ErrUnsupportedAlg.
	err := SignCheckedTo(0x99, make([]byte, 32), make([]byte, 32), ctx, msg, make([]byte, 32))
	require.ErrorIs(t, err, ErrUnsupportedAlg)
}

func TestZeroValueNoPanic(t *testing.T) {
	var pk ParsedPublicKey
	require.Error(t, pk.Verify(nil, nil, nil))
	require.False(t, pk.Matches(AlgMLDSA65, nil))

	var s Signer
	_, err := s.Sign(nil, nil)
	require.Error(t, err)
	require.Error(t, s.SignTo(nil, nil, nil))
	s.Close()
}
