/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"sync"
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/require"
)

type katWalletEntry struct {
	IPK    []byte        `json:"ipk"`
	Signer *SignerConfig `json:"signer"`
}

type katCredentials struct {
	IPK1    []byte                    `json:"ipk1"`
	IPK2    []byte                    `json:"ipk2"`
	Wallets map[string]katWalletEntry `json:"wallets"`
}

var (
	katCredsOnce sync.Once
	katCreds     *katCredentials
	katCredsErr  error
)

func loadKAT(tb testing.TB) *katCredentials {
	tb.Helper()
	katCredsOnce.Do(func() {
		raw, err := os.ReadFile("testdata/kat_credentials.json")
		if err != nil {
			katCredsErr = err

			return
		}
		var k katCredentials
		if err := json.Unmarshal(raw, &k); err != nil {
			katCredsErr = err

			return
		}
		katCreds = &k
	})
	require.NoError(tb, katCredsErr)

	return katCreds
}

func cloneSignerConfig(s *SignerConfig) *SignerConfig {
	if s == nil {
		return nil
	}

	return &SignerConfig{
		ProfileID:        s.ProfileID,
		EphemAlgID:       s.EphemAlgID,
		Cred:             bytes.Clone(s.Cred),
		Sk:               bytes.Clone(s.Sk),
		OU:               s.OU,
		Role:             s.Role,
		EnrollmentID:     s.EnrollmentID,
		RevocationHandle: s.RevocationHandle,
		Ski:              bytes.Clone(s.Ski),
	}
}

func katSigner(tb testing.TB, name string) (ipk []byte, signer *SignerConfig) {
	tb.Helper()
	k := loadKAT(tb)
	entry, ok := k.Wallets[name]
	require.True(tb, ok, "missing KAT wallet %q", name)

	return bytes.Clone(entry.IPK), cloneSignerConfig(entry.Signer)
}

// memKeystore is an in-memory idriver.Keystore.
type memKeystore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (k *memKeystore) Put(id string, key any) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m == nil {
		k.m = map[string][]byte{}
	}
	b, ok := key.([]byte)
	if !ok {
		return errors.New("only []byte supported")
	}
	k.m[id] = append([]byte(nil), b...)

	return nil
}

func (k *memKeystore) Get(id string, key any) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	b, ok := k.m[id]
	if !ok {
		return errors.Errorf("no entry for [%s]", id)
	}
	p, ok := key.(*[]byte)
	if !ok {
		return errors.New("only *[]byte supported")
	}
	*p = append([]byte(nil), b...)

	return nil
}

func (k *memKeystore) Delete(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.m, id)

	return nil
}

func (k *memKeystore) Close() error { return nil }

// memIdentityStore is an in-memory IdentityStoreService.
type memIdentityStore struct {
	mu sync.RWMutex
	m  map[string][]byte
}

func (s *memIdentityStore) put(id, info []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[string(id)] = info
}

func (s *memIdentityStore) GetSignerInfo(_ context.Context, id []byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.m[string(id)], nil
}

type mockConfig struct{}

func (mockConfig) CacheSizeForOwnerID(string) int { return 0 }
func (mockConfig) TranslatePath(p string) string  { return p }

// testWallet is a pre-issued KAT wallet and its KeyManager.
type testWallet struct {
	ipk      []byte
	signer   *SignerConfig
	keystore *memKeystore
	store    *memIdentityStore
	km       *KeyManager
}

func newTestWallet(tb testing.TB, name string) *testWallet {
	tb.Helper()
	ipk, signer := katSigner(tb, name)
	w := &testWallet{
		ipk:      ipk,
		signer:   signer,
		keystore: &memKeystore{},
		store:    &memIdentityStore{},
	}
	conf := &Config{
		Version:    ProtocolVersionV1,
		ProfileID:  signer.ProfileID,
		EphemAlgID: signer.EphemAlgID,
		Name:       name,
		IPK:        w.ipk,
		Signer:     signer,
	}
	km, err := NewKeyManager(conf, w.keystore, w.store)
	require.NoError(tb, err)
	tb.Cleanup(km.Close)
	w.km = km

	return w
}

// unmarshalSignature is a test helper wrapping unmarshalSignatureInto.
func unmarshalSignature(raw []byte) (*Signature, error) {
	var sig Signature
	if err := unmarshalSignatureInto(raw, &sig); err != nil {
		return nil, err
	}

	return &sig, nil
}

// len returns the total number of cached entries across all shards (test helper).
func (c *presCache) len() int {
	if c == nil {
		return 0
	}
	total := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		total += len(s.items)
		s.mu.Unlock()
	}

	return total
}
