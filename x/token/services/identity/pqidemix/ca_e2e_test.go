/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix_test

import (
	"context"
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
)

type e2eKeystore struct {
	m map[string][]byte
}

func (k *e2eKeystore) Put(id string, key any) error {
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

func (k *e2eKeystore) Get(id string, key any) error {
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

func (k *e2eKeystore) Delete(id string) error {
	delete(k.m, id)

	return nil
}

func (k *e2eKeystore) Close() error { return nil }

type e2eIdentityStore struct {
	m map[string][]byte
}

func (s *e2eIdentityStore) put(id, info []byte) {
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[string(id)] = append([]byte(nil), info...)
}

func (s *e2eIdentityStore) GetSignerInfo(_ context.Context, id []byte) ([]byte, error) {
	return s.m[string(id)], nil
}

// TestLivePureGoCAEndToEndAndRecovery exercises the full lifecycle in 100%
// pure Go: ca.NewIssuerKey -> ca.IssueSignerConfig -> KeyManager.Identity ->
// Sign -> Verify -> AuditInfo -> Option 1 key recovery with a fresh credential.
func TestLivePureGoCAEndToEndAndRecovery(t *testing.T) {
	ctx := context.Background()

	isk, ipk, err := ca.NewIssuerKey()
	require.NoError(t, err)
	defer clear(isk)

	// Enroll Alice with RH = "rh-v1".
	signer1, err := ca.IssueSignerConfig(isk, ipk, "org1", "member", "alice", "rh-v1")
	require.NoError(t, err)
	conf1 := &pqidemix.Config{
		Version:    pqidemix.ProtocolVersionV1,
		ProfileID:  signer1.ProfileID,
		EphemAlgID: signer1.EphemAlgID,
		Name:       "alice-v1",
		IPK:        ipk,
		Signer:     signer1,
	}
	store1 := &e2eIdentityStore{}
	km1, err := pqidemix.NewKeyManager(conf1, &e2eKeystore{}, store1)
	require.NoError(t, err)
	defer km1.Close()

	// Create pseudonym, sign, verify, and audit.
	desc, err := km1.Identity(ctx, nil)
	require.NoError(t, err)
	require.NotEmpty(t, desc.Identity)
	require.NotEmpty(t, desc.AuditInfo)
	store1.put(desc.Identity, desc.SignerInfo)

	s, err := km1.DeserializeSigner(ctx, desc.Identity)
	require.NoError(t, err)
	msg := []byte("spend-utxo-1")
	sig, err := s.Sign(msg)
	require.NoError(t, err)

	deser, err := pqidemix.NewDeserializer(ipk)
	require.NoError(t, err)
	defer deser.Close()

	v, err := deser.DeserializeVerifier(ctx, desc.Identity)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg, sig))

	require.NoError(t, deser.MatchIdentity(ctx, desc.Identity, desc.AuditInfo))

	// Option 1 key recovery: Alice loses her wallet, gets a new credential for
	// the same EID with a new RH = "rh-v2", and recovers the exact same nymEID.
	signer2, err := ca.IssueSignerConfig(isk, ipk, "org1", "member", "alice", "rh-v2")
	require.NoError(t, err)
	conf2 := &pqidemix.Config{
		Version:    pqidemix.ProtocolVersionV1,
		ProfileID:  signer2.ProfileID,
		EphemAlgID: signer2.EphemAlgID,
		Name:       "alice-v2",
		IPK:        ipk,
		Signer:     signer2,
	}
	store2 := &e2eIdentityStore{}
	km2, err := pqidemix.NewKeyManager(conf2, &e2eKeystore{}, store2)
	require.NoError(t, err)
	defer km2.Close()

	recDesc, err := km2.Identity(ctx, desc.AuditInfo)
	require.NoError(t, err)
	assert.Equal(t, desc.Identity, recDesc.Identity, "recovered identity must reuse exact nymEID")
	store2.put(recDesc.Identity, recDesc.SignerInfo)

	s2, err := km2.DeserializeSigner(ctx, recDesc.Identity)
	require.NoError(t, err)
	msg2 := []byte("spend-recovered-utxo")
	sig2, err := s2.Sign(msg2)
	require.NoError(t, err)
	require.NoError(t, v.Verify(msg2, sig2))
	require.NoError(t, deser.MatchIdentity(ctx, recDesc.Identity, recDesc.AuditInfo))
}
