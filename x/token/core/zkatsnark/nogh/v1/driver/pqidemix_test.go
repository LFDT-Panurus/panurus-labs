/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package driver_test

import (
	"context"
	"sync"
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/require"

	zdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
)

type pqidemixKeystore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (k *pqidemixKeystore) Put(id string, key any) error {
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

func (k *pqidemixKeystore) Get(id string, key any) error {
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

func (k *pqidemixKeystore) Delete(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.m, id)

	return nil
}

func (k *pqidemixKeystore) Close() error { return nil }

type pqidemixIDStore struct{}

func (pqidemixIDStore) GetSignerInfo(context.Context, []byte) ([]byte, error) { return nil, nil }

// newPQIdemixOwner returns an issuer public key and a pqidemix key manager of a wallet issued by it.
func newPQIdemixOwner(t *testing.T, eid string) ([]byte, *pqidemix.KeyManager) {
	t.Helper()
	isk, ipk, err := ca.NewIssuerKey()
	require.NoError(t, err)
	signer, err := ca.IssueSignerConfig(isk, ipk, "org1", "member", eid, "rh-"+eid)
	require.NoError(t, err)
	km, err := pqidemix.NewKeyManager(&pqidemix.Config{
		Version:    pqidemix.ProtocolVersionV1,
		ProfileID:  pqidemix.Profile128,
		EphemAlgID: ca.AlgMLDSA65,
		Name:       eid,
		IPK:        ipk,
		Signer:     signer,
	}, &pqidemixKeystore{}, pqidemixIDStore{})
	require.NoError(t, err)
	t.Cleanup(km.Close)

	return ipk, km
}

// noIdemixPP returns default parameters without the placeholder idemix key, which is not a valid key.
func noIdemixPP() *pp.PublicParams {
	p := pp.DefaultPublicParams()
	p.IdemixIssuerPublicKeys = nil

	return p
}

func pqidemixPP(ipks ...[]byte) *pp.PublicParams {
	p := noIdemixPP()
	for _, ipk := range ipks {
		p.PQIdemixIssuerPublicKeys = append(p.PQIdemixIssuerPublicKeys, &pp.PQIdemixIssuerPublicKey{PublicKey: ipk})
	}

	return p
}

func TestNewDeserializer_PQIdemix(t *testing.T) {
	ctx := context.Background()
	ipk, km := newPQIdemixOwner(t, "alice")
	desc, err := km.Identity(ctx, nil)
	require.NoError(t, err)
	owner, err := identity.WrapWithType(pqidemix.IdentityType, desc.Identity)
	require.NoError(t, err)
	msg := []byte("message")
	sig, err := desc.Signer.Sign(msg)
	require.NoError(t, err)

	t.Run("owner verifier accepts the signature and rejects another message", func(t *testing.T) {
		des, err := zdriver.NewDeserializer(pqidemixPP(ipk))
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, owner)
		require.NoError(t, err)
		require.NoError(t, v.Verify(msg, sig))
		require.Error(t, v.Verify([]byte("other"), sig))
	})
	t.Run("audit info matches the owner and rejects tampered audit info even after cache hit", func(t *testing.T) {
		des, err := zdriver.NewDeserializer(pqidemixPP(ipk))
		require.NoError(t, err)
		require.NoError(t, des.MatchIdentity(ctx, owner, desc.AuditInfo))
		// Second call hits the intra-tx matchCache.
		require.NoError(t, des.MatchIdentity(ctx, owner, desc.AuditInfo))
		// Tampered audit info must still be rejected.
		tampered := append([]byte(nil), desc.AuditInfo...)
		tampered[len(tampered)-4] ^= 0x01
		require.Error(t, des.MatchIdentity(ctx, owner, tampered))
	})
	t.Run("second issuer key is accepted", func(t *testing.T) {
		_, ipk2, err := ca.NewIssuerKey()
		require.NoError(t, err)
		des, err := zdriver.NewDeserializer(pqidemixPP(ipk2, ipk))
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, owner)
		require.NoError(t, err)
		require.NoError(t, v.Verify(msg, sig))
		require.NoError(t, des.MatchIdentity(ctx, owner, desc.AuditInfo))
	})
	t.Run("without the pqidemix issuer key the owner is rejected", func(t *testing.T) {
		des, err := zdriver.NewDeserializer(noIdemixPP())
		require.NoError(t, err)
		_, err = des.GetOwnerVerifier(ctx, owner)
		require.Error(t, err)
	})
	t.Run("a different issuer key rejects the signature", func(t *testing.T) {
		_, other, err := ca.NewIssuerKey()
		require.NoError(t, err)
		des, err := zdriver.NewDeserializer(pqidemixPP(other))
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, owner)
		if err == nil {
			require.Error(t, v.Verify(msg, sig))
		}
	})
	t.Run("invalid issuer public key", func(t *testing.T) {
		_, err := zdriver.NewDeserializer(pqidemixPP([]byte("garbage")))
		require.Error(t, err)
	})
	t.Run("nil issuer public key", func(t *testing.T) {
		p := noIdemixPP()
		p.PQIdemixIssuerPublicKeys = []*pp.PQIdemixIssuerPublicKey{nil}
		_, err := zdriver.NewDeserializer(p)
		require.Error(t, err)
	})
}

func TestNewEIDRHDeserializer_PQIdemix(t *testing.T) {
	ctx := context.Background()
	_, km := newPQIdemixOwner(t, "bob")
	desc, err := km.Identity(ctx, nil)
	require.NoError(t, err)
	owner, err := identity.WrapWithType(pqidemix.IdentityType, desc.Identity)
	require.NoError(t, err)

	eid, rh, err := zdriver.NewEIDRHDeserializer().GetEIDAndRH(ctx, owner, desc.AuditInfo)
	require.NoError(t, err)
	require.Equal(t, "bob", eid)
	require.Equal(t, "rh-bob", rh)
}
