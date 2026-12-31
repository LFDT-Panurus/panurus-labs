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
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/testutils/dlogpp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemix"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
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

// emptyPQIdemixPP returns default parameters without the placeholder pqidemix key.
func emptyPQIdemixPP() *pp.PublicParams {
	p := pp.DefaultPublicParams()
	p.PQIdemixIssuerPublicKeys = nil

	return p
}

func pqidemixPP(ipks ...[]byte) *pp.PublicParams {
	p := emptyPQIdemixPP()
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
		des, err := zdriver.NewDeserializer(emptyPQIdemixPP())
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
		p := emptyPQIdemixPP()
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

func TestNewDeserializer_LegacyDLogIdemix(t *testing.T) {
	ctx := context.Background()
	_, ipk, err := ca.NewIssuerKey()
	require.NoError(t, err)

	fakeIdemix, err := identity.WrapWithType(idemix.IdentityType, []byte("not-a-valid-idemix-id"))
	require.NoError(t, err)
	fakeIdemixNym, err := identity.WrapWithType(idemixnym.IdentityType, []byte("not-a-valid-idemixnym-id"))
	require.NoError(t, err)

	t.Run("without LegacyDLogPublicParams classical idemix types are not registered", func(t *testing.T) {
		des, err := zdriver.NewDeserializer(pqidemixPP(ipk))
		require.NoError(t, err)
		_, err = des.GetOwnerVerifier(ctx, fakeIdemix)
		require.Error(t, err)
		require.Contains(t, err.Error(), "no deserializer found")
		_, err = des.GetOwnerVerifier(ctx, fakeIdemixNym)
		require.Error(t, err)
		require.Contains(t, err.Error(), "no deserializer found")
	})

	t.Run("with LegacyDLogPublicParams classical idemix types are registered from legacy PP", func(t *testing.T) {
		p := pqidemixPP(ipk)
		_, err := dlogpp.Embed(p, dlogpp.DefaultCurve)
		require.NoError(t, err)
		des, err := zdriver.NewDeserializer(p)
		require.NoError(t, err)
		// The deserializer is now registered, so deserializing malformed idemix
		// bytes fails inside the idemix deserializer rather than "no deserializer found".
		_, err = des.GetOwnerVerifier(ctx, fakeIdemix)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "no deserializer found")
	})

	t.Run("malformed LegacyDLogPublicParams fails constructor", func(t *testing.T) {
		p := pqidemixPP(ipk)
		p.LegacyDLogPublicParams = []byte("corrupt-dlog-pp")
		_, err := zdriver.NewDeserializer(p)
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed parsing legacy ZKAT-DLOG public parameters")
	})
}
