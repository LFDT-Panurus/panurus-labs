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
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/lazer"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
)

type lazerKeystore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (k *lazerKeystore) Put(id string, key any) error {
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

func (k *lazerKeystore) Get(id string, key any) error {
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

func (k *lazerKeystore) Delete(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.m, id)

	return nil
}

func (k *lazerKeystore) Close() error { return nil }

type lazerIDStore struct{}

func (lazerIDStore) GetSignerInfo(context.Context, []byte) ([]byte, error) { return nil, nil }

// newLazerOwner returns an issuer public key and a lazer key manager of a wallet issued by it.
func newLazerOwner(t *testing.T, eid string) ([]byte, *lazer.KeyManager) {
	t.Helper()
	isk, ipk := lazer.NewIssuerKey()
	signer, err := lazer.IssueSignerConfig(isk, ipk, "org1", "member", eid, "rh-"+eid)
	require.NoError(t, err)
	km, err := lazer.NewKeyManager(&lazer.Config{Version: lazer.ProtocolVersionV1, Name: eid, IPK: ipk, Signer: signer}, &lazerKeystore{}, lazerIDStore{})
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

func lazerPP(ipks ...[]byte) *pp.PublicParams {
	p := noIdemixPP()
	for _, ipk := range ipks {
		p.LazerIssuerPublicKeys = append(p.LazerIssuerPublicKeys, &pp.LazerIssuerPublicKey{PublicKey: ipk})
	}

	return p
}

func TestNewDeserializer_Lazer(t *testing.T) {
	ctx := context.Background()
	ipk, km := newLazerOwner(t, "alice")
	desc, err := km.Identity(ctx, nil)
	require.NoError(t, err)
	owner, err := identity.WrapWithType(lazer.IdentityType, desc.Identity)
	require.NoError(t, err)
	msg := []byte("message")
	sig, err := desc.Signer.Sign(msg)
	require.NoError(t, err)

	t.Run("owner verifier accepts the signature and rejects another message", func(t *testing.T) {
		des, err := zdriver.NewDeserializer(lazerPP(ipk))
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, owner)
		require.NoError(t, err)
		require.NoError(t, v.Verify(msg, sig))
		require.Error(t, v.Verify([]byte("other"), sig))
	})
	t.Run("audit info matches the owner", func(t *testing.T) {
		des, err := zdriver.NewDeserializer(lazerPP(ipk))
		require.NoError(t, err)
		require.NoError(t, des.MatchIdentity(ctx, owner, desc.AuditInfo))
	})
	t.Run("second issuer key is accepted", func(t *testing.T) {
		_, ipk2 := lazer.NewIssuerKey()
		des, err := zdriver.NewDeserializer(lazerPP(ipk2, ipk))
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, owner)
		require.NoError(t, err)
		require.NoError(t, v.Verify(msg, sig))
		require.NoError(t, des.MatchIdentity(ctx, owner, desc.AuditInfo))
	})
	t.Run("without the lazer issuer key the owner is rejected", func(t *testing.T) {
		des, err := zdriver.NewDeserializer(noIdemixPP())
		require.NoError(t, err)
		_, err = des.GetOwnerVerifier(ctx, owner)
		require.Error(t, err)
	})
	t.Run("a different issuer key rejects the signature", func(t *testing.T) {
		_, other := lazer.NewIssuerKey()
		des, err := zdriver.NewDeserializer(lazerPP(other))
		require.NoError(t, err)
		v, err := des.GetOwnerVerifier(ctx, owner)
		if err == nil {
			require.Error(t, v.Verify(msg, sig))
		}
	})
	t.Run("invalid issuer public key", func(t *testing.T) {
		_, err := zdriver.NewDeserializer(lazerPP([]byte("garbage")))
		require.Error(t, err)
	})
	t.Run("nil issuer public key", func(t *testing.T) {
		p := noIdemixPP()
		p.LazerIssuerPublicKeys = []*pp.LazerIssuerPublicKey{nil}
		_, err := zdriver.NewDeserializer(p)
		require.Error(t, err)
	})
}

func TestNewEIDRHDeserializer_Lazer(t *testing.T) {
	ctx := context.Background()
	_, km := newLazerOwner(t, "bob")
	desc, err := km.Identity(ctx, nil)
	require.NoError(t, err)
	owner, err := identity.WrapWithType(lazer.IdentityType, desc.Identity)
	require.NoError(t, err)

	eid, rh, err := zdriver.NewEIDRHDeserializer().GetEIDAndRH(ctx, owner, desc.AuditInfo)
	require.NoError(t, err)
	require.Equal(t, "bob", eid)
	require.Equal(t, "rh-bob", rh)
}
