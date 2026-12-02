/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package testutils

import (
	"context"

	"github.com/IBM/idemix/bccsp/types"
	mathlib "github.com/IBM/mathlib"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	nbenchmark "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/benchmark"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	idemix2 "github.com/LFDT-Panurus/panurus/token/services/identity/idemix"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemix/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/storage/db/kvs"
)

// LoadOwnerIdentityByType loads an idemix or idemixnym owner identity from the
// idemix testdata in dir. It copies the unexported loader of the zkatdlog
// benchmark package, which Panurus does not export.
func LoadOwnerIdentityByType(ctx context.Context, dir string, curveID mathlib.CurveID, idType identity.Type) (*nbenchmark.OwnerIdentity, error) {
	switch idType {
	case idemix2.IdentityType:
		return loadIdemixOwnerIdentity(ctx, dir, curveID)
	case idemixnym.IdentityType:
		return loadIdemixNymOwnerIdentity(ctx, dir, curveID)
	default:
		return nil, errors.Errorf("unsupported identity type: %v", idType)
	}
}

// loadIdemixOwnerIdentity loads an idemix owner identity using types.EidNymRhNym signature type.
func loadIdemixOwnerIdentity(ctx context.Context, dir string, curveID mathlib.CurveID) (*nbenchmark.OwnerIdentity, error) {
	backend, err := kvs.NewInMemory()
	if err != nil {
		return nil, err
	}
	config, err := crypto.NewConfig(dir)
	if err != nil {
		return nil, err
	}
	keyStore, err := crypto.NewKeyStore(curveID, kvs.Keystore(backend))
	if err != nil {
		return nil, err
	}
	cryptoProvider, err := crypto.NewBCCSP(keyStore, curveID)
	if err != nil {
		return nil, err
	}
	idemixKM, err := idemix2.NewKeyManager(config, types.EidNymRhNym, cryptoProvider)
	if err != nil {
		return nil, err
	}

	identityDescriptor, err := idemixKM.Identity(ctx, nil)
	if err != nil {
		return nil, err
	}
	id := identityDescriptor.Identity
	audit := identityDescriptor.AuditInfo

	auditInfo, err := idemixKM.DeserializeAuditInfo(ctx, audit)
	if err != nil {
		return nil, err
	}
	err = auditInfo.Match(ctx, id)
	if err != nil {
		return nil, err
	}

	signer, err := idemixKM.DeserializeSigningIdentity(ctx, id)
	if err != nil {
		return nil, err
	}

	id, err = identity.WrapWithType(idemix2.IdentityType, id)
	if err != nil {
		return nil, err
	}

	return &nbenchmark.OwnerIdentity{
		ID:        id,
		AuditInfo: audit,
		Signer:    signer,
	}, nil
}

// loadIdemixNymOwnerIdentity loads an idemixnym owner identity using types.EidNymRhNym signature type.
func loadIdemixNymOwnerIdentity(ctx context.Context, dir string, curveID mathlib.CurveID) (*nbenchmark.OwnerIdentity, error) {
	backend, err := kvs.NewInMemory()
	if err != nil {
		return nil, err
	}
	config, err := crypto.NewConfig(dir)
	if err != nil {
		return nil, err
	}
	keyStore, err := crypto.NewKeyStore(curveID, kvs.Keystore(backend))
	if err != nil {
		return nil, err
	}
	cryptoProvider, err := crypto.NewBCCSP(keyStore, curveID)
	if err != nil {
		return nil, err
	}
	idemixKM, err := idemix2.NewKeyManager(config, types.EidNymRhNym, cryptoProvider)
	if err != nil {
		return nil, err
	}
	ids := kvs.NewIdentityStore(backend, driver.TMSID{
		Network:   "net",
		Channel:   "ch",
		Namespace: "ns",
	})
	p := idemixnym.NewKeyManager(idemixKM, ids)

	identityDescriptor, err := p.Identity(ctx, nil)
	if err != nil {
		return nil, err
	}
	id := identityDescriptor.Identity
	audit := identityDescriptor.AuditInfo
	if err := ids.StoreSignerInfo(ctx, id, audit); err != nil {
		return nil, err
	}

	auditInfo, err := p.DeserializeAuditInfo(ctx, audit)
	if err != nil {
		return nil, err
	}
	err = auditInfo.Match(ctx, id)
	if err != nil {
		return nil, err
	}

	signer, err := p.DeserializeSigningIdentity(ctx, id)
	if err != nil {
		return nil, err
	}
	id, err = identity.WrapWithType(idemixnym.IdentityType, id)
	if err != nil {
		return nil, err
	}

	return &nbenchmark.OwnerIdentity{
		ID:        id,
		AuditInfo: audit,
		Signer:    signer,
	}, nil
}
