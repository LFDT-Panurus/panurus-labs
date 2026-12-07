/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package testutils

import (
	"context"

	nbenchmark "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/benchmark"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/storage/db/kvs"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/lazer"
)

// LoadLazerOwnerIdentity creates a lazer issuer and an owner identity issued by it.
// It returns the owner identity and the issuer public key.
func LoadLazerOwnerIdentity(ctx context.Context) (*nbenchmark.OwnerIdentity, []byte, error) {
	backend, err := kvs.NewInMemory()
	if err != nil {
		return nil, nil, err
	}
	ids := kvs.NewIdentityStore(backend, driver.TMSID{Network: "net", Channel: "ch", Namespace: "ns"})
	isk, ipk := lazer.NewIssuerKey()
	signer, err := lazer.IssueSignerConfig(isk, ipk, "org1", "member", "alice", "rh-alice")
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed issuing lazer signer config")
	}
	km, err := lazer.NewKeyManager(
		&lazer.Config{Version: lazer.ProtocolVersionV1, Name: "alice", IPK: ipk, Signer: signer},
		kvs.Keystore(backend), ids,
	)
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed creating lazer key manager")
	}
	// km is not closed: the signing identity keeps using its prover. The test process releases it.

	desc, err := km.Identity(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := ids.StoreSignerInfo(ctx, desc.Identity, desc.SignerInfo); err != nil {
		return nil, nil, err
	}
	signingIdentity, err := km.DeserializeSigningIdentity(ctx, desc.Identity)
	if err != nil {
		return nil, nil, err
	}
	id, err := identity.WrapWithType(lazer.IdentityType, desc.Identity)
	if err != nil {
		return nil, nil, err
	}

	return &nbenchmark.OwnerIdentity{ID: id, AuditInfo: desc.AuditInfo, Signer: signingIdentity}, ipk, nil
}
