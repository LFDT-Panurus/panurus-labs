/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"context"

	v1 "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// OutputsAndMetaReader reads ledger outputs and their metadata from the vault.
type OutputsAndMetaReader interface {
	GetTokenOutputsAndMeta(ctx context.Context, ids []*token.ID) ([][]byte, [][]byte, []token.Format, error)
}

// VaultTokenLoader loads the tokens and their openings from the vault.
type VaultTokenLoader struct {
	// Vault is the vault query engine.
	Vault OutputsAndMetaReader
}

var _ v1.TokenLoader = (*VaultTokenLoader)(nil)

// NewVaultTokenLoader returns a token loader backed by vault.
func NewVaultTokenLoader(vault OutputsAndMetaReader) *VaultTokenLoader {
	return &VaultTokenLoader{Vault: vault}
}

// LoadTokens returns, for each id, the ledger output and the stored metadata (the opening).
func (l *VaultTokenLoader) LoadTokens(ctx context.Context, ids []*token.ID) ([]v1.LoadedToken, error) {
	outputs, metadata, _, err := l.Vault.GetTokenOutputsAndMeta(ctx, ids)
	if err != nil {
		return nil, errors.Wrap(err, "failed to load tokens from the vault")
	}
	if len(outputs) != len(ids) || len(metadata) != len(ids) {
		return nil, errors.Errorf("vault returned [%d] outputs and [%d] metadata for [%d] ids", len(outputs), len(metadata), len(ids))
	}
	res := make([]v1.LoadedToken, len(ids))
	for i := range ids {
		if len(outputs[i]) == 0 {
			return nil, errors.Errorf("token [%s] has no output in the vault", ids[i])
		}
		if len(metadata[i]) == 0 && !ctoken.IsFabtokenOutput(outputs[i]) {
			return nil, errors.Errorf("token [%s] has no opening in the vault", ids[i])
		}
		res[i] = v1.LoadedToken{Token: outputs[i], Metadata: metadata[i]}
	}

	return res, nil
}
