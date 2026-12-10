/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package views

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"

	cidentity "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/tokens/core/hashcomm"
	"github.com/LFDT-Panurus/panurus/token"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/network"
	"github.com/LFDT-Panurus/panurus/token/services/ttx"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/platform/common/utils/assert"
	"github.com/hyperledger-labs/fabric-smart-client/platform/view/view"
)

// CheckCommittedPrivacy asks an auditor node to check what a ledger reader sees of a cfabtoken transaction.
type CheckCommittedPrivacy struct {
	TMSID token.TMSID
	// TxID is the transaction to inspect.
	TxID string
	// IDs are the outputs of the transaction to check. The auditor reads them from its vault.
	IDs []*token2.ID
	// AuditorWalletID is the auditor wallet; empty means the default one.
	AuditorWalletID string
	// ClearStrings are values that must not appear in the ledger outputs of the transaction:
	// the token types and the enrollment ids of the owners.
	ClearStrings []string
}

// CheckCommittedPrivacyView checks, for the outputs of one transaction as stored in the vault of the auditor,
// that the token data and the owner are commitments, and, for the transaction as recorded on the ledger,
// that the token request is not published, only a hash of it.
type CheckCommittedPrivacyView struct {
	*CheckCommittedPrivacy
}

// Call returns the number of outputs checked.
func (c *CheckCommittedPrivacyView) Call(context view.Context) (any, error) {
	tms, err := token.GetManagementService(context, token.WithTMSID(c.TMSID))
	assert.NoError(err, "failed getting management service")
	assert.NotNil(tms, "cannot find tms [%s]", c.TMSID)
	ctx := context.Context()

	// the ledger holds the hash of the token request, not the request
	auditorWallet, err := tms.WalletManager().AuditorWallet(ctx, c.AuditorWalletID)
	assert.NoError(err, "cannot find auditor wallet [%s]", c.AuditorWalletID)
	aud, err := ttx.NewAuditor(context, auditorWallet)
	assert.NoError(err, "failed to get auditor instance")
	reqRaw, err := aud.GetTokenRequest(ctx, c.TxID)
	assert.NoError(err, "failed getting the token request of [%s]", c.TxID)
	assert.True(len(reqRaw) > 0, "empty token request for [%s]", c.TxID)
	status, onLedger, _, err := network.GetInstance(context, tms.Network(), tms.Channel()).GetTransactionStatus(ctx, tms.Namespace(), c.TxID)
	assert.NoError(err, "failed getting the ledger status of [%s]", c.TxID)
	assert.Equal(network.Valid, status, "transaction [%s] is not valid", c.TxID)
	// the entry is the hash of the request to sign (the request without the signatures), so it is not
	// compared with the hash of the stored request
	assert.Equal(sha256.Size, len(onLedger), "the token request entry of [%s] on the ledger is not a hash", c.TxID)
	assert.False(bytes.Equal(reqRaw, onLedger), "the ledger holds the serialized token request of [%s]", c.TxID)
	assert.False(bytes.Contains(onLedger, reqRaw), "the ledger entry of [%s] embeds the serialized token request", c.TxID)

	// the outputs of the transaction hold commitments only
	ids := c.IDs
	assert.True(len(ids) > 0, "no output ids given for [%s]", c.TxID)
	qe := tms.Vault().NewQueryEngine()

	count := 0
	assert.NoError(qe.GetTokenOutputs(ctx, ids, func(id *token2.ID, raw []byte) error {
		count++

		return c.checkOutput(id, raw)
	}), "failed checking the outputs of [%s]", c.TxID)
	assert.Equal(len(ids), count, "checked [%d] outputs out of [%d]", count, len(ids))

	return count, nil
}

// checkOutput checks one ledger output.
func (c *CheckCommittedPrivacyView) checkOutput(id *token2.ID, raw []byte) error {
	tok := &ctoken.Token{}
	if err := tok.Deserialize(raw); err != nil {
		return errors.Wrapf(err, "output [%s] is not a cfabtoken ledger token", id)
	}
	// the ledger token is of the hash-commitment type, and Data is one SHA-256 commitment and nothing else
	typedTok, err := hashcomm.UnmarshalTypedToken(raw)
	if err != nil {
		return errors.Wrapf(err, "output [%s] is not a hash-commitment token", id)
	}
	if typedTok.Type != hashcomm.Type {
		return errors.Errorf("output [%s]: token type [%d], expected [%d]", id, typedTok.Type, hashcomm.Type)
	}
	if len(tok.Data) != hashcomm.DigestSize {
		return errors.Errorf("output [%s]: data has length [%d], not a commitment", id, len(tok.Data))
	}
	typed, err := identity.UnmarshalTypedIdentity(tok.Owner)
	if err != nil {
		return errors.Wrapf(err, "output [%s]: owner is not a typed identity", id)
	}
	if typed.Type != cidentity.CommittedEIDIdentityType {
		return errors.Errorf("output [%s]: owner has identity type [%d], expected [%d]", id, typed.Type, cidentity.CommittedEIDIdentityType)
	}
	if len(typed.Identity) != hashcomm.DigestSize {
		return errors.Errorf("output [%s]: owner commitment has length [%d], expected [%d]", id, len(typed.Identity), hashcomm.DigestSize)
	}
	for _, s := range c.ClearStrings {
		if s == "" {
			continue
		}
		if bytes.Contains(raw, []byte(s)) {
			return errors.Errorf("output [%s] contains the clear value [%s]", id, s)
		}
	}

	return nil
}

// CheckCommittedPrivacyViewFactory creates CheckCommittedPrivacyView.
type CheckCommittedPrivacyViewFactory struct{}

// NewView returns a CheckCommittedPrivacyView for the passed JSON input.
func (c *CheckCommittedPrivacyViewFactory) NewView(in []byte) (view.View, error) {
	f := &CheckCommittedPrivacyView{CheckCommittedPrivacy: &CheckCommittedPrivacy{}}
	err := json.Unmarshal(in, f.CheckCommittedPrivacy)
	assert.NoError(err, "failed unmarshalling input")

	return f, nil
}
