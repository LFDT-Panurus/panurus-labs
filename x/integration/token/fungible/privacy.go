/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package fungible

import (
	"context"
	"math/big"
	"strings"

	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/views"
	token3 "github.com/LFDT-Panurus/panurus/integration/token"
	"github.com/LFDT-Panurus/panurus/token/services/storage/ttxdb"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/integration"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/common"
	"github.com/onsi/gomega"
)

// TestCommittedPrivacy runs on a network whose driver commits token data and owners (cfabtoken).
// It issues USD to alice and transfers part of it to bob, then checks:
//   - the vault outputs of the transfer hold only commitments: the token data is a commitment without the
//     clear type, and the owner is a typed identity of the committed-EID type without the enrollment id;
//   - the ledger holds a hash of the token request, not the serialized request;
//   - the auditor records the enrollment id of the sender and of the recipient.
//
// The ledger and vault checks are done by the CheckCommittedPrivacy view on the auditor. The view reads
// the ledger entry of the token request, the other keys of the write set are not reachable from a node.
func TestCommittedPrivacy(network *integration.Infrastructure, auditorID string, sel *token3.ReplicaSelector) {
	auditor := sel.Get(auditorID)
	issuer := sel.Get("issuer")
	alice := sel.Get("alice")
	bob := sel.Get("bob")
	RegisterAuditor(network, auditor)

	IssueCash(network, "", "USD", 110, alice, auditor, true, issuer)
	CheckBalanceAndHolding(network, alice, "", "USD", 110, auditor)
	txID := TransferCash(network, alice, "", "USD", 30, bob, auditor)
	CheckBalanceAndHolding(network, alice, "", "USD", 80, auditor)
	CheckBalanceAndHolding(network, bob, "", "USD", 30, auditor)

	// ledger and vault: the outputs of the transfer are unspent in the vaults of bob and alice (the change)
	var ids []*token.ID
	for _, ref := range []*token3.NodeReference{alice, bob} {
		for _, id := range ListVaultUnspentTokens(network, ref) {
			if id.TxId == txID {
				ids = append(ids, id)
			}
		}
	}
	gomega.Expect(ids).To(gomega.HaveLen(2), "expected the output for bob and the change for alice")

	checked, err := network.Client(auditor.ReplicaName()).CallView(context.Background(), "CheckCommittedPrivacy", common.JSONMarshall(&views.CheckCommittedPrivacy{
		TxID:         txID,
		IDs:          ids,
		ClearStrings: []string{"USD", alice.Id(), bob.Id()},
	}))
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	gomega.Expect(common.JSONUnmarshalInt(checked)).To(gomega.Equal(len(ids)))

	// the auditor sees the enrollment ids
	txsBoxed, err := network.Client(auditor.ReplicaName()).CallView(context.Background(), "historyAuditing", common.JSONMarshall(&views.ListAuditedTransactions{
		SearchDirection: ttxdb.FromBeginning,
	}))
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	var txs []*ttxdb.TransactionRecord
	common.JSONUnmarshal(txsBoxed.([]byte), &txs)
	found := false
	for _, tx := range txs {
		if tx.TxID != txID {
			continue
		}
		if tx.ActionType == ttxdb.Transfer && strings.HasPrefix(tx.SenderEID, "alice") && strings.HasPrefix(tx.RecipientEID, "bob") && tx.Amount.Cmp(big.NewInt(30)) == 0 {
			found = true
		}
	}
	gomega.Expect(found).To(gomega.BeTrue(), "the auditor did not record the transfer [%s] with the enrollment ids alice and bob: %v", txID, txs)
}
