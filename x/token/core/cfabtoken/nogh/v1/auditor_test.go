/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1_test

import (
	"context"
	"testing"

	cfab "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1/request"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto/x509test"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

type fakeQE struct {
	driver.QueryEngine
	toks map[string]*token.Token
}

func (q *fakeQE) ListAuditTokens(_ context.Context, ids ...*token.ID) ([]*token.Token, error) {
	res := make([]*token.Token, 0, len(ids))
	for _, id := range ids {
		t, ok := q.toks[id.String()]
		if !ok {
			return nil, errors.Errorf("token [%s] not found", id)
		}
		res = append(res, t)
	}

	return res, nil
}

func (f *fixture) auditor(qe driver.QueryEngine) *cfab.AuditorService {
	return cfab.NewAuditorService(logging.MustGetLogger("test"), f.ppm, f.des, qe, noop.NewTracerProvider(),
		common.AuditRetryConfig{NumRetries: 1}, utils.DefaultResourceLimits())
}

func (f *fixture) checkIssue(a *actions.IssueAction, md *driver.IssueMetadata) error {
	raw, err := a.Serialize()
	require.NoError(f.t, err)
	req := &driver.TokenRequest{Actions: []*driver.TypedAction{{Type: request.ActionType_ACTION_TYPE_ISSUE, Raw: raw}}}
	trm := &driver.TokenRequestMetadata{Actions: []*driver.ActionMetadataEntry{{IssueMetadata: md}}}

	return f.auditor(&fakeQE{}).AuditorCheck(f.t.Context(), req, trm, "anchor")
}

func (f *fixture) checkTransfer(a *actions.TransferAction, md *driver.TransferMetadata, stored map[string]*token.Token) error {
	raw, err := a.Serialize()
	require.NoError(f.t, err)
	req := &driver.TokenRequest{Actions: []*driver.TypedAction{{Type: request.ActionType_ACTION_TYPE_TRANSFER, Raw: raw}}}
	trm := &driver.TokenRequestMetadata{Actions: []*driver.ActionMetadataEntry{{TransferMetadata: md}}}

	return f.auditor(&fakeQE{toks: stored}).AuditorCheck(f.t.Context(), req, trm, "anchor")
}

func TestAuditorCheckIssue(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newParty("alice"), f.newParty("bob")
	otherRoot := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("other-root"), nil)
	certMismatch := f.partyWith("alice", "mallory", f.root)
	untrusted := f.partyWith("alice", "alice", otherRoot)
	foreign, err := identity.WrapWithType(1, []byte("x"))
	require.NoError(t, err)

	tests := []struct {
		name    string
		owner   []byte
		mutate  func(a *actions.IssueAction, md *driver.IssueMetadata)
		wantErr string
	}{
		{name: "ok", owner: alice.owner},
		{name: "opening in metadata differs", owner: alice.owner, wantErr: "does not match the action", mutate: func(a *actions.IssueAction, md *driver.IssueMetadata) {
			op := a.Outputs[0].Op.Clone()
			op.Value++
			md.Outputs[0].OutputMetadata = opBytes(t, op)
		}},
		{name: "action opening differs from commitment", owner: alice.owner, wantErr: "commitment check failed", mutate: func(a *actions.IssueAction, _ *driver.IssueMetadata) {
			a.Outputs[0].Op.Value++
		}},
		{name: "output audit info of another owner", owner: alice.owner, wantErr: "does not match its owner", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0].OutputAuditInfo = bob.ai
		}},
		{name: "receiver audit info of another owner", owner: alice.owner, wantErr: "does not match", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0].Receivers[0].AuditInfo = bob.ai
		}},
		{name: "certificate eid differs from audit info eid", owner: certMismatch.owner, wantErr: "differs from audit info"},
		{name: "certificate from untrusted ca", owner: untrusted.owner, wantErr: "does not match its owner"},
		{name: "missing output audit info", owner: alice.owner, wantErr: "no audit info", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0].OutputAuditInfo = nil
		}},
		{name: "missing receivers", owner: alice.owner, wantErr: "has [0] receivers", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0].Receivers = nil
		}},
		{name: "receiver without audit info", owner: alice.owner, wantErr: "receiver of output [0] has no audit info", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0].Receivers[0].AuditInfo = nil
		}},
		{name: "receiver is not the owner", owner: alice.owner, wantErr: "missing from the receivers", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0].Receivers[0].Identity = bob.owner
		}},
		{name: "missing opening", owner: alice.owner, wantErr: "no opening in the metadata", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0].OutputMetadata = nil
		}},
		{name: "absent output metadata", owner: alice.owner, wantErr: "missing metadata", mutate: func(_ *actions.IssueAction, md *driver.IssueMetadata) {
			md.Outputs[0] = nil
		}},
		{name: "foreign owner type", owner: alice.owner, wantErr: "unsupported owner identity type", mutate: func(a *actions.IssueAction, _ *driver.IssueMetadata) {
			a.Outputs[0].Owner = foreign
		}},
		{name: "issuer omitted in output metadata", owner: alice.owner, wantErr: "issuer in the metadata opening", mutate: func(a *actions.IssueAction, md *driver.IssueMetadata) {
			op := a.Outputs[0].Op.Clone()
			op.Issuer = nil
			md.Outputs[0].OutputMetadata = opBytes(t, op)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, md := f.issue("USD", []uint64{5}, tc.owner)
			if tc.mutate != nil {
				tc.mutate(a, md)
			}
			err := f.checkIssue(a, md)
			if tc.wantErr == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	f.pp.SetIssuers([]driver.Identity{f.issuer})
	a, md := f.issue("USD", []uint64{5}, alice.owner)
	a.Issuer = []byte("unauth")
	md.Issuer.Identity = a.Issuer
	require.ErrorContains(t, f.checkIssue(a, md), "not a recognized issuer")
}

func TestAuditorCheckTransfer(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newParty("alice"), f.newParty("bob")
	certMismatch := f.partyWith("bob", "mallory", f.root)

	tests := []struct {
		name    string
		outputs []*token.Token
		mutate  func(a *actions.TransferAction, md *driver.TransferMetadata, stored map[string]*token.Token, id *token.ID)
		wantErr string
	}{
		{name: "ok", outputs: []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(alice.owner, "USD", 6)}},
		{name: "ok redeem", outputs: []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(nil, "USD", 6)}},
		{
			name:    "redeem with bogus receiver",
			outputs: []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(nil, "USD", 6)},
			wantErr: "must not have receiver",
			mutate: func(_ *actions.TransferAction, md *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
				md.Outputs[1].Receivers = []*driver.AuditableIdentity{{Identity: bob.owner, AuditInfo: bob.ai}}
			},
		},
		{
			name:    "redeem with bogus audit info",
			outputs: []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(nil, "USD", 6)},
			wantErr: "must not have audit info",
			mutate: func(_ *actions.TransferAction, md *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
				md.Outputs[1].OutputAuditInfo = bob.ai
			},
		},
		{name: "sender audit info of another owner", wantErr: "does not match token owner", mutate: func(_ *actions.TransferAction, md *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
			md.Inputs[0].Senders[0].AuditInfo = bob.ai
		}},
		{name: "input value differs from the stored token", wantErr: "does not match the stored token value", mutate: func(_ *actions.TransferAction, _ *driver.TransferMetadata, stored map[string]*token.Token, id *token.ID) {
			stored[id.String()] = clearToken(alice.owner, "USD", 11)
		}},
		{name: "input type differs from the stored token", wantErr: "does not match the stored token type", mutate: func(_ *actions.TransferAction, _ *driver.TransferMetadata, stored map[string]*token.Token, id *token.ID) {
			stored[id.String()] = clearToken(alice.owner, "EUR", 10)
		}},
		{name: "input opening differs from commitment", wantErr: "commitment check failed", mutate: func(a *actions.TransferAction, _ *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
			a.Inputs[0].Input.Op.Value++
		}},
		{name: "unbalanced", wantErr: "does not balance", mutate: func(a *actions.TransferAction, md *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
			a.Outputs[0] = f.recommit(a.Outputs[0], "USD", 5)
			md.Outputs[0].OutputMetadata = opBytes(t, a.Outputs[0].Op)
		}},
		{name: "output audit info of another owner", wantErr: "does not match its owner", mutate: func(_ *actions.TransferAction, md *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
			md.Outputs[0].OutputAuditInfo = alice.ai
		}},
		{name: "output opening in metadata differs", wantErr: "does not match the action", mutate: func(a *actions.TransferAction, md *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
			op := a.Outputs[0].Op.Clone()
			op.Value++
			md.Outputs[0].OutputMetadata = opBytes(t, op)
		}},
		{name: "output with certificate of another eid", outputs: []*token.Token{clearToken(certMismatch.owner, "USD", 10)}, wantErr: "differs from audit info"},
		{name: "absent output metadata", wantErr: "missing metadata", mutate: func(_ *actions.TransferAction, md *driver.TransferMetadata, _ map[string]*token.Token, _ *token.ID) {
			md.Outputs[1] = nil
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, ids, outs := f.vault("USD", []uint64{10}, alice.owner)
			stored := map[string]*token.Token{ids[0].String(): clearToken(outs[0].Owner, "USD", 10)}
			targets := tc.outputs
			if targets == nil {
				targets = []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(alice.owner, "USD", 6)}
			}
			a, md, err := f.transfer(l, ids, targets)
			require.NoError(t, err)
			if tc.mutate != nil {
				tc.mutate(a, md, stored, ids[0])
			}
			err = f.checkTransfer(a, md, stored)
			if tc.wantErr == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestAuditorCheckNilMetadata(t *testing.T) {
	f := newFixture(t)
	require.ErrorContains(t, f.auditor(&fakeQE{}).AuditorCheck(t.Context(), &driver.TokenRequest{}, nil, "anchor"), "metadata cannot be nil")
}
