/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1_test

import (
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssue(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newParty("alice"), f.newParty("bob")
	foreign, err := identity.WrapWithType(1, []byte("x509-like"))
	require.NoError(t, err)

	tests := []struct {
		name    string
		issuer  driver.Identity
		typ     string
		values  []uint64
		owners  [][]byte
		wantErr string
	}{
		{name: "ok", issuer: f.issuer, typ: "USD", values: []uint64{10, 20}, owners: [][]byte{alice.owner, bob.owner}},
		{name: "no issuer", typ: "USD", values: []uint64{1}, owners: [][]byte{alice.owner}, wantErr: "should be defined"},
		{name: "no type", issuer: f.issuer, values: []uint64{1}, owners: [][]byte{alice.owner}, wantErr: "should be defined"},
		{name: "length mismatch", issuer: f.issuer, typ: "USD", values: []uint64{1, 2}, owners: [][]byte{alice.owner}, wantErr: "does not match number of owners"},
		{name: "empty owner", issuer: f.issuer, typ: "USD", values: []uint64{1}, owners: [][]byte{nil}, wantErr: "recipients should be defined"},
		{name: "zero value", issuer: f.issuer, typ: "USD", values: []uint64{0}, owners: [][]byte{alice.owner}, wantErr: "zero value"},
		{name: "above max", issuer: f.issuer, typ: "USD", values: []uint64{f.pp.MaxTokenValue() + 1}, owners: [][]byte{alice.owner}, wantErr: "exceeds the maximum"},
		{name: "foreign owner type", issuer: f.issuer, typ: "USD", values: []uint64{1}, owners: [][]byte{foreign}, wantErr: "unsupported owner identity type"},
		{name: "garbage owner", issuer: f.issuer, typ: "USD", values: []uint64{1}, owners: [][]byte{[]byte("junk")}, wantErr: "invalid owner"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, md, err := f.issueService().Issue(t.Context(), tc.issuer, tokenType(tc.typ), tc.values, tc.owners, nil)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)

				return
			}
			require.NoError(t, err)
			action := a.(*actions.IssueAction)
			require.Len(t, action.Outputs, len(tc.values))
			for i, out := range action.Outputs {
				require.Len(t, out.Data, ctoken.DigestSize)
				require.NoError(t, ctoken.Verify(out.Data, out.Op))
				assert.Equal(t, tc.values[i], out.Op.Value)
				// the metadata opening is the action opening plus the issuer
				withIssuer := out.Op.Clone()
				withIssuer.Issuer = tc.issuer
				assert.Equal(t, opBytes(t, withIssuer), md.Outputs[i].OutputMetadata)
				assert.Equal(t, tc.owners[i], out.Owner)
				assert.NotEmpty(t, md.Outputs[i].OutputAuditInfo)
				require.Len(t, md.Outputs[i].Receivers, 1)
			}
			require.NoError(t, f.issueService().VerifyIssue(t.Context(), a, md.Outputs))
		})
	}
}

func TestVerifyIssue(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newParty("alice"), f.newParty("bob")

	tests := []struct {
		name    string
		mutate  func(a *actions.IssueAction, md []*driver.IssueOutputMetadata)
		wantErr string
	}{
		{name: "ok", mutate: func(*actions.IssueAction, []*driver.IssueOutputMetadata) {}},
		{name: "absent metadata is skipped", mutate: func(_ *actions.IssueAction, md []*driver.IssueOutputMetadata) { md[0] = nil }},
		{name: "opening in metadata differs", wantErr: "does not match the action", mutate: func(a *actions.IssueAction, md []*driver.IssueOutputMetadata) {
			op := a.Outputs[0].Op.Clone()
			op.Value++
			md[0].OutputMetadata = opBytes(t, op)
		}},
		{name: "issuer in metadata differs from the action", wantErr: "issuer in the metadata opening", mutate: func(a *actions.IssueAction, md []*driver.IssueOutputMetadata) {
			op := a.Outputs[0].Op.Clone()
			op.Issuer = []byte("another issuer")
			md[0].OutputMetadata = opBytes(t, op)
		}},
		{name: "issuer omitted in metadata", wantErr: "issuer in the metadata opening", mutate: func(a *actions.IssueAction, md []*driver.IssueOutputMetadata) {
			op := a.Outputs[0].Op.Clone()
			op.Issuer = nil
			md[0].OutputMetadata = opBytes(t, op)
		}},
		{name: "wrong receiver audit info", wantErr: "failed matching audit info", mutate: func(_ *actions.IssueAction, md []*driver.IssueOutputMetadata) {
			md[0].Receivers[0].AuditInfo = bob.ai
		}},
		{name: "spoofed receiver identity", wantErr: "missing from the receivers", mutate: func(_ *actions.IssueAction, md []*driver.IssueOutputMetadata) {
			md[0].Receivers = []*driver.AuditableIdentity{{Identity: bob.owner, AuditInfo: bob.ai}}
		}},
		{name: "nil receiver entry", wantErr: "missing from the receivers", mutate: func(_ *actions.IssueAction, md []*driver.IssueOutputMetadata) {
			md[0].Receivers = []*driver.AuditableIdentity{nil}
		}},
		{name: "no receivers", wantErr: "missing receivers", mutate: func(_ *actions.IssueAction, md []*driver.IssueOutputMetadata) {
			md[0].Receivers = nil
		}},
		{name: "commitment of another value", wantErr: "commitment check failed", mutate: func(a *actions.IssueAction, _ []*driver.IssueOutputMetadata) {
			a.Outputs[0].Op.Value++
		}},
		{name: "foreign owner", wantErr: "unsupported owner identity type", mutate: func(a *actions.IssueAction, _ []*driver.IssueOutputMetadata) {
			var err error
			a.Outputs[0].Owner, err = identity.WrapWithType(1, []byte("x"))
			require.NoError(t, err)
		}},
		{name: "redeem output", wantErr: "cannot be a redeem", mutate: func(a *actions.IssueAction, _ []*driver.IssueOutputMetadata) {
			a.Outputs[0].Owner = nil
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, md := f.issue("USD", []uint64{5, 6}, alice.owner, bob.owner)
			tc.mutate(a, md.Outputs)
			err := f.issueService().VerifyIssue(t.Context(), a, md.Outputs)
			if tc.wantErr == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
	require.Error(t, f.issueService().VerifyIssue(t.Context(), nil, nil))
	a, md := f.issue("USD", []uint64{5}, alice.owner)
	require.ErrorContains(t, f.issueService().VerifyIssue(t.Context(), a, append(md.Outputs, nil)), "does not match number of metadata")

	f.pp.SetIssuers([]driver.Identity{f.issuer})
	unauth := &actions.IssueAction{Issuer: []byte("unauth"), Outputs: a.Outputs}
	require.ErrorContains(t, f.issueService().VerifyIssue(t.Context(), unauth, md.Outputs), "not a recognized issuer")
}
