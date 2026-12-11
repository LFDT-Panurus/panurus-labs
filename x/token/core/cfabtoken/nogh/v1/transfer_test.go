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
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransfer(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newParty("alice"), f.newParty("bob")
	foreign, err := identity.WrapWithType(1, []byte("x"))
	require.NoError(t, err)

	tests := []struct {
		name    string
		outputs []*token.Token
		corrupt func(l *fakeLoader, ids []*token.ID)
		wantErr string
		redeem  bool
	}{
		{name: "ok with change", outputs: []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(alice.owner, "USD", 6)}},
		{name: "redeem", redeem: true, outputs: []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(nil, "USD", 6)}},
		{name: "output above inputs", outputs: []*token.Token{clearToken(bob.owner, "USD", 11)}, wantErr: "does not match output sum"},
		{name: "output below inputs", outputs: []*token.Token{clearToken(bob.owner, "USD", 9)}, wantErr: "does not match output sum"},
		{name: "wrong output type", outputs: []*token.Token{clearToken(bob.owner, "EUR", 10)}, wantErr: "does not match type"},
		{name: "zero output", outputs: []*token.Token{clearToken(bob.owner, "USD", 0), clearToken(bob.owner, "USD", 10)}, wantErr: "zero value"},
		{name: "foreign owner type", outputs: []*token.Token{clearToken(foreign, "USD", 10)}, wantErr: "unsupported owner identity type"},
		{name: "no outputs", wantErr: "at least one"},
		{name: "opening does not match commitment", outputs: []*token.Token{clearToken(bob.owner, "USD", 10)}, wantErr: "commitment check failed",
			corrupt: func(l *fakeLoader, ids []*token.ID) {
				tok := l.toks[ids[0].String()]
				op := &ctoken.Opening{}
				require.NoError(t, op.Deserialize(tok.Metadata))
				op.Value++
				tok.Metadata = opBytes(t, op)
				l.toks[ids[0].String()] = tok
			}},
		{name: "unknown input", outputs: []*token.Token{clearToken(bob.owner, "USD", 10)}, wantErr: "failed to load tokens",
			corrupt: func(l *fakeLoader, ids []*token.ID) { delete(l.toks, ids[0].String()) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, ids, _ := f.vault("USD", []uint64{10}, alice.owner)
			if tc.corrupt != nil {
				tc.corrupt(l, ids)
			}
			a, md, err := f.transfer(l, ids, tc.outputs)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)

				return
			}
			require.NoError(t, err)
			require.Len(t, a.Inputs, 1)
			require.Len(t, md.Inputs, 1)
			require.Len(t, a.Outputs, len(tc.outputs))
			assert.Equal(t, ids[0], md.Inputs[0].TokenID)
			assert.Equal(t, alice.ai, md.Inputs[0].Senders[0].AuditInfo)
			assert.Equal(t, tc.redeem, a.IsRedeem())
			for i, out := range a.Outputs {
				assert.Equal(t, opBytes(t, out.Op), md.Outputs[i].OutputMetadata)
				if out.IsRedeem() {
					assert.Empty(t, md.Outputs[i].OutputAuditInfo)

					continue
				}
				assert.NotEmpty(t, md.Outputs[i].OutputAuditInfo)
			}
			require.NoError(t, f.transferService(l).VerifyTransfer(t.Context(), a, md.Outputs))
		})
	}
}

func TestTransferMultipleInputs(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newParty("alice"), f.newParty("bob")
	l, ids, _ := f.vault("USD", []uint64{3, 4}, alice.owner, alice.owner)
	a, md, err := f.transfer(l, ids, []*token.Token{clearToken(bob.owner, "USD", 7)})
	require.NoError(t, err)
	require.Len(t, a.Inputs, 2)
	require.NoError(t, f.transferService(l).VerifyTransfer(t.Context(), a, md.Outputs))

	// mixed input types
	l2, ids2, _ := f.vault("USD", []uint64{3}, alice.owner)
	l3, ids3, _ := f.vault("EUR", []uint64{4}, alice.owner)
	ids3[0].TxId = "tx2"
	l2.toks[ids3[0].String()] = l3.toks[(&token.ID{TxId: "tx", Index: 0}).String()]
	_, _, err = f.transfer(l2, []*token.ID{ids2[0], ids3[0]}, []*token.Token{clearToken(bob.owner, "USD", 7)})
	require.ErrorContains(t, err, "does not match type")
}

func TestVerifyTransfer(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newParty("alice"), f.newParty("bob")

	tests := []struct {
		name    string
		mutate  func(a *actions.TransferAction, md []*driver.TransferOutputMetadata)
		wantErr string
	}{
		{name: "ok", mutate: func(*actions.TransferAction, []*driver.TransferOutputMetadata) {}},
		{name: "unbalanced", wantErr: "does not match output sum", mutate: func(a *actions.TransferAction, _ []*driver.TransferOutputMetadata) {
			a.Outputs[0] = f.recommit(a.Outputs[0], "USD", 5)
		}},
		{name: "mixed type", wantErr: "mixed token types", mutate: func(a *actions.TransferAction, _ []*driver.TransferOutputMetadata) {
			a.Outputs[0] = f.recommit(a.Outputs[0], "EUR", 4)
		}},
		{name: "input opening differs from commitment", wantErr: "commitment check failed", mutate: func(a *actions.TransferAction, _ []*driver.TransferOutputMetadata) {
			a.Inputs[0].Input.Op.Value++
		}},
		{name: "metadata opening differs", wantErr: "does not match the action", mutate: func(a *actions.TransferAction, md []*driver.TransferOutputMetadata) {
			op := a.Outputs[0].Op.Clone()
			op.Value++
			md[0].OutputMetadata = opBytes(t, op)
		}},
		{name: "opening without receivers", wantErr: "missing receivers", mutate: func(_ *actions.TransferAction, md []*driver.TransferOutputMetadata) {
			md[0].Receivers = nil
		}},
		{name: "issuer in metadata opening", wantErr: "issuer in the metadata opening", mutate: func(a *actions.TransferAction, md []*driver.TransferOutputMetadata) {
			op := a.Outputs[0].Op.Clone()
			op.Issuer = []byte("some issuer")
			md[0].OutputMetadata = opBytes(t, op)
		}},
		{name: "wrong receiver audit info", wantErr: "failed matching audit info", mutate: func(_ *actions.TransferAction, md []*driver.TransferOutputMetadata) {
			md[0].Receivers[0].AuditInfo = alice.ai
		}},
		{name: "spoofed receiver identity", wantErr: "missing from the receivers", mutate: func(_ *actions.TransferAction, md []*driver.TransferOutputMetadata) {
			md[0].Receivers = []*driver.AuditableIdentity{{Identity: alice.owner, AuditInfo: alice.ai}}
		}},
		{name: "nil receiver entry", wantErr: "missing from the receivers", mutate: func(_ *actions.TransferAction, md []*driver.TransferOutputMetadata) {
			md[0].Receivers = []*driver.AuditableIdentity{nil}
		}},
		{name: "foreign owner", wantErr: "unsupported owner identity type", mutate: func(a *actions.TransferAction, _ []*driver.TransferOutputMetadata) {
			var err error
			a.Outputs[0].Owner, err = identity.WrapWithType(1, []byte("x"))
			require.NoError(t, err)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, ids, _ := f.vault("USD", []uint64{10}, alice.owner)
			a, md, err := f.transfer(l, ids, []*token.Token{clearToken(bob.owner, "USD", 4), clearToken(alice.owner, "USD", 6)})
			require.NoError(t, err)
			tc.mutate(a, md.Outputs)
			err = f.transferService(l).VerifyTransfer(t.Context(), a, md.Outputs)
			if tc.wantErr == "" {
				require.NoError(t, err)

				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
	require.Error(t, f.transferService(nil).VerifyTransfer(t.Context(), nil, nil))

	l, ids, _ := f.vault("USD", []uint64{10}, alice.owner)
	a, md, err := f.transfer(l, ids, []*token.Token{clearToken(nil, "USD", 10)})
	require.NoError(t, err)
	f.pp.SetIssuers([]driver.Identity{f.issuer})
	a.Issuer = []byte("unauth")
	require.ErrorContains(t, f.transferService(l).VerifyTransfer(t.Context(), a, md.Outputs), "not a recognized issuer")
}
