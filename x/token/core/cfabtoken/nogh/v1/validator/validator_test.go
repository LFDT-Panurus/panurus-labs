/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package validator_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/LFDT-Panurus/panurus/token/services/interop/encoding"
	"github.com/LFDT-Panurus/panurus/token/services/interop/htlc"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	cid "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/validator"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeVerifier struct{}

func (fakeVerifier) Verify(_, _ []byte) error { return nil }

type fakeDeserializer struct{ driver.Deserializer }

func (fakeDeserializer) GetOwnerVerifier(context.Context, driver.Identity) (driver.Verifier, error) {
	return fakeVerifier{}, nil
}

func (fakeDeserializer) GetIssuerVerifier(context.Context, driver.Identity) (driver.Verifier, error) {
	return fakeVerifier{}, nil
}

type fakeSigs struct{ err error }

func (f fakeSigs) HasBeenSignedBy(context.Context, driver.Identity, driver.Verifier) ([]byte, error) {
	return []byte("sigma"), f.err
}

func (fakeSigs) Signatures() [][]byte { return nil }

var issuerID = driver.Identity("issuer")

func newPP(t *testing.T) *setup.PublicParams {
	t.Helper()
	pp, err := setup.Setup(16)
	require.NoError(t, err)
	pp.AddIssuer(issuerID)

	return pp
}

func eidOwner(t *testing.T, pp *setup.PublicParams, eid string) []byte {
	t.Helper()
	rnd, err := cid.NewRandomness()
	require.NoError(t, err)
	e, err := cid.Commit(eid, rnd)
	require.NoError(t, err)
	id, err := identity.WrapWithType(cid.CommittedEIDIdentityType, e)
	require.NoError(t, err)

	return id
}

func newOut(t *testing.T, pp *setup.PublicParams, typ string, value uint64, owner []byte) *actions.Output {
	t.Helper()
	op, err := ctoken.NewOpening(token.Type(typ), value)
	require.NoError(t, err)
	c, err := ctoken.Commit(op)
	require.NoError(t, err)

	return &actions.Output{Owner: owner, Data: c, Op: op}
}

func transferCtx(pp *setup.PublicParams, ins, outs []*actions.Output) *validator.Context {
	ta := &actions.TransferAction{}
	for _, in := range ins {
		ta.Inputs = append(ta.Inputs, &actions.TransferActionInput{Input: in})
	}
	ta.Outputs = outs

	return &validator.Context{PP: pp, TransferAction: ta, Deserializer: fakeDeserializer{}, SignatureProvider: fakeSigs{}}
}

func TestTransferBalanceValidate(t *testing.T) {
	pp := newPP(t)
	alice, bob := eidOwner(t, pp, "alice"), eidOwner(t, pp, "bob")
	build := func(ins, outs []*actions.Output) *validator.Context {
		ctx := transferCtx(pp, ins, outs)
		ctx.TransferAction.Issuer = issuerID
		require.NoError(t, validator.TransferSignatureValidate(t.Context(), ctx))

		return ctx
	}
	in := func(v uint64) *actions.Output { return newOut(t, pp, "USD", v, alice) }
	out := func(v uint64) *actions.Output { return newOut(t, pp, "USD", v, bob) }

	tests := []struct {
		name    string
		ctx     func() *validator.Context
		wantErr string
	}{
		{"valid", func() *validator.Context {
			return build([]*actions.Output{in(7), in(3)}, []*actions.Output{out(4), out(6)})
		}, ""},
		{"sum mismatch", func() *validator.Context { return build([]*actions.Output{in(10)}, []*actions.Output{out(11)}) }, "does not match output sum"},
		{"mixed types", func() *validator.Context {
			return build([]*actions.Output{in(10)}, []*actions.Output{newOut(t, pp, "EUR", 10, bob)})
		}, "does not match type"},
		{"zero output", func() *validator.Context { return build([]*actions.Output{in(10)}, []*actions.Output{out(10), out(0)}) }, "zero value"},
		{"input opening mismatch", func() *validator.Context {
			i := in(10)
			i.Op.Value = 11

			return build([]*actions.Output{i}, []*actions.Output{out(11)})
		}, "invalid input"},
		{"output opening mismatch", func() *validator.Context {
			o := out(10)
			o.Op.BF = bytes.Repeat([]byte{5}, 32)

			return build([]*actions.Output{in(10)}, []*actions.Output{o})
		}, "invalid output"},
		{"value above max", func() *validator.Context {
			return build([]*actions.Output{in(math.MaxUint64)}, []*actions.Output{out(math.MaxUint64)})
		}, "exceeds the maximum"},
		{"sum overflow", func() *validator.Context {
			return build([]*actions.Output{in(pp.MaxTokenValue()), in(pp.MaxTokenValue())}, []*actions.Output{out(1)})
		}, "sum exceeds"},
		{"unsupported owner type", func() *validator.Context {
			o, err := identity.WrapWithType(2, []byte("x509"))
			require.NoError(t, err)

			return build([]*actions.Output{in(10)}, []*actions.Output{newOut(t, pp, "USD", 10, o)})
		}, "unsupported owner identity type"},
		{"owner not a point", func() *validator.Context {
			o, err := identity.WrapWithType(cid.CommittedEIDIdentityType, []byte("junk"))
			require.NoError(t, err)

			return build([]*actions.Output{in(10)}, []*actions.Output{newOut(t, pp, "USD", 10, o)})
		}, "invalid eid commitment"},
		{"commitment of the wrong length", func() *validator.Context {
			o := out(10)
			o.Data = make([]byte, 64)

			return build([]*actions.Output{in(10)}, []*actions.Output{o})
		}, "invalid output"},
		{"commitment of zeros", func() *validator.Context {
			o := out(10)
			o.Data = make([]byte, ctoken.DigestSize)

			return build([]*actions.Output{in(10)}, []*actions.Output{o})
		}, "invalid output"},
		{"redeem output", func() *validator.Context {
			return build([]*actions.Output{in(10)}, []*actions.Output{newOut(t, pp, "USD", 10, nil)})
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.TransferBalanceValidate(t.Context(), tc.ctx())
			if tc.wantErr == "" {
				require.NoError(t, err)

				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestTransferSignatureValidate(t *testing.T) {
	pp := newPP(t)
	alice := eidOwner(t, pp, "alice")
	in := newOut(t, pp, "USD", 5, alice)

	ctx := transferCtx(pp, []*actions.Output{in}, []*actions.Output{newOut(t, pp, "USD", 5, alice)})
	ctx.SignatureProvider = fakeSigs{err: errors.New("bad signature")}
	require.ErrorContains(t, validator.TransferSignatureValidate(t.Context(), ctx), "bad signature")

	ctx = transferCtx(pp, nil, []*actions.Output{in})
	require.Error(t, validator.TransferSignatureValidate(t.Context(), ctx))

	// a redeem needs an authorized issuer when the public parameters list issuers
	ctx = transferCtx(pp, []*actions.Output{in}, []*actions.Output{newOut(t, pp, "USD", 5, nil)})
	require.Error(t, validator.TransferSignatureValidate(t.Context(), ctx))
	ctx.TransferAction.Issuer = driver.Identity("other")
	require.Error(t, validator.TransferSignatureValidate(t.Context(), ctx))
	ctx = transferCtx(pp, []*actions.Output{in}, []*actions.Output{newOut(t, pp, "USD", 5, nil)})
	ctx.TransferAction.Issuer = issuerID
	require.NoError(t, validator.TransferSignatureValidate(t.Context(), ctx))
	assert.Len(t, ctx.Signatures, 2)
}

func TestIssueValidate(t *testing.T) {
	pp := newPP(t)
	alice := eidOwner(t, pp, "alice")
	mk := func(issuer driver.Identity, outs ...*actions.Output) *validator.Context {
		return &validator.Context{
			PP:                pp,
			IssueAction:       &actions.IssueAction{Issuer: issuer, Outputs: outs},
			Deserializer:      fakeDeserializer{},
			SignatureProvider: fakeSigs{},
		}
	}
	bad := newOut(t, pp, "USD", 5, alice)
	bad.Op.Value = 6

	tests := []struct {
		name    string
		ctx     *validator.Context
		wantErr string
	}{
		{"valid", mk(issuerID, newOut(t, pp, "USD", 5, alice)), ""},
		{"unauthorized issuer", mk(driver.Identity("other"), newOut(t, pp, "USD", 5, alice)), "not authorized"},
		{"commitment mismatch", mk(issuerID, bad), "invalid output"},
		{"zero value", mk(issuerID, newOut(t, pp, "USD", 0, alice)), "zero value"},
		{"redeem output", mk(issuerID, newOut(t, pp, "USD", 5, nil)), "redeem"},
		{"no outputs", mk(issuerID), "output"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.IssueValidate(t.Context(), tc.ctx)
			if tc.wantErr == "" && tc.name == "valid" {
				require.NoError(t, err)

				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestTransferBalanceValidateHTLCOwner(t *testing.T) {
	pp := newPP(t)
	alice, bob := eidOwner(t, pp, "alice"), eidOwner(t, pp, "bob")
	x509ID, err := identity.WrapWithType(2, []byte("x509"))
	require.NoError(t, err)

	script := func(sender, recipient []byte) []byte {
		raw, err := json.Marshal(&htlc.Script{
			Sender:    sender,
			Recipient: recipient,
			Deadline:  time.Now().Add(time.Hour),
			HashInfo:  htlc.HashInfo{Hash: []byte("h"), HashFunc: crypto.SHA256, HashEncoding: encoding.Base64},
		})
		require.NoError(t, err)
		id, err := identity.WrapWithType(htlc.ScriptType, raw)
		require.NoError(t, err)

		return id
	}
	run := func(owner []byte) error {
		ctx := transferCtx(pp, []*actions.Output{newOut(t, pp, "USD", 5, alice)}, []*actions.Output{newOut(t, pp, "USD", 5, owner)})
		ctx.TransferAction.Issuer = issuerID
		require.NoError(t, validator.TransferSignatureValidate(t.Context(), ctx))

		return validator.TransferBalanceValidate(t.Context(), ctx)
	}

	require.NoError(t, run(script(alice, bob)))
	require.ErrorContains(t, run(script(alice, x509ID)), "must be an eid-commitment identity")
	require.ErrorContains(t, run(script(x509ID, bob)), "must be an eid-commitment identity")

	// HTLC owner is rejected on issue
	issueCtx := &validator.Context{
		PP:                pp,
		IssueAction:       &actions.IssueAction{Issuer: issuerID, Outputs: []*actions.Output{newOut(t, pp, "USD", 5, script(alice, bob))}},
		Deserializer:      fakeDeserializer{},
		SignatureProvider: fakeSigs{},
	}
	require.ErrorContains(t, validator.IssueValidate(t.Context(), issueCtx), "htlc owner is not allowed")
}

func TestActionDeserializerNilRequest(t *testing.T) {
	_, _, err := (&validator.ActionDeserializer{}).DeserializeActions(nil)
	require.Error(t, err)
}

func FuzzActionDeserializer(f *testing.F) {
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte{1, 0, 0, 0, 0}, []byte{1, 0, 0, 0, 0})
	f.Fuzz(func(_ *testing.T, issueRaw, transferRaw []byte) {
		tr := &driver.TokenRequest{}
		tr.Actions = []*driver.TypedAction{
			{Type: 1, Raw: issueRaw},
			{Type: 2, Raw: transferRaw},
		}
		ad := &validator.ActionDeserializer{Limits: utils.DefaultResourceLimits()}
		_, _, _ = ad.DeserializeActions(tr)
	})
}
