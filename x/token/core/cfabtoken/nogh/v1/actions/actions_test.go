/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package actions_test

import (
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	tok "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func lim(f func(l *utils.ResourceLimits)) utils.ResourceLimits {
	l := utils.DefaultResourceLimits()
	f(&l)

	return l
}

func newOutput(tb testing.TB, typ tok.Type, value uint64, owner string) *actions.Output {
	tb.Helper()
	op, err := token.NewOpening(typ, value)
	require.NoError(tb, err)
	var o []byte
	if owner != "" {
		o = []byte(owner)
	}

	c, err := token.Commit(op)
	require.NoError(tb, err)

	return &actions.Output{Owner: o, Data: c, Op: op}
}

func validIssue(tb testing.TB) *actions.IssueAction {
	tb.Helper()

	return &actions.IssueAction{
		Issuer:   []byte("issuer"),
		Outputs:  []*actions.Output{newOutput(tb, "TOK", 5, "alice"), newOutput(tb, "TOK", 7, "bob")},
		Metadata: map[string][]byte{"k": []byte("v")},
	}
}

func validTransfer(tb testing.TB) *actions.TransferAction {
	tb.Helper()

	return &actions.TransferAction{
		Inputs: []*actions.TransferActionInput{
			{ID: &tok.ID{TxId: "tx1", Index: 1}, Input: newOutput(tb, "TOK", 12, "alice")},
		},
		Outputs:  []*actions.Output{newOutput(tb, "TOK", 5, "bob"), newOutput(tb, "TOK", 7, "")},
		Metadata: map[string][]byte{"k": []byte("v")},
		Issuer:   []byte("issuer"),
	}
}

func TestIssueRoundTrip(t *testing.T) {
	a := validIssue(t)
	require.NoError(t, a.Validate())
	raw, err := a.Serialize()
	require.NoError(t, err)

	b := &actions.IssueAction{}
	require.NoError(t, b.Deserialize(raw))
	raw2, err := b.Serialize()
	require.NoError(t, err)
	assert.Equal(t, raw, raw2)
	assert.Equal(t, 2, b.NumOutputs())
	assert.Equal(t, uint64(7), b.Outputs[1].Opening().Value)
	assert.False(t, b.IsAnonymous())
	assert.False(t, b.IsGraphHiding())
	assert.Equal(t, 0, b.NumInputs())

	// ledger bytes do not contain the opening
	ser, err := b.GetSerializedOutputs()
	require.NoError(t, err)
	tk := &token.Token{}
	require.NoError(t, tk.Deserialize(ser[0]))
	assert.Equal(t, []byte("alice"), tk.Owner)
	assert.Equal(t, b.Outputs[0].Data, tk.Data)
	bf, err := b.Outputs[0].Op.Serialize()
	require.NoError(t, err)
	assert.NotContains(t, string(ser[0]), string(bf))
}

func TestTransferRoundTrip(t *testing.T) {
	a := validTransfer(t)
	require.NoError(t, a.Validate())
	raw, err := a.Serialize()
	require.NoError(t, err)

	b := &actions.TransferAction{}
	require.NoError(t, b.Deserialize(raw))
	raw2, err := b.Serialize()
	require.NoError(t, err)
	assert.Equal(t, raw, raw2)
	assert.Equal(t, "tx1", b.GetInputs()[0].TxId)
	assert.Equal(t, uint64(12), b.Inputs[0].Opening().Value)
	assert.True(t, b.IsRedeem())
	assert.True(t, b.IsRedeemAt(1))
	assert.False(t, b.IsRedeemAt(0))
	assert.False(t, b.IsRedeemAt(9))
	assert.Equal(t, []byte("issuer"), b.GetIssuer().Bytes())
	assert.Len(t, b.InputOpenings(), 1)
	assert.Len(t, b.OutputOpenings(), 2)

	ins, err := b.GetSerializedInputs()
	require.NoError(t, err)
	exp, err := b.Inputs[0].Input.Serialize()
	require.NoError(t, err)
	assert.Equal(t, [][]byte{exp}, ins)
	out, err := b.SerializeOutputAt(0)
	require.NoError(t, err)
	outs, err := b.GetSerializedOutputs()
	require.NoError(t, err)
	assert.Equal(t, outs[0], out)
	_, err = b.SerializeOutputAt(2)
	require.Error(t, err)
}

func TestIssueValidate(t *testing.T) {
	zero := newOutput(t, "TOK", 5, "alice")
	zero.Op.Value = 0
	noData := newOutput(t, "TOK", 5, "alice")
	noData.Data = nil
	shortData := newOutput(t, "TOK", 5, "alice")
	shortData.Data = shortData.Data[:31]
	noOp := newOutput(t, "TOK", 5, "alice")
	noOp.Op = nil
	noBF := newOutput(t, "TOK", 5, "alice")
	noBF.Op.BF = nil
	noType := newOutput(t, "TOK", 5, "alice")
	noType.Op.Type = ""

	tests := []struct {
		name   string
		mutate func(a *actions.IssueAction)
		errMsg string
	}{
		{"no issuer", func(a *actions.IssueAction) { a.Issuer = nil }, "issuer"},
		{"no outputs", func(a *actions.IssueAction) { a.Outputs = nil }, "no outputs"},
		{"nil output", func(a *actions.IssueAction) { a.Outputs[1] = nil }, "empty output"},
		{"zero value", func(a *actions.IssueAction) { a.Outputs[0] = zero }, "zero value"},
		{"no data", func(a *actions.IssueAction) { a.Outputs[0] = noData }, "commitment"},
		{"short commitment", func(a *actions.IssueAction) { a.Outputs[0] = shortData }, "commitment length"},
		{"no opening", func(a *actions.IssueAction) { a.Outputs[0] = noOp }, "opening"},
		{"no bf", func(a *actions.IssueAction) { a.Outputs[0] = noBF }, "blinding"},
		{"no type", func(a *actions.IssueAction) { a.Outputs[0] = noType }, "type"},
		{"mixed types", func(a *actions.IssueAction) { a.Outputs[1] = newOutput(t, "OTHER", 1, "bob") }, "mixed"},
		{"too many outputs", func(a *actions.IssueAction) { a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxOutputs = 1 })) }, actions.ErrTooManyOutputs.Error()},
		{"metadata entries", func(a *actions.IssueAction) {
			a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxMetadataEntries = 1 }))
			a.Metadata = map[string][]byte{"a": nil, "b": nil}
		}, actions.ErrTooManyMetadataEntries.Error()},
		{"metadata value", func(a *actions.IssueAction) {
			a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxMetadataValueBytes = 1 }))
			a.Metadata = map[string][]byte{"a": []byte("xx")}
		}, actions.ErrMetadataValueTooLarge.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := validIssue(t)
			tc.mutate(a)
			err := a.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errMsg)
		})
	}
}

func TestTransferValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(a *actions.TransferAction)
		errMsg string
	}{
		{"no inputs", func(a *actions.TransferAction) { a.Inputs = nil }, "inputs"},
		{"nil input", func(a *actions.TransferAction) { a.Inputs[0] = nil }, "empty input"},
		{"nil id", func(a *actions.TransferAction) { a.Inputs[0].ID = nil }, "ID"},
		{"empty tx id", func(a *actions.TransferAction) { a.Inputs[0].ID.TxId = "" }, "tx id"},
		{"nil input token", func(a *actions.TransferAction) { a.Inputs[0].Input = nil }, "empty token"},
		{"input no owner", func(a *actions.TransferAction) { a.Inputs[0].Input.Owner = nil }, "owner"},
		{"input no opening", func(a *actions.TransferAction) { a.Inputs[0].Input.Op = nil }, "opening"},
		{"no outputs", func(a *actions.TransferAction) { a.Outputs = nil }, "no outputs"},
		{"nil output", func(a *actions.TransferAction) { a.Outputs[0] = nil }, "empty output"},
		{"zero output", func(a *actions.TransferAction) { a.Outputs[0].Op.Value = 0 }, "zero value"},
		{"mixed output types", func(a *actions.TransferAction) { a.Outputs[0].Op.Type = "X" }, "mixed"},
		{"input type differs", func(a *actions.TransferAction) { a.Inputs[0].Input.Op.Type = "X" }, "mixed"},
		{"duplicate input", func(a *actions.TransferAction) {
			a.Inputs = append(a.Inputs, &actions.TransferActionInput{
				ID:    &tok.ID{TxId: a.Inputs[0].ID.TxId, Index: a.Inputs[0].ID.Index},
				Input: a.Inputs[0].Input,
			})
		}, "duplicate"},
		{"too many inputs", func(a *actions.TransferAction) {
			a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxInputs = 1 }))
			a.Inputs = append(a.Inputs, a.Inputs[0], a.Inputs[0])
		}, actions.ErrTooManyInputs.Error()},
		{"too many outputs", func(a *actions.TransferAction) { a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxOutputs = 1 })) }, actions.ErrTooManyOutputs.Error()},
		{"metadata key", func(a *actions.TransferAction) {
			a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxMetadataKeyBytes = 1 }))
			a.Metadata = map[string][]byte{"long": nil}
		}, actions.ErrMetadataKeyTooLarge.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := validTransfer(t)
			tc.mutate(a)
			err := a.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errMsg)
		})
	}
}

func TestNilEntriesSerialize(t *testing.T) {
	i := validIssue(t)
	i.Outputs[0] = nil
	_, err := i.Serialize()
	require.Error(t, err)
	_, err = i.GetSerializedOutputs()
	require.Error(t, err)

	tr := validTransfer(t)
	tr.Outputs[0] = nil
	_, err = tr.Serialize()
	require.Error(t, err)
	_, err = tr.SerializeOutputAt(0)
	require.Error(t, err)
	assert.False(t, tr.IsRedeemAt(0))

	tr = validTransfer(t)
	tr.Inputs[0] = nil
	_, err = tr.Serialize()
	require.Error(t, err)
	ins, err := tr.GetSerializedInputs()
	require.NoError(t, err)
	assert.Equal(t, [][]byte{nil}, ins)
	assert.Nil(t, tr.GetInputs()[0])
}

func TestDeserializeMalformed(t *testing.T) {
	issueRaw, err := validIssue(t).Serialize()
	require.NoError(t, err)
	transferRaw, err := validTransfer(t).Serialize()
	require.NoError(t, err)

	cases := []struct {
		name string
		raw  []byte
		de   func([]byte) error
	}{
		{"issue", issueRaw, func(b []byte) error { return (&actions.IssueAction{}).Deserialize(b) }},
		{"transfer", transferRaw, func(b []byte) error { return (&actions.TransferAction{}).Deserialize(b) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.NoError(t, c.de(c.raw))
			require.Error(t, c.de(nil))
			require.Error(t, c.de(append(append([]byte(nil), c.raw...), 0)), "trailing byte")
			for n := range len(c.raw) {
				require.Errorf(t, c.de(c.raw[:n]), "truncated to %d", n)
			}
			bad := append([]byte(nil), c.raw...)
			bad[0] = 9
			require.Error(t, c.de(bad), "version")
		})
	}
}

func TestDeserializeLimits(t *testing.T) {
	issueRaw, err := validIssue(t).Serialize()
	require.NoError(t, err)
	a := &actions.IssueAction{}
	a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxOutputs = 1 }))
	require.ErrorIs(t, a.Deserialize(issueRaw), actions.ErrTooManyOutputs)

	a = &actions.IssueAction{}
	a.SetLimits(lim(func(l *utils.ResourceLimits) {
		l.MaxMetadataValueBytes = 0 + 1
		l.MaxMetadataKeyBytes = 1
		l.MaxMetadataEntries = 1
	}))
	require.NoError(t, a.Deserialize(issueRaw))

	big := validIssue(t)
	big.Metadata = map[string][]byte{"k": []byte("too long")}
	raw, err := big.Serialize()
	require.NoError(t, err)
	a = &actions.IssueAction{}
	a.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxMetadataValueBytes = 2 }))
	require.ErrorIs(t, a.Deserialize(raw), actions.ErrMetadataValueTooLarge)

	trRaw, err := validTransfer(t).Serialize()
	require.NoError(t, err)
	tr := &actions.TransferAction{}
	tr.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxInputs = 1; l.MaxOutputs = 1 }))
	require.ErrorIs(t, tr.Deserialize(trRaw), actions.ErrTooManyOutputs)
	tr = &actions.TransferAction{}
	require.NoError(t, tr.Deserialize(trRaw))
}

func TestLegacyInputsRoundTrip(t *testing.T) {
	t.Run("transfer with mixed native and legacy inputs", func(t *testing.T) {
		tr := &actions.TransferAction{
			Inputs: []*actions.TransferActionInput{
				{ID: &tok.ID{TxId: "tx1", Index: 0}, Input: newOutput(t, "USD", 5, "alice")},
				{ID: &tok.ID{TxId: "tx2", Index: 1}, LedgerToken: []byte("fabtoken-raw-bytes")},
				{ID: &tok.ID{TxId: "tx3", Index: 2}, LedgerToken: []byte("comm-raw-bytes"), LedgerMetadata: []byte("comm-meta-bytes")},
			},
			Outputs: []*actions.Output{newOutput(t, "USD", 15, "bob")},
		}
		require.NoError(t, tr.Validate())
		raw, err := tr.Serialize()
		require.NoError(t, err)

		got := &actions.TransferAction{}
		require.NoError(t, got.Deserialize(raw))
		require.NoError(t, got.Validate())

		assert.False(t, got.Inputs[0].IsLegacy())
		assert.True(t, got.Inputs[1].IsLegacy())
		assert.Nil(t, got.Inputs[1].LedgerMetadata)
		assert.True(t, got.Inputs[2].IsLegacy())
		assert.Equal(t, []byte("comm-meta-bytes"), got.Inputs[2].LedgerMetadata)

		serIns, err := got.GetSerializedInputs()
		require.NoError(t, err)
		assert.Len(t, serIns, 3)
		assert.Equal(t, []byte("fabtoken-raw-bytes"), serIns[1])
		assert.Equal(t, []byte("comm-raw-bytes"), serIns[2])

		raw2, err := got.Serialize()
		require.NoError(t, err)
		assert.Equal(t, raw, raw2)
	})

	t.Run("transfer rejects conflicting or incomplete legacy input", func(t *testing.T) {
		both := &actions.TransferAction{
			Inputs: []*actions.TransferActionInput{
				{ID: &tok.ID{TxId: "tx1", Index: 0}, Input: newOutput(t, "USD", 5, "alice"), LedgerToken: []byte("x")},
			},
			Outputs: []*actions.Output{newOutput(t, "USD", 5, "bob")},
		}
		require.Error(t, both.Validate())
		_, err := both.Serialize()
		require.Error(t, err)

		metaOnly := &actions.TransferAction{
			Inputs: []*actions.TransferActionInput{
				{ID: &tok.ID{TxId: "tx1", Index: 0}, LedgerMetadata: []byte("m")},
			},
			Outputs: []*actions.Output{newOutput(t, "USD", 5, "bob")},
		}
		require.Error(t, metaOnly.Validate())
	})

	t.Run("issue with legacy upgrade inputs", func(t *testing.T) {
		ia := &actions.IssueAction{
			Issuer: []byte("issuer"),
			Inputs: []*actions.IssueActionInput{
				{ID: &tok.ID{TxId: "tx1", Index: 0}, LedgerToken: []byte("fabtoken-raw")},
				{ID: &tok.ID{TxId: "tx2", Index: 3}, LedgerToken: []byte("comm-raw"), LedgerMetadata: []byte("comm-meta")},
			},
			Outputs: []*actions.Output{newOutput(t, "USD", 10, "alice")},
		}
		require.NoError(t, ia.Validate())
		raw, err := ia.Serialize()
		require.NoError(t, err)

		got := &actions.IssueAction{}
		require.NoError(t, got.Deserialize(raw))
		require.NoError(t, got.Validate())
		assert.Equal(t, 2, got.NumInputs())
		assert.Equal(t, []*tok.ID{{TxId: "tx1", Index: 0}, {TxId: "tx2", Index: 3}}, got.GetInputs())
		serIns, err := got.GetSerializedInputs()
		require.NoError(t, err)
		assert.Equal(t, [][]byte{[]byte("fabtoken-raw"), []byte("comm-raw")}, serIns)
		assert.Nil(t, got.Inputs[0].LedgerMetadata)
		assert.Equal(t, []byte("comm-meta"), got.Inputs[1].LedgerMetadata)

		raw2, err := got.Serialize()
		require.NoError(t, err)
		assert.Equal(t, raw, raw2)

		// duplicate input rejected
		ia.Inputs[1].ID = &tok.ID{TxId: "tx1", Index: 0}
		require.Error(t, ia.Validate())

		// MaxInputs limit enforced
		limited := &actions.IssueAction{}
		limited.SetLimits(lim(func(l *utils.ResourceLimits) { l.MaxInputs = 1 }))
		require.ErrorIs(t, limited.Deserialize(raw), actions.ErrTooManyInputs)
	})
}

func FuzzIssueActionDeserialize(f *testing.F) {
	raw, err := validIssue(f).Serialize()
	require.NoError(f, err)
	withInputs := validIssue(f)
	withInputs.Inputs = []*actions.IssueActionInput{
		{ID: &tok.ID{TxId: "tx1", Index: 0}, LedgerToken: []byte("legacy-tok"), LedgerMetadata: []byte("legacy-meta")},
	}
	rawWithInputs, err := withInputs.Serialize()
	require.NoError(f, err)
	f.Add(raw)
	f.Add(rawWithInputs)
	f.Add([]byte{})
	f.Add(raw[:len(raw)/2])
	f.Add(append(append([]byte(nil), raw...), 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		a := &actions.IssueAction{}
		if err := a.Deserialize(b); err != nil {
			return
		}
		if err := a.Validate(); err != nil {
			return
		}
		out, err := a.Serialize()
		require.NoError(t, err)
		b2 := &actions.IssueAction{}
		require.NoError(t, b2.Deserialize(out))
		out2, err := b2.Serialize()
		require.NoError(t, err)
		require.Equal(t, out, out2)
	})
}

func FuzzTransferActionDeserialize(f *testing.F) {
	raw, err := validTransfer(f).Serialize()
	require.NoError(f, err)
	withLegacy := validTransfer(f)
	withLegacy.Inputs = append(withLegacy.Inputs, &actions.TransferActionInput{
		ID:             &tok.ID{TxId: "tx2", Index: 0},
		LedgerToken:    []byte("legacy-tok"),
		LedgerMetadata: []byte("legacy-meta"),
	})
	rawWithLegacy, err := withLegacy.Serialize()
	require.NoError(f, err)
	f.Add(raw)
	f.Add(rawWithLegacy)
	f.Add([]byte{})
	f.Add(raw[:len(raw)/2])
	f.Add(append(append([]byte(nil), raw...), 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		a := &actions.TransferAction{}
		if err := a.Deserialize(b); err != nil {
			return
		}
		_ = a.Validate()
		_, _ = a.GetSerializedInputs()
		_, _ = a.GetSerializedOutputs()
	})
}
