/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	"testing"

	math "github.com/IBM/mathlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setup(tb testing.TB) (*math.Curve, []*math.G1) {
	tb.Helper()
	curve := math.Curves[math.BN254]
	gens := make([]*math.G1, NumGenerators)
	for i := range gens {
		gens[i] = curve.HashToG1([]byte{byte('a' + i)})
	}

	return curve, gens
}

func TestCommitVerify(t *testing.T) {
	curve, gens := setup(t)
	op, err := NewOpening(curve, "USD", 10)
	require.NoError(t, err)
	c, err := Commit(op, gens, curve)
	require.NoError(t, err)
	require.NoError(t, Verify(c, op, gens, curve))

	wrongBF := op.Clone()
	wrongBF.BF = curve.NewZrFromUint64(1)
	wrongType := op.Clone()
	wrongType.Type = "EUR"
	wrongValue := op.Clone()
	wrongValue.Value = 11
	noBF := op.Clone()
	noBF.BF = nil

	tests := []struct {
		name string
		c    *math.G1
		op   *Opening
		gens []*math.G1
		crv  *math.Curve
	}{
		{"wrong bf", c, wrongBF, gens, curve},
		{"wrong type", c, wrongType, gens, curve},
		{"wrong value", c, wrongValue, gens, curve},
		{"nil bf", c, noBF, gens, curve},
		{"nil commitment", nil, op, gens, curve},
		{"nil opening", c, nil, gens, curve},
		{"nil curve", c, op, gens, nil},
		{"short gens", c, op, gens[:2], curve},
		{"nil gen", c, op, []*math.G1{gens[0], nil, gens[2]}, curve},
		{"other gens", c, op, []*math.G1{gens[1], gens[0], gens[2]}, curve},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Error(t, Verify(tt.c, tt.op, tt.gens, tt.crv))
		})
	}
}

func TestNewOpeningErrors(t *testing.T) {
	curve, _ := setup(t)
	_, err := NewOpening(nil, "USD", 1)
	require.Error(t, err)
	_, err = NewOpening(curve, "", 1)
	require.Error(t, err)
}

func TestOpeningSerialization(t *testing.T) {
	curve, _ := setup(t)
	op, err := NewOpening(curve, "USD", 42)
	require.NoError(t, err)
	raw, err := op.Serialize()
	require.NoError(t, err)

	got := &Opening{}
	require.NoError(t, got.Deserialize(raw, math.BN254))
	assert.Equal(t, op.Type, got.Type)
	assert.Equal(t, op.Value, got.Value)
	assert.True(t, op.BF.Equals(got.BF))
	assert.Nil(t, got.Issuer)

	withIssuer := op.Clone()
	withIssuer.Issuer = []byte("issuer")
	rawIssuer, err := withIssuer.Serialize()
	require.NoError(t, err)
	gotIssuer := &Opening{}
	require.NoError(t, gotIssuer.Deserialize(rawIssuer, math.BN254))
	assert.Equal(t, []byte("issuer"), gotIssuer.Issuer)

	// the blinding factor is followed by the 4-byte length of the (empty) issuer
	nonCanonical := append([]byte(nil), raw...)
	for i := len(nonCanonical) - 36; i < len(nonCanonical)-4; i++ {
		nonCanonical[i] = 0xff
	}
	badVersion := append([]byte(nil), raw...)
	badVersion[0] = 9

	tests := []struct {
		name string
		in   []byte
		id   math.CurveID
	}{
		{"nil", nil, math.BN254},
		{"empty", []byte{}, math.BN254},
		{"truncated", raw[:len(raw)-1], math.BN254},
		{"truncated half", raw[:len(raw)/2], math.BN254},
		{"trailing", append(append([]byte(nil), raw...), 0), math.BN254},
		{"non canonical", nonCanonical, math.BN254},
		{"bad version", badVersion, math.BN254},
		{"bad curve", raw, math.CurveID(200)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Error(t, (&Opening{}).Deserialize(tt.in, tt.id))
		})
	}
	require.Error(t, (*Opening)(nil).Deserialize(raw, math.BN254))
	_, err = (&Opening{}).Serialize()
	assert.Error(t, err)
}

func TestOpeningClone(t *testing.T) {
	curve, _ := setup(t)
	op, err := NewOpening(curve, "USD", 1)
	require.NoError(t, err)
	c := op.Clone()
	c.BF = curve.NewZrFromUint64(7)
	assert.False(t, op.BF.Equals(c.BF))
	assert.Nil(t, (*Opening)(nil).Clone())
}

func TestTokenSerialization(t *testing.T) {
	tok := &Token{Owner: []byte("alice"), Data: []byte("data")}
	raw, err := tok.Serialize()
	require.NoError(t, err)
	got := &Token{}
	require.NoError(t, got.Deserialize(raw))
	assert.Equal(t, tok, got)
	assert.Equal(t, []byte("alice"), got.GetOwner())
	assert.False(t, got.IsRedeem())

	redeem := &Token{Data: []byte("d")}
	raw2, err := redeem.Serialize()
	require.NoError(t, err)
	got2 := &Token{}
	require.NoError(t, got2.Deserialize(raw2))
	assert.True(t, got2.IsRedeem())

	tests := []struct {
		name string
		in   []byte
	}{
		{"nil", nil},
		{"truncated", raw[:len(raw)-1]},
		{"trailing", append(append([]byte(nil), raw...), 1)},
		{"bad version", append([]byte{2}, raw[1:]...)},
		{"empty data", []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"huge length", []byte{1, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Error(t, (&Token{}).Deserialize(tt.in))
		})
	}
	require.Error(t, (*Token)(nil).Validate())
	_, err = (&Token{}).Serialize()
	assert.Error(t, err)
}

func TestToClear(t *testing.T) {
	curve, gens := setup(t)
	op, err := NewOpening(curve, "USD", 255)
	require.NoError(t, err)
	c, err := Commit(op, gens, curve)
	require.NoError(t, err)
	tok := &Token{Owner: []byte("alice"), Data: c.Bytes()}

	clear, err := ToClear(tok, op, gens, curve, 64)
	require.NoError(t, err)
	assert.Equal(t, "0xff", clear.Quantity)
	assert.Equal(t, op.Type, clear.Type)
	assert.Equal(t, tok.Owner, clear.Owner)

	wrongVal := op.Clone()
	wrongVal.Value = 1
	wrongType := op.Clone()
	wrongType.Type = "EUR"
	wrongBF := op.Clone()
	wrongBF.BF = curve.NewZrFromUint64(3)

	tests := []struct {
		name string
		tok  *Token
		op   *Opening
		crv  *math.Curve
		prec uint64
	}{
		{"wrong value", tok, wrongVal, curve, 64},
		{"wrong type", tok, wrongType, curve, 64},
		{"wrong bf", tok, wrongBF, curve, 64},
		{"nil token", nil, op, curve, 64},
		{"nil opening", tok, nil, curve, 64},
		{"nil curve", tok, op, nil, 64},
		{"bad data", &Token{Data: []byte{1, 2, 3}}, op, curve, 64},
		{"zero precision", tok, op, curve, 0},
		{"small precision", tok, op, curve, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ToClear(tt.tok, tt.op, gens, tt.crv, tt.prec)
			assert.Error(t, err)
		})
	}
}

func FuzzOpeningDeserialize(f *testing.F) {
	curve, _ := setup(f)
	op, err := NewOpening(curve, "USD", 5)
	require.NoError(f, err)
	raw, err := op.Serialize()
	require.NoError(f, err)
	f.Add(raw)
	f.Add([]byte{})
	f.Add(raw[:len(raw)/2])
	f.Add(raw[:len(raw)-1])
	f.Add([]byte{1, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, in []byte) {
		o := &Opening{}
		if err := o.Deserialize(in, math.BN254); err != nil {
			return
		}
		out, err := o.Serialize()
		require.NoError(t, err)
		assert.Equal(t, in, out)
	})
}

func FuzzTokenDeserialize(f *testing.F) {
	raw, err := (&Token{Owner: []byte("alice"), Data: []byte("data")}).Serialize()
	require.NoError(f, err)
	f.Add(raw)
	f.Add([]byte{})
	f.Add(raw[:len(raw)/2])
	f.Add(raw[:len(raw)-1])
	f.Add([]byte{1, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, in []byte) {
		tok := &Token{}
		if err := tok.Deserialize(in); err != nil {
			return
		}
		out, err := tok.Serialize()
		require.NoError(t, err)
		assert.Equal(t, in, out)
	})
}
