/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"context"
	"testing"

	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto/x509test"
	"github.com/stretchr/testify/require"
)

func FuzzSigDeserialize(f *testing.F) {
	valid, err := (&Sig{Cert: []byte("cert"), R: make([]byte, 32), Sigma: []byte("sigma")}).Serialize()
	require.NoError(f, err)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(valid[:len(valid)/2])
	f.Add(append(append([]byte{}, valid...), 0))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := DeserializeSig(raw)
		if err != nil {
			return
		}
		again, err := s.Serialize()
		if err != nil || string(again) != string(raw) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

func FuzzIdentityDeserialize(f *testing.F) {
	e, err := Commit("alice", make([]byte, 32))
	require.NoError(f, err)
	f.Add(e)
	f.Add([]byte{})
	f.Add(e[:31])
	f.Add(append(append([]byte{}, e...), 0))
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := ParseCommitment(raw)
		if err != nil {
			return
		}
		if len(raw) != 32 || string(p) != string(raw) {
			t.Fatal("accepted a commitment of the wrong length")
		}
	})
}

func FuzzAuditInfoDeserialize(f *testing.F) {
	valid, err := (&AuditInfo{EID: "alice", R: make([]byte, 32), Cert: []byte("cert")}).Bytes()
	require.NoError(f, err)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(valid[:len(valid)/2])
	f.Add(append(append([]byte{}, valid...), 0))
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, err := DeserializeAuditInfo(raw)
		if err != nil {
			return
		}
		again, err := a.Bytes()
		if err != nil || string(again) != string(raw) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

func FuzzEIDOpeningDeserialize(f *testing.F) {
	valid, err := (&EIDOpening{EID: "alice", R: make([]byte, 32)}).Serialize()
	require.NoError(f, err)
	f.Add(valid)
	f.Add([]byte{})
	f.Add(valid[:len(valid)/2])
	f.Add(append(append([]byte{}, valid...), 0))
	f.Fuzz(func(t *testing.T, raw []byte) {
		o := &EIDOpening{}
		if err := o.Deserialize(raw); err != nil {
			return
		}
		again, err := o.Serialize()
		if err != nil || string(again) != string(raw) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

func FuzzDeserializerVerifier(f *testing.F) {
	root := x509test.NewTestCertificate(f, x509test.NewTestCATemplate("root"), nil)
	cas, err := crypto.NewOwnerCAs([][]byte{root.PEM}, nil, nil)
	require.NoError(f, err)
	d, err := NewDeserializer(cas)
	require.NoError(f, err)
	e, err := Commit("alice", make([]byte, 32))
	require.NoError(f, err)
	f.Add(e, []byte("msg"), []byte("sig"))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(_ *testing.T, id, msg, sig []byte) {
		v, err := d.DeserializeVerifier(context.Background(), id)
		if err != nil {
			return
		}
		_ = v.Verify(msg, sig)
	})
}
