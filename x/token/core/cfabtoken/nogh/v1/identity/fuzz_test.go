/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"testing"
)

func FuzzSigDeserialize(f *testing.F) {
	valid, _ := (&Sig{Cert: []byte("cert"), R: make([]byte, 32), Sigma: []byte("sigma")}).Serialize()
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
	e, _ := Commit("alice", make([]byte, 32))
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
	valid, _ := (&AuditInfo{EID: "alice", R: make([]byte, 32), Cert: []byte("cert")}).Bytes()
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
