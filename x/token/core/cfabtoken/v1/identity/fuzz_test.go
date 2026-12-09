/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"testing"

	math "github.com/IBM/mathlib"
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
	curve := math.Curves[math.BN254]
	gens := []*math.G1{curve.HashToG1([]byte("h0")), curve.HashToG1([]byte("h1"))}
	rng, _ := curve.Rand()
	e, _ := Commit(curve, gens, "alice", curve.NewRandomZr(rng))
	f.Add(e.Bytes())
	f.Add([]byte{})
	f.Add(e.Bytes()[:32])
	f.Add(curve.NewG1().Bytes())
	f.Add(e.Compressed())
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := ParseCommitment(curve, raw)
		if err != nil {
			return
		}
		if string(p.Bytes()) != string(raw) || p.IsInfinity() {
			t.Fatal("accepted a non-canonical commitment")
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
