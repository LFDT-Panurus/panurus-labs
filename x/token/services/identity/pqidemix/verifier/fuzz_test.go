/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verifier_test

import (
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/verifier"
)

func FuzzOpeningVerify(f *testing.F) {
	f.Add(make([]byte, verifier.NymLen), make([]byte, verifier.AttrLen), make([]byte, verifier.OpeningLen))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add([]byte{0xff}, make([]byte, verifier.AttrLen), []byte{0x01, 0x02})

	f.Fuzz(func(_ *testing.T, nym, attr, opening []byte) {
		_ = verifier.OpeningVerify(nym, attr, opening)
	})
}

func FuzzPresVer(f *testing.F) {
	// Construct a well-formed synthetic Falcon-512 public key (header 0x09 + zeros).
	ipk := make([]byte, verifier.PubKeyLen)
	ipk[0] = 0x09
	cache, err := verifier.NewStmtCache(ipk, nil, []uint32{0})
	if err != nil {
		f.Fatalf("NewStmtCache failed: %v", err)
	}

	attrs := make([][]byte, verifier.NAttrs)
	for i := range attrs {
		attrs[i] = make([]byte, verifier.AttrLen)
	}

	f.Add(make([]byte, verifier.NymLen), make([]byte, 64), []byte("ctx"))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(make([]byte, verifier.NymLen), make([]byte, 40000), []byte{})

	f.Fuzz(func(_ *testing.T, nym, pres, ctx []byte) {
		_ = verifier.PresVer(cache, attrs, nil, [][]byte{nym}, []uint32{0}, pres, ctx)
	})
}

func FuzzNewStmtCache(f *testing.F) {
	ipk := make([]byte, verifier.PubKeyLen)
	ipk[0] = 0x09
	f.Add(ipk)
	f.Add([]byte{})
	f.Add(make([]byte, verifier.PubKeyLen))
	f.Add(make([]byte, verifier.PubKeyLen-1))

	f.Fuzz(func(_ *testing.T, raw []byte) {
		_, _ = verifier.NewStmtCache(raw, nil, []uint32{2, 3})
	})
}
