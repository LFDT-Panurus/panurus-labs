/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cissuer_test

import (
	"crypto/rand"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca/cissuer"
	"github.com/stretchr/testify/require"
)

func FuzzIssuerIssue(f *testing.F) {
	ipk, isk := cissuer.IssuerKeygen()
	defer clear(isk)

	issuer, err := cissuer.NewIssuer(ipk, isk)
	require.NoError(f, err)
	f.Cleanup(issuer.Clear)

	user, err := cissuer.NewUser(ipk)
	require.NoError(f, err)
	f.Cleanup(user.Clear)

	attrs := make([][]byte, cissuer.NAttrs)
	for {
		for i := range attrs {
			attrs[i] = make([]byte, cissuer.AttrLen)
			_, err = rand.Read(attrs[i])
			require.NoError(f, err)
		}
		ok, err := cissuer.AttrsOK(attrs)
		require.NoError(f, err)
		if ok {
			break
		}
	}
	idxRev := []uint32{1, 2, 3, 4}
	validMask, err := user.MaskAttrs(attrs, idxRev)
	require.NoError(f, err)

	attrsRev := make([][]byte, cissuer.NAttrs)
	for i := range attrsRev {
		attrsRev[i] = make([]byte, cissuer.AttrLen)
		if i > 0 {
			copy(attrsRev[i], attrs[i])
		}
	}

	flipped := append([]byte(nil), validMask...)
	flipped[len(flipped)/2] ^= 0x01

	f.Add(validMask)
	f.Add([]byte{})
	f.Add(validMask[:1])
	f.Add(validMask[:len(validMask)/2])
	f.Add(validMask[:len(validMask)-1])
	f.Add(append(append([]byte(nil), validMask...), 0x00))
	f.Add(flipped)

	f.Fuzz(func(_ *testing.T, mask []byte) {
		_, _ = issuer.Issue(attrsRev, idxRev, mask)
	})
}

func FuzzCredVerify(f *testing.F) {
	ipk, isk := cissuer.IssuerKeygen()
	defer clear(isk)

	issuer, err := cissuer.NewIssuer(ipk, isk)
	require.NoError(f, err)
	f.Cleanup(issuer.Clear)

	user, err := cissuer.NewUser(ipk)
	require.NoError(f, err)
	f.Cleanup(user.Clear)

	attrs := make([][]byte, cissuer.NAttrs)
	for {
		for i := range attrs {
			attrs[i] = make([]byte, cissuer.AttrLen)
			_, err = rand.Read(attrs[i])
			require.NoError(f, err)
		}
		ok, err := cissuer.AttrsOK(attrs)
		require.NoError(f, err)
		if ok {
			break
		}
	}
	idxRev := []uint32{1, 2, 3, 4}
	mask, err := user.MaskAttrs(attrs, idxRev)
	require.NoError(f, err)

	attrsRev := make([][]byte, cissuer.NAttrs)
	for i := range attrsRev {
		attrsRev[i] = make([]byte, cissuer.AttrLen)
		if i > 0 {
			copy(attrsRev[i], attrs[i])
		}
	}
	validCred, err := issuer.Issue(attrsRev, idxRev, mask)
	require.NoError(f, err)

	flipped := append([]byte(nil), validCred...)
	flipped[len(flipped)/2] ^= 0x01

	f.Add(validCred)
	f.Add([]byte{})
	f.Add(validCred[:1])
	f.Add(validCred[:len(validCred)/2])
	f.Add(validCred[:len(validCred)-1])
	f.Add(append(append([]byte(nil), validCred...), 0x00))
	f.Add(flipped)

	f.Fuzz(func(_ *testing.T, cred []byte) {
		_ = user.CredVerify(cred)
	})
}

func FuzzNewIssuerAndUser(f *testing.F) {
	ipk, isk := cissuer.IssuerKeygen()
	defer clear(isk)

	f.Add(ipk, isk)
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, cissuer.PubKeyLen), make([]byte, cissuer.SecKeyLen))
	f.Add(ipk[:len(ipk)/2], isk[:len(isk)/2])

	f.Fuzz(func(_ *testing.T, pk, sk []byte) {
		if u, err := cissuer.NewUser(pk); err == nil {
			u.Clear()
		}
		if iss, err := cissuer.NewIssuer(pk, sk); err == nil {
			iss.Clear()
		}
	})
}
