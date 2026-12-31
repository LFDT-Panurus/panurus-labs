/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package anoncreds_test

import (
	"crypto/rand"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
)

func sampleValidAttrs(tb testing.TB) [][]byte {
	tb.Helper()
	attrs := make([][]byte, anoncreds.NAttrs)
	for {
		for i := range attrs {
			attrs[i] = make([]byte, anoncreds.AttrLen)
			_, err := rand.Read(attrs[i])
			require.NoError(tb, err)
		}
		ok, err := anoncreds.AttrsOK(attrs)
		require.NoError(tb, err)
		if ok {
			return attrs
		}
	}
}

func revealedAttrs(attrs [][]byte, idxRev []uint32) [][]byte {
	out := make([][]byte, anoncreds.NAttrs)
	for i := range out {
		out[i] = make([]byte, anoncreds.AttrLen)
	}
	for _, idx := range idxRev {
		copy(out[idx], attrs[idx])
	}

	return out
}

func TestPureGoIssuerEndToEnd(t *testing.T) {
	ipk, isk, err := anoncreds.IssuerKeygen()
	require.NoError(t, err)
	defer clear(isk)
	require.Len(t, ipk, anoncreds.PubKeyLen)
	require.Len(t, isk, anoncreds.PrivKeyLen)
	require.True(t, anoncreds.PubKeyOK(ipk))

	issuer, err := anoncreds.NewIssuer(ipk, isk)
	require.NoError(t, err)
	defer issuer.Clear()

	user, err := anoncreds.NewUser(ipk)
	require.NoError(t, err)
	defer user.Clear()

	attrs := sampleValidAttrs(t)
	idxIssuance := []uint32{1, 2, 3, 4}
	mask, err := user.MaskAttrs(attrs, idxIssuance)
	require.NoError(t, err)

	attrsRev := revealedAttrs(attrs, idxIssuance)
	cred, err := issuer.Issue(attrsRev, idxIssuance, mask)
	require.NoError(t, err)
	require.NotEmpty(t, cred)
	require.LessOrEqual(t, len(cred), anoncreds.MaxLenCred())

	// Holder verifies credential and exports/imports state.
	require.NoError(t, user.CredVerify(cred))
	exported, err := user.Export()
	require.NoError(t, err)

	user2, err := anoncreds.NewUser(ipk)
	require.NoError(t, err)
	defer user2.Clear()
	require.NoError(t, user2.Import(exported, attrs))
	require.NoError(t, user2.CredVerify(cred))

	// Generate P2 presentation committing to attributes 2 (EID) and 3 (RH).
	comEID, err := anoncreds.Commit(attrs[2])
	require.NoError(t, err)
	defer comEID.Clear()
	comRH, err := anoncreds.Commit(attrs[3])
	require.NoError(t, err)
	defer comRH.Clear()

	idxCom := []uint32{2, 3}
	ctx := []byte("pure-go-e2e-context")
	pres, err := user2.PresGen(cred, nil, []*anoncreds.Commitment{comEID, comRH}, idxCom, ctx)
	require.NoError(t, err)

	// Verify P2 presentation via StmtCache + Verifier.
	sc, err := anoncreds.NewStmtCache(ipk, nil, idxCom)
	require.NoError(t, err)
	defer sc.Clear()
	ver, err := anoncreds.NewVerifier(ipk)
	require.NoError(t, err)
	defer ver.Clear()

	emptyAttrs := revealedAttrs(attrs, nil)
	require.NoError(t, ver.PresVerCached(sc, emptyAttrs, nil, [][]byte{comEID.Nym, comRH.Nym}, idxCom, pres, ctx))

	// Verify commitment openings.
	opEID, err := comEID.Opening()
	require.NoError(t, err)
	require.True(t, anoncreds.OpeningVerify(comEID.Nym, attrs[2], opEID))
}

func TestIssuerValidationAndConcurrency(t *testing.T) {
	ipk, isk, err := anoncreds.IssuerKeygen()
	require.NoError(t, err)
	defer clear(isk)

	// Swapped (isk, ipk) must fail.
	_, err = anoncreds.NewIssuer(isk, ipk)
	require.Error(t, err)

	issuer, err := anoncreds.NewIssuer(ipk, isk)
	require.NoError(t, err)

	user, err := anoncreds.NewUser(ipk)
	require.NoError(t, err)
	defer user.Clear()

	attrs := sampleValidAttrs(t)
	idxIssuance := []uint32{1, 2, 3, 4}
	mask, err := user.MaskAttrs(attrs, idxIssuance)
	require.NoError(t, err)
	attrsRev := revealedAttrs(attrs, idxIssuance)

	// Duplicate idxRev must be rejected.
	_, err = issuer.Issue(attrsRev, []uint32{1, 1}, mask)
	require.Error(t, err)

	// Wrong revealed attribute must fail P1 verification.
	badRev := revealedAttrs(attrs, idxIssuance)
	badRev[2][0] ^= 0xFF
	_, err = issuer.Issue(badRev, idxIssuance, mask)
	require.Error(t, err)

	// Concurrent Issue calls under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			cred, issueErr := issuer.Issue(attrsRev, idxIssuance, mask)
			if !assert.NoError(t, issueErr) {
				return
			}
			assert.NoError(t, user.CredVerify(cred))
		})
	}
	wg.Wait()

	// Clear makes subsequent Issue return ErrCleared.
	issuer.Clear()
	issuer.Clear() // idempotent
	_, err = issuer.Issue(attrsRev, idxIssuance, mask)
	require.ErrorIs(t, err, anoncreds.ErrCleared)
}

func FuzzNewIssuer(f *testing.F) {
	ipk, isk, err := anoncreds.IssuerKeygen()
	require.NoError(f, err)
	defer clear(isk)

	f.Add(ipk, isk)
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, anoncreds.PubKeyLen), make([]byte, anoncreds.PrivKeyLen))
	f.Add(ipk[:len(ipk)/2], isk[:len(isk)/2])

	f.Fuzz(func(_ *testing.T, pk, sk []byte) {
		if iss, err := anoncreds.NewIssuer(pk, sk); err == nil {
			iss.Clear()
		}
	})
}

func FuzzIssuerIssue(f *testing.F) {
	ipk, isk, err := anoncreds.IssuerKeygen()
	require.NoError(f, err)
	defer clear(isk)

	issuer, err := anoncreds.NewIssuer(ipk, isk)
	require.NoError(f, err)
	f.Cleanup(issuer.Clear)

	user, err := anoncreds.NewUser(ipk)
	require.NoError(f, err)
	f.Cleanup(user.Clear)

	attrs := sampleValidAttrs(f)
	idxRev := []uint32{1, 2, 3, 4}
	validMask, err := user.MaskAttrs(attrs, idxRev)
	require.NoError(f, err)
	attrsRev := revealedAttrs(attrs, idxRev)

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
	ipk, isk, err := anoncreds.IssuerKeygen()
	require.NoError(f, err)
	defer clear(isk)

	issuer, err := anoncreds.NewIssuer(ipk, isk)
	require.NoError(f, err)
	f.Cleanup(issuer.Clear)

	user, err := anoncreds.NewUser(ipk)
	require.NoError(f, err)
	f.Cleanup(user.Clear)

	attrs := sampleValidAttrs(f)
	idxRev := []uint32{1, 2, 3, 4}
	mask, err := user.MaskAttrs(attrs, idxRev)
	require.NoError(f, err)
	attrsRev := revealedAttrs(attrs, idxRev)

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
