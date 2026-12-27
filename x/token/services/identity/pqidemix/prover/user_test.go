/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package prover_test

import (
	"crypto/rand"
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/prover"
	"github.com/stretchr/testify/require"
)

func syntheticIPK() []byte {
	ipk := make([]byte, prover.PubKeyLen)
	ipk[0] = 0x09

	return ipk
}

func validAttrs(t *testing.T) [][]byte {
	t.Helper()
	attrs := make([][]byte, prover.NAttrs)
	for {
		for i := range attrs {
			attrs[i] = make([]byte, prover.AttrLen)
			_, err := rand.Read(attrs[i])
			require.NoError(t, err)
		}
		ok, err := prover.AttrsOK(attrs)
		require.NoError(t, err)
		if ok {
			return attrs
		}
	}
}

func TestMaskAttrsRejectsDuplicateIdxRev(t *testing.T) {
	u, err := prover.NewUser(syntheticIPK())
	require.NoError(t, err)
	defer u.Clear()

	attrs := validAttrs(t)
	_, _, err = u.MaskAttrsWithRevealed(attrs, []uint32{1, 1})
	require.ErrorIs(t, err, prover.ErrInvalid)

	_, _, err = u.MaskAttrsWithRevealed(attrs, []uint32{0, 2, 0})
	require.ErrorIs(t, err, prover.ErrInvalid)
}

func FuzzCommitWithOpening(f *testing.F) {
	attr := make([]byte, prover.AttrLen)
	com, err := prover.Commit(attr)
	require.NoError(f, err)
	op, err := com.Opening()
	require.NoError(f, err)
	com.Clear()

	f.Add(attr, op)
	f.Add([]byte{}, []byte{})
	f.Add(attr, make([]byte, prover.OpeningLen))
	f.Add(attr, op[:len(op)-1])

	f.Fuzz(func(_ *testing.T, a, opening []byte) {
		c, err := prover.CommitWithOpening(a, opening)
		if err == nil {
			c.Clear()
		}
	})
}

func FuzzUserImportAndCredVerify(f *testing.F) {
	u, err := prover.NewUser(syntheticIPK())
	require.NoError(f, err)
	f.Cleanup(u.Clear)

	attrs := make([][]byte, prover.NAttrs)
	for i := range attrs {
		attrs[i] = make([]byte, prover.AttrLen)
	}

	f.Add(make([]byte, prover.UserStateLen), make([]byte, 64))
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, prover.UserStateLen-1), make([]byte, prover.MaxLenCred+1))

	f.Fuzz(func(_ *testing.T, state, cred []byte) {
		_ = u.Import(state, attrs)
		_ = u.CredVerify(cred)
	})
}

func TestCommitmentClearPreservesPublicNym(t *testing.T) {
	attr := make([]byte, prover.AttrLen)
	attr[0] = 0x42
	com, err := prover.Commit(attr)
	require.NoError(t, err)

	nym := com.Nym
	nymCopy := append([]byte(nil), nym...)
	com.Clear()

	require.Equal(t, nymCopy, nym, "Clear must not mutate the exported public Nym slice")
	require.Nil(t, com.Nym)
}
