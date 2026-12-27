/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package anoncreds

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type katFixtureData struct {
	IPK1        []byte `json:"ipk1"`
	IPK2        []byte `json:"ipk2"`
	RawAnoncred struct {
		IPK   []byte   `json:"ipk"`
		Attrs [][]byte `json:"attrs"`
		State []byte   `json:"state"`
		Cred  []byte   `json:"cred"`
	} `json:"raw_anoncred"`
}

var (
	katOnce sync.Once
	katData *katFixtureData
	katErr  error
)

func loadKAT(tb testing.TB) *katFixtureData {
	tb.Helper()
	katOnce.Do(func() {
		raw, err := os.ReadFile("../testdata/kat_credentials.json")
		if err != nil {
			katErr = err

			return
		}
		var d katFixtureData
		if err := json.Unmarshal(raw, &d); err != nil {
			katErr = err

			return
		}
		katData = &d
	})
	require.NoError(tb, katErr)

	return katData
}

func randBytes(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(tb, err)

	return b
}

func revealed(attrs [][]byte, idx []uint32) [][]byte {
	out := make([][]byte, len(attrs))
	for i := range attrs {
		out[i] = make([]byte, AttrLen)
		for _, j := range idx {
			if uint32(i) == j {
				copy(out[i], attrs[i])
			}
		}
	}

	return out
}

type fixture struct {
	ipk      []byte
	ipk2     []byte
	attrs    [][]byte
	state    []byte
	user     *User
	verifier *Verifier
	cred     []byte
	idxRev   []uint32
}

// setup loads the pre-issued KAT raw_anoncred into a pure-Go User and Verifier.
func setup(tb testing.TB) *fixture {
	tb.Helper()
	kat := loadKAT(tb)
	f := &fixture{
		ipk:    append([]byte(nil), kat.RawAnoncred.IPK...),
		ipk2:   append([]byte(nil), kat.IPK2...),
		state:  append([]byte(nil), kat.RawAnoncred.State...),
		cred:   append([]byte(nil), kat.RawAnoncred.Cred...),
		idxRev: []uint32{1, 2, 3, 4},
	}
	f.attrs = make([][]byte, len(kat.RawAnoncred.Attrs))
	for i, a := range kat.RawAnoncred.Attrs {
		f.attrs[i] = append([]byte(nil), a...)
	}

	var err error
	f.user, err = NewUser(f.ipk)
	require.NoError(tb, err)
	require.NoError(tb, f.user.Import(f.state, f.attrs))

	f.verifier, err = NewVerifier(f.ipk)
	require.NoError(tb, err)

	tb.Cleanup(func() {
		f.user.Clear()
		f.verifier.Clear()
	})

	return f
}

func TestConstantsAndPubKey(t *testing.T) {
	f := setup(t)
	assert.Equal(t, 337, MaxLenNym())
	assert.Equal(t, 1233, MaxLenOpening())
	assert.Equal(t, 1793, MaxLenUserState())
	assert.Equal(t, 3000, MaxLenCred())
	assert.Positive(t, MaxLenPres())
	assert.Positive(t, MaxLenMask())
	assert.Equal(t, MaxLenMask(), MaxLenMaskedAttrs())

	pkLen, err := PubKeyLenForProfile(Profile128)
	require.NoError(t, err)
	assert.Equal(t, PubKeyLen, pkLen)
	_, err = PubKeyLenForProfile(0x99)
	require.ErrorIs(t, err, ErrInvalid)

	assert.True(t, PubKeyOK(f.ipk))
	assert.True(t, PubKeyOK(f.ipk2))
	assert.False(t, PubKeyOK(nil))
	assert.False(t, PubKeyOK(make([]byte, 3)))
}

func TestPresentationWithNyms(t *testing.T) {
	f := setup(t)
	idxCom := []uint32{2, 3}
	var coms []*Commitment
	var nyms [][]byte
	for _, i := range idxCom {
		c, err := Commit(f.attrs[i])
		require.NoError(t, err)
		defer c.Clear()
		coms = append(coms, c)
		nyms = append(nyms, c.Nym)
	}
	ctx := []byte("panurus/pqidemix/id/v1|test")
	pres, err := f.user.PresGen(f.cred, nil, coms, idxCom, ctx)
	require.NoError(t, err)

	require.NoError(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, nyms, idxCom, pres, ctx))

	// wrong context
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, nyms, idxCom, pres, []byte("other")))
	// swapped nyms
	swapped := [][]byte{nyms[1], nyms[0]}
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, swapped, idxCom, pres, ctx))
	// nym to a different attribute value
	other, err := Commit(randBytes(t, AttrLen))
	require.NoError(t, err)
	defer other.Clear()
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, [][]byte{nyms[0], other.Nym}, idxCom, pres, ctx))
	// swapped indices
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, nyms, []uint32{3, 2}, pres, ctx))
	// duplicate / overlapping indices
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, nyms, []uint32{2, 2}, pres, ctx))
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, []uint32{2}), []uint32{2}, nyms, idxCom, pres, ctx))
	// truncated / oversized / corrupted proofs, malformed nyms
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, nyms, idxCom, pres[:len(pres)-1], ctx))
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, nyms, idxCom, make([]byte, MaxLenPres()+1), ctx))
	bad := append([]byte(nil), pres...)
	bad[len(bad)/2] ^= 1
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, nyms, idxCom, bad, ctx))
	require.Error(t, f.verifier.PresVer(revealed(f.attrs, nil), nil, [][]byte{nyms[0][:5], nyms[1]}, idxCom, pres, ctx))

	// different issuer
	v2, err := NewVerifier(f.ipk2)
	require.NoError(t, err)
	defer v2.Clear()
	require.Error(t, v2.PresVer(revealed(f.attrs, nil), nil, nyms, idxCom, pres, ctx))
}

func TestPresVerCached(t *testing.T) {
	f := setup(t)
	ctx := []byte("panurus/pqidemix/id/v1|cached")

	t.Run("nrev=0_concurrent", func(t *testing.T) {
		idxCom := []uint32{2, 3}
		c0, err := Commit(f.attrs[2])
		require.NoError(t, err)
		defer c0.Clear()
		c1, err := Commit(f.attrs[3])
		require.NoError(t, err)
		defer c1.Clear()

		nyms := [][]byte{c0.Nym, c1.Nym}
		pres, err := f.user.PresGen(f.cred, nil, []*Commitment{c0, c1}, idxCom, ctx)
		require.NoError(t, err)

		cache, err := NewStmtCache(f.ipk, nil, idxCom)
		require.NoError(t, err)
		defer cache.Clear()

		// Concurrent verification across distinct Verifier instances sharing one StmtCache
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				v, vErr := NewVerifier(f.ipk)
				require.NoError(t, vErr)
				defer v.Clear()
				require.NoError(t, v.PresVerCached(cache, revealed(f.attrs, nil), nil, nyms, idxCom, pres, ctx))
			})
		}
		wg.Wait()

		// Negative checks with cache
		require.Error(t, f.verifier.PresVerCached(cache, revealed(f.attrs, nil), nil, nyms, idxCom, pres, []byte("wrong-ctx")))
		require.Error(t, f.verifier.PresVerCached(cache, revealed(f.attrs, nil), nil, [][]byte{nyms[1], nyms[0]}, idxCom, pres, ctx))
		require.Error(t, f.verifier.PresVerCached(cache, revealed(f.attrs, nil), nil, nyms, []uint32{3, 2}, pres, ctx))
		require.Error(t, f.verifier.PresVerCached(cache, revealed(f.attrs, []uint32{1}), []uint32{1}, nyms, idxCom, pres, ctx))
		require.Error(t, f.verifier.PresVerCached(cache, revealed(f.attrs, nil), nil, [][]byte{nyms[0][:5], nyms[1]}, idxCom, pres, ctx))

		// Mismatched verifier issuer key
		v2, err := NewVerifier(f.ipk2)
		require.NoError(t, err)
		defer v2.Clear()
		require.Error(t, v2.PresVerCached(cache, revealed(f.attrs, nil), nil, nyms, idxCom, pres, ctx))

		// Cleared cache fails
		cache.Clear()
		cache.Clear()
		require.ErrorIs(t, f.verifier.PresVerCached(cache, revealed(f.attrs, nil), nil, nyms, idxCom, pres, ctx), ErrCleared)
	})

	t.Run("nrev>0", func(t *testing.T) {
		idxRev := []uint32{1, 4}
		idxCom := []uint32{2, 3}
		c0, err := Commit(f.attrs[2])
		require.NoError(t, err)
		defer c0.Clear()
		c1, err := Commit(f.attrs[3])
		require.NoError(t, err)
		defer c1.Clear()

		nyms := [][]byte{c0.Nym, c1.Nym}
		pres, err := f.user.PresGen(f.cred, idxRev, []*Commitment{c0, c1}, idxCom, ctx)
		require.NoError(t, err)

		cache, err := NewStmtCache(f.ipk, idxRev, idxCom)
		require.NoError(t, err)
		defer cache.Clear()

		revAttrs := revealed(f.attrs, idxRev)
		require.NoError(t, f.verifier.PresVer(revAttrs, idxRev, nyms, idxCom, pres, ctx))
		require.NoError(t, f.verifier.PresVerCached(cache, revAttrs, idxRev, nyms, idxCom, pres, ctx))

		// Concurrent verification with nrev > 0
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				v, vErr := NewVerifier(f.ipk)
				require.NoError(t, vErr)
				defer v.Clear()
				require.NoError(t, v.PresVerCached(cache, revAttrs, idxRev, nyms, idxCom, pres, ctx))
			})
		}
		wg.Wait()

		// Wrong revealed attribute value must fail
		wrongAttrs := revealed(f.attrs, idxRev)
		wrongAttrs[1][0] ^= 0xff
		require.Error(t, f.verifier.PresVerCached(cache, wrongAttrs, idxRev, nyms, idxCom, pres, ctx))
	})
}

func TestCommitAndOpening(t *testing.T) {
	attr := randBytes(t, AttrLen)
	c, err := Commit(attr)
	require.NoError(t, err)
	defer c.Clear()

	assert.Len(t, c.Nym, MaxLenNym())

	op, err := c.Opening()
	require.NoError(t, err)
	assert.Len(t, op, MaxLenOpening())

	assert.True(t, OpeningVerify(c.Nym, attr, op))

	other, err := Commit(attr)
	require.NoError(t, err)
	defer other.Clear()

	assert.False(t, OpeningVerify(c.Nym, randBytes(t, AttrLen), op))
	assert.False(t, OpeningVerify(other.Nym, attr, op))
	assert.False(t, OpeningVerify(c.Nym, attr, op[:5]))
	assert.False(t, OpeningVerify(c.Nym[:5], attr, op))
	assert.False(t, OpeningVerify(c.Nym, attr[:5], op))

	c2, err := CommitWithOpening(attr, op)
	require.NoError(t, err)
	defer c2.Clear()
	assert.Equal(t, c.Nym, c2.Nym)

	c2.Clear()
	_, err = c2.Opening()
	require.ErrorIs(t, err, ErrCleared)
}

func TestCredVerify(t *testing.T) {
	f := setup(t)
	require.NoError(t, f.user.CredVerify(f.cred))

	bad := append([]byte(nil), f.cred...)
	bad[len(bad)/2] ^= 0x10
	require.Error(t, f.user.CredVerify(bad))
	require.Error(t, f.user.CredVerify(f.cred[:10]))
	require.Error(t, f.user.CredVerify(make([]byte, MaxLenCred()+1)))
	require.Error(t, f.user.CredVerify(append(append([]byte(nil), f.cred...), 0)))

	// Credential verified against a different issuer key must fail
	u2, err := NewUser(f.ipk2)
	require.NoError(t, err)
	defer u2.Clear()
	require.NoError(t, u2.Import(f.state, f.attrs))
	require.Error(t, u2.CredVerify(f.cred))
}

func TestUserExportImportAndMaskAttrs(t *testing.T) {
	f := setup(t)
	u2, err := NewUser(f.ipk)
	require.NoError(t, err)
	defer u2.Clear()

	// Unmasked user rejects Export, CredVerify, PresGen
	_, err = u2.Export()
	require.ErrorIs(t, err, ErrNotMasked)
	require.ErrorIs(t, u2.CredVerify(f.cred), ErrNotMasked)
	_, err = u2.PresGen(f.cred, nil, nil, nil, []byte("ctx"))
	require.ErrorIs(t, err, ErrNotMasked)

	st, err := f.user.Export()
	require.NoError(t, err)
	assert.Equal(t, f.state, st)
	require.NoError(t, u2.Import(st, f.attrs))
	require.NoError(t, u2.CredVerify(f.cred))

	c, err := Commit(f.attrs[0])
	require.NoError(t, err)
	defer c.Clear()

	ctx := []byte("export-import")
	pres, err := u2.PresGen(f.cred, f.idxRev, []*Commitment{c}, []uint32{0}, ctx)
	require.NoError(t, err)
	require.NoError(t, f.verifier.PresVer(revealed(f.attrs, f.idxRev), f.idxRev, [][]byte{c.Nym}, []uint32{0}, pres, ctx))
	require.Error(t, u2.Import(make([]byte, 3), f.attrs))

	// Pure-Go MaskAttrs produces (t || P1) and populates exportable state
	u3, err := NewUser(f.ipk)
	require.NoError(t, err)
	defer u3.Clear()
	ok, err := AttrsOK(f.attrs)
	require.NoError(t, err)
	require.True(t, ok)

	masked, err := u3.MaskAttrs(f.attrs, f.idxRev)
	require.NoError(t, err)
	assert.NotEmpty(t, masked)
	assert.LessOrEqual(t, len(masked), MaxLenMask())
	exported, err := u3.Export()
	require.NoError(t, err)
	assert.Len(t, exported, MaxLenUserState())
}

func TestBadInputsAndCheatingProver(t *testing.T) {
	f := setup(t)

	_, err := NewUser(make([]byte, 3))
	require.ErrorIs(t, err, ErrInvalid)
	_, err = NewVerifier(make([]byte, 3))
	require.ErrorIs(t, err, ErrInvalid)
	_, err = Commit(make([]byte, 3))
	require.ErrorIs(t, err, ErrInvalid)
	_, err = AttrsOK([][]byte{{1}})
	require.ErrorIs(t, err, ErrInvalid)
	_, err = NewStmtCache(make([]byte, 3), nil, nil)
	require.ErrorIs(t, err, ErrInvalid)

	// PresGen must reject a commitment to a different attribute
	c, err := Commit(f.attrs[1])
	require.NoError(t, err)
	defer c.Clear()
	_, err = f.user.PresGen(f.cred, nil, []*Commitment{c}, []uint32{0}, []byte("ctx"))
	require.Error(t, err)

	// Zero-witness forgery attempt must fail
	u, err := NewUser(f.ipk)
	require.NoError(t, err)
	defer u.Clear()
	zero := make([][]byte, NAttrs)
	for i := range zero {
		zero[i] = make([]byte, AttrLen)
	}
	st := make([]byte, MaxLenUserState())
	st[len(st)-1] = 0x01
	if importErr := u.Import(st, zero); importErr != nil {
		st[len(st)-1] = 0x80
		require.NoError(t, u.Import(st, zero))
	}
	cred := make([]byte, (64*8+2*8*64*9)/8+1)
	cred[len(cred)-1] = 0x01
	require.Error(t, u.CredVerify(cred))

	cZero, err := Commit(make([]byte, AttrLen))
	require.NoError(t, err)
	defer cZero.Clear()
	_, err = u.PresGen(cred, nil, []*Commitment{cZero}, []uint32{2}, []byte("ctx"))
	require.Error(t, err)

	// Cleared User and Verifier return ErrCleared
	u.Clear()
	u.Clear()
	require.ErrorIs(t, u.CredVerify(f.cred), ErrCleared)
	_, err = u.Export()
	require.ErrorIs(t, err, ErrCleared)
	require.ErrorIs(t, u.Import(f.state, f.attrs), ErrCleared)
	_, err = u.MaskAttrs(f.attrs, nil)
	require.ErrorIs(t, err, ErrCleared)
	_, err = u.PresGen(f.cred, nil, nil, nil, nil)
	require.ErrorIs(t, err, ErrCleared)

	v, err := NewVerifier(f.ipk)
	require.NoError(t, err)
	v.Clear()
	v.Clear()
	require.ErrorIs(t, v.PresVer(revealed(f.attrs, nil), nil, nil, nil, nil, nil), ErrCleared)
}

func TestVerifierClearConcurrentPresVer(t *testing.T) {
	f := setup(t)
	idxCom := []uint32{2}
	c, err := Commit(f.attrs[2])
	require.NoError(t, err)
	defer c.Clear()
	nyms := [][]byte{c.Nym}
	ctx := []byte("panurus/pqidemix/id/v1|race-clear")
	pres, err := f.user.PresGen(f.cred, nil, []*Commitment{c}, idxCom, ctx)
	require.NoError(t, err)

	cache, err := NewStmtCache(f.ipk, nil, idxCom)
	require.NoError(t, err)
	defer cache.Clear()

	revAttrs := revealed(f.attrs, nil)
	for range 20 {
		v, err := NewVerifier(f.ipk)
		require.NoError(t, err)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			wg.Go(func() {
				<-start
				_ = v.PresVerCached(cache, revAttrs, nil, nyms, idxCom, pres, ctx)
			})
			wg.Go(func() {
				<-start
				_ = v.PresVer(revAttrs, nil, nyms, idxCom, pres, ctx)
			})
		}
		wg.Go(func() {
			<-start
			v.Clear()
		})
		close(start)
		wg.Wait()
	}
}

func FuzzPubKeyOKAndNewVerifier(f *testing.F) {
	syn := make([]byte, PubKeyLen)
	syn[0] = 0x09
	f.Add(syn)
	f.Add([]byte{})
	f.Add(make([]byte, PubKeyLen))
	f.Add(make([]byte, PubKeyLen-1))
	f.Add(make([]byte, PubKeyLen+1))

	f.Fuzz(func(_ *testing.T, ipk []byte) {
		ok := PubKeyOK(ipk)
		v, err := NewVerifier(ipk)
		if err == nil {
			v.Clear()
		}
		if ok && err != nil {
			panic("PubKeyOK returned true but NewVerifier failed")
		}
		if !ok && err == nil {
			panic("PubKeyOK returned false but NewVerifier succeeded")
		}
		if u, err := NewUser(ipk); err == nil {
			u.Clear()
		}
	})
}
