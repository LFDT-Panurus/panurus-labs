/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package anoncreds implements the pqidemix Profile128 anonymous credential
// scheme in 100% pure Go + Go-Asm (CGO_ENABLED=0), delegating proving to
// package prover and verification to package verifier.
//
// All inputs that can come from an untrusted party are length checked and
// canonically decoded; no function panics on malformed input. Methods called
// on a cleared (or zero) User, Verifier, StmtCache, or Commitment return
// ErrCleared (which wraps ErrInvalid).
package anoncreds

import (
	"bytes"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/internal/lnp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/prover"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/verifier"
)

const (
	// Profile128 identifies the Falcon-512, k=3, rho_cols=11, MaxCom=2 profile.
	Profile128 uint8 = 0x01

	// PubKeyLen is the byte-length of a Falcon-512 issuer public key (Profile128).
	PubKeyLen = prover.PubKeyLen
	// PrivKeyLen is the byte-length of a Falcon-512 issuer private key (Profile128).
	PrivKeyLen = 1281
	// AttrLen is the byte-length of an attribute.
	AttrLen = prover.AttrLen
	// NAttrs is the number of credential attributes.
	NAttrs = prover.NAttrs
	// MaxCom is the maximum number of committed attributes in a presentation.
	MaxCom = prover.MaxCom
	// HashLen is the byte-length of a message hash.
	HashLen = 32
)

var (
	// ErrInvalid is returned when an input is malformed or a proof does not verify.
	ErrInvalid = errors.New("anoncreds: invalid input")

	// ErrCleared is returned by methods of an object that was cleared or zero-initialized.
	ErrCleared = errors.Wrap(ErrInvalid, "object was cleared")

	// ErrNotMasked is returned when an operation requires masked attributes that
	// have not yet been established via MaskAttrs or Import.
	ErrNotMasked = errors.Wrap(ErrInvalid, "user has no masked attributes")
)

// PubKeyLenForProfile returns the expected issuer public key length in bytes
// for the given pqidemix profile identifier.
func PubKeyLenForProfile(profileID uint8) (int, error) {
	switch profileID {
	case Profile128:
		return PubKeyLen, nil
	default:
		return 0, errors.Wrapf(ErrInvalid, "unsupported profile 0x%02x", profileID)
	}
}

// PubKeyOK reports whether pubkey is a well-formed Falcon-512 public key.
func PubKeyOK(pubkey []byte) bool {
	if len(pubkey) != PubKeyLen {
		return false
	}
	_, err := lnp.FalconDecodePK(pubkey)

	return err == nil
}

// MaxLenMask returns the maximal length of the masked attributes encoding (t || P1).
func MaxLenMask() int { return prover.MaskedTLen + lnp.P1Params.MaxProofLen }

// MaxLenMaskedAttrs returns the maximal length of the masked attributes encoding.
func MaxLenMaskedAttrs() int { return MaxLenMask() }

// MaxLenCred returns the maximal length of a serialized credential.
func MaxLenCred() int { return prover.MaxLenCred }

// MaxLenPres returns the maximal length of a serialized P2 presentation.
func MaxLenPres() int { return lnp.MaxProofLen }

// MaxLenNym returns the byte length of an encoded commitment (nym).
func MaxLenNym() int { return prover.NymLen }

// MaxLenOpening returns the byte length of a serialized commitment opening.
func MaxLenOpening() int { return prover.OpeningLen }

// MaxLenUserState returns the byte length of an exported user state.
func MaxLenUserState() int { return prover.UserStateLen }

// AttrsOK reports whether attrs (NAttrs attributes of AttrLen bytes each)
// satisfy the norm bound that the issuance proof requires.
func AttrsOK(attrs [][]byte) (bool, error) {
	ok, err := prover.AttrsOK(attrs)
	if err != nil {
		return false, errors.Wrap(ErrInvalid, err.Error())
	}

	return ok, nil
}

// User holds the pure-Go state of a credential holder. Release secret material
// with Clear when done.
//
// PresGen and CredVerify only read the state, so they may run concurrently on
// one User. MaskAttrs, Import, Export, and Clear are exclusive: they wait for
// presentations in progress, and calls started after Clear fail with ErrCleared.
type User struct {
	mu     sync.RWMutex
	inner  *prover.User
	masked bool
}

// NewUser returns a User for the Falcon-512 issuer public key pubkey. It
// returns ErrInvalid if pubkey is not a well-formed Falcon-512 public key.
func NewUser(pubkey []byte) (*User, error) {
	u, err := prover.NewUser(pubkey)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return &User{inner: u}, nil
}

// Clear wipes secret state held by the User after waiting for any in-flight
// PresGen or CredVerify calls to complete. It is idempotent.
func (u *User) Clear() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.inner == nil {
		return
	}
	u.inner.Clear()
	u.inner = nil
	u.masked = false
}

// MaskAttrs outputs the masked attributes (t || P1); idxRev are the indices of
// the attributes revealed to the issuer. It returns ErrInvalid if the
// attributes do not satisfy AttrsOK or an index is out of range; a previous
// masking of the user is preserved on error.
func (u *User) MaskAttrs(attrs [][]byte, idxRev []uint32) ([]byte, error) {
	if u == nil {
		return nil, ErrCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.inner == nil {
		return nil, ErrCleared
	}
	t, proof, err := u.inner.MaskAttrsWithRevealed(attrs, idxRev)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}
	u.masked = true
	out := make([]byte, 0, len(t)+len(proof))
	out = append(out, t...)
	out = append(out, proof...)

	return out, nil
}

// Export returns the secret masking randomness of the user, to be combined
// with the attributes in Import. It returns ErrNotMasked unless MaskAttrs or
// Import succeeded before.
func (u *User) Export() ([]byte, error) {
	if u == nil {
		return nil, ErrCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.inner == nil {
		return nil, ErrCleared
	}
	if !u.masked {
		return nil, ErrNotMasked
	}
	out, err := u.inner.Export()
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return out, nil
}

// Import restores the state exported by Export; attrs are the attributes that
// were masked.
func (u *User) Import(state []byte, attrs [][]byte) error {
	if u == nil {
		return ErrCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.inner == nil {
		return ErrCleared
	}
	if err := u.inner.Import(state, attrs); err != nil {
		return errors.Wrap(ErrInvalid, err.Error())
	}
	u.masked = true

	return nil
}

// CredVerify checks the credential against the state of the user (after
// MaskAttrs or Import) without running a proof. It may run concurrently with
// PresGen and other CredVerify calls.
func (u *User) CredVerify(cred []byte) error {
	if u == nil {
		return ErrCleared
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.inner == nil {
		return ErrCleared
	}
	if !u.masked {
		return ErrNotMasked
	}
	if err := u.inner.CredVerify(cred); err != nil {
		return errors.Wrap(ErrInvalid, err.Error())
	}

	return nil
}

// PresGen outputs a P2 presentation bound to ctx. coms[i] is the commitment to
// the attribute with index idxCom[i]. It may run concurrently with other
// PresGen and CredVerify calls.
func (u *User) PresGen(cred []byte, idxRev []uint32, coms []*Commitment, idxCom []uint32, ctx []byte) ([]byte, error) {
	if u == nil {
		return nil, ErrCleared
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.inner == nil {
		return nil, ErrCleared
	}
	if !u.masked {
		return nil, ErrNotMasked
	}
	if len(coms) != len(idxCom) || len(coms) > MaxCom {
		return nil, errors.Wrap(ErrInvalid, "len(coms) != len(idxCom)")
	}
	if len(cred) > MaxLenCred() {
		return nil, errors.Wrap(ErrInvalid, "credential too long")
	}

	var innerComs []*prover.Commitment
	if len(coms) > 0 {
		innerComs = make([]*prover.Commitment, len(coms))
		for i, c := range coms {
			if c == nil || c.inner == nil {
				return nil, ErrCleared
			}
			innerComs[i] = c.inner
		}
	}

	pres, err := u.inner.PresGen(cred, idxRev, innerComs, idxCom, ctx)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return pres, nil
}

// Commitment is a commitment (nym) to an attribute together with its opening.
// Wipe secret opening randomness with Clear when done.
type Commitment struct {
	Nym   []byte
	inner *prover.Commitment
}

// Commit commits to the 32-byte attribute attr using fresh randomness.
func Commit(attr []byte) (*Commitment, error) {
	c, err := prover.Commit(attr)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return &Commitment{Nym: c.Nym, inner: c}, nil
}

// CommitWithOpening rebuilds the commitment to attr from an opening returned by
// Opening.
func CommitWithOpening(attr, opening []byte) (*Commitment, error) {
	c, err := prover.CommitWithOpening(attr, opening)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return &Commitment{Nym: c.Nym, inner: c}, nil
}

// Opening returns the serialized randomness of the commitment.
func (c *Commitment) Opening() ([]byte, error) {
	if c == nil || c.inner == nil {
		return nil, ErrCleared
	}
	out, err := c.inner.Opening()
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return out, nil
}

// Clear wipes the secret opening randomness of the commitment. It is idempotent.
func (c *Commitment) Clear() {
	if c == nil || c.inner == nil {
		return
	}
	c.inner.Clear()
	c.inner = nil
	c.Nym = nil
}

// OpeningVerify checks that nym is a commitment to attr with the given opening.
func OpeningVerify(nym, attr, opening []byte) bool {
	return verifier.OpeningVerify(nym, attr, opening) == nil
}

// StmtCache holds a precomputed, read-only P2 statement cache for a fixed
// issuer public key and (idxRev, idxCom) layout.
//
// PresVerCached may share one StmtCache concurrently across distinct Verifier
// instances; Clear waits for in-flight PresVerCached calls before releasing it.
type StmtCache struct {
	mu    sync.RWMutex
	ipk   []byte
	inner *verifier.StmtCache
}

// NewStmtCache precomputes a read-only P2 statement cache for issuer public key
// ipk and the attribute layout (idxRev, idxCom).
func NewStmtCache(ipk []byte, idxRev, idxCom []uint32) (*StmtCache, error) {
	sc, err := verifier.NewStmtCache(ipk, idxRev, idxCom)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return &StmtCache{
		ipk:   bytes.Clone(ipk),
		inner: sc,
	}, nil
}

// Clear releases the statement cache after waiting for any in-flight
// PresVerCached calls to complete. It is idempotent.
func (sc *StmtCache) Clear() {
	if sc == nil {
		return
	}
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.inner == nil {
		return
	}
	clear(sc.ipk)
	sc.ipk = nil
	sc.inner = nil
}

// Verifier verifies P2 presentations under a fixed Falcon-512 issuer public key.
type Verifier struct {
	mu  sync.RWMutex
	ipk []byte
}

// NewVerifier returns a Verifier for the Falcon-512 issuer public key pubkey.
// It returns ErrInvalid if pubkey is not a well-formed Falcon-512 public key.
func NewVerifier(pubkey []byte) (*Verifier, error) {
	if len(pubkey) != PubKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "len(pubkey) != %d", PubKeyLen)
	}
	if _, err := lnp.FalconDecodePK(pubkey); err != nil {
		return nil, errors.Wrap(ErrInvalid, "malformed issuer public key")
	}

	return &Verifier{ipk: bytes.Clone(pubkey)}, nil
}

// Clear releases the verifier state. Subsequent calls return ErrCleared.
// It is idempotent.
func (v *Verifier) Clear() {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.ipk)
	v.ipk = nil
}

// PresVer verifies a presentation bound to ctx against the attributes revealed
// to the verifier (attrsRev, with unrevealed attributes zeroed) and the nyms
// (nyms[i] commits to the attribute idxCom[i]).
func (v *Verifier) PresVer(attrsRev [][]byte, idxRev []uint32, nyms [][]byte, idxCom []uint32, pres, ctx []byte) error {
	if v == nil {
		return ErrCleared
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if len(v.ipk) == 0 {
		return ErrCleared
	}
	sc, err := verifier.NewStmtCache(v.ipk, idxRev, idxCom)
	if err != nil {
		return errors.Wrap(ErrInvalid, err.Error())
	}
	if err := verifier.PresVer(sc, attrsRev, idxRev, nyms, idxCom, pres, ctx); err != nil {
		return errors.Wrap(ErrInvalid, err.Error())
	}

	return nil
}

// PresVerCached verifies a presentation bound to ctx using a precomputed
// read-only StmtCache matching the verifier's issuer key and (idxRev, idxCom).
// Distinct Verifier instances may call PresVerCached concurrently with the same
// StmtCache.
func (v *Verifier) PresVerCached(cache *StmtCache, attrsRev [][]byte, idxRev []uint32, nyms [][]byte, idxCom []uint32, pres, ctx []byte) error {
	if v == nil || cache == nil {
		return ErrCleared
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if len(v.ipk) == 0 {
		return ErrCleared
	}

	cache.mu.RLock()
	defer cache.mu.RUnlock()
	if cache.inner == nil {
		return ErrCleared
	}
	if !bytes.Equal(v.ipk, cache.ipk) {
		return errors.Wrap(ErrInvalid, "verifier issuer key does not match statement cache")
	}
	if err := verifier.PresVer(cache.inner, attrsRev, idxRev, nyms, idxCom, pres, ctx); err != nil {
		return errors.Wrap(ErrInvalid, err.Error())
	}

	return nil
}
