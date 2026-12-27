/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"crypto/rand"
	"crypto/sha256"
	"runtime"
	"slices"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/internal/lnp"
)

// User holds the pure-Go credential holder state for a fixed Falcon-512 issuer
// public key.
//
// PresGen and CredVerify acquire a read lock and may run concurrently on one
// User. MaskAttrs, MaskAttrsWithRevealed, Export, Import, and Clear acquire an
// exclusive write lock. Call Clear when done to wipe all secret state.
type User struct {
	mu     sync.RWMutex
	b2     [8][8]lnp.Poly
	c0     [8]lnp.Poly
	r      [16]lnp.Poly
	m      [NAttrs]lnp.Poly
	masked bool
	ready  bool

	// Cached read-only P2 statement cache for the most recent (idxRev, idxCom)
	// layout (public matrices only; no secrets), plus SHA-256 of the most
	// recently verified credential for the current (r, m) state.
	cacheMu          sync.RWMutex
	p2Cache          *lnp.StmtCache
	p2IdxRev         []uint32
	p2IdxCom         []uint32
	verifiedCredOK   bool
	verifiedCredHash [32]byte
}

func deriveC0(ipk []byte) [8]lnp.Poly {
	var seed [32]byte
	hs := lnp.NewShake128()
	hs.Absorb([]byte(c0Dom))
	hs.Absorb(ipk)
	hs.Squeeze(seed[:])

	var c0 [8]lnp.Poly
	// polyvec_urandom(c0, mod, LOGMOD, seed, 0) uses dom64 = (0<<32) | (i+1).
	for i := range 8 {
		lnp.PolyUrandom(&c0[i], lnp.ModP, lnp.LogModP, seed, uint64(i+1))
		lnp.PolyRedC(&c0[i], &c0[i], lnp.ModP)
	}

	return c0
}

func flattenAttrs(attrs [][]byte) ([NAttrs * AttrLen]byte, error) {
	var flat [NAttrs * AttrLen]byte
	if len(attrs) != NAttrs {
		return flat, errors.Wrapf(ErrInvalid, "expected %d attributes, got %d", NAttrs, len(attrs))
	}
	for i, a := range attrs {
		if len(a) != AttrLen {
			clear(flat[:])

			return flat, errors.Wrapf(ErrInvalid, "attribute %d length %d != %d", i, len(a), AttrLen)
		}
		copy(flat[i*AttrLen:(i+1)*AttrLen], a)
	}

	return flat, nil
}

func idxValid(idx []uint32) bool {
	if len(idx) > NAttrs {
		return false
	}
	for i, v := range idx {
		if v >= NAttrs {
			return false
		}
		for j := range i {
			if idx[j] == v {
				return false
			}
		}
	}

	return true
}

func comValid(idxRev, idxCom []uint32) bool {
	if len(idxRev) > NAttrs || len(idxCom) > MaxCom {
		return false
	}
	for i, v := range idxRev {
		if v >= NAttrs {
			return false
		}
		for j := range i {
			if idxRev[j] == v {
				return false
			}
		}
	}
	for i, v := range idxCom {
		if v >= NAttrs || slices.Contains(idxRev, v) {
			return false
		}
		for j := range i {
			if idxCom[j] == v {
				return false
			}
		}
	}

	return true
}

// AttrsOK reports whether attrs (NAttrs attributes of AttrLen bytes each)
// satisfy the P1 squared Euclidean norm bound (<= 91^2), matching cbdc_attrs_ok.
func AttrsOK(attrs [][]byte) (bool, error) {
	flat, err := flattenAttrs(attrs)
	if err != nil {
		return false, err
	}
	defer func() {
		clear(flat[:])
		runtime.KeepAlive(&flat)
	}()

	var m [NAttrs]lnp.Poly
	lnp.EncAttrs(m[:], flat[:])
	defer func() {
		clear(m[:])
		runtime.KeepAlive(&m)
	}()

	return l2SqrWithin(m[:], BndAttrsSqr), nil
}

// NewUser initializes a pure-Go User for the 897-byte Falcon-512 issuer public
// key ipk, matching cbdc_user_init.
func NewUser(ipk []byte) (*User, error) {
	if len(ipk) != PubKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "ipk length %d != %d", len(ipk), PubKeyLen)
	}
	b2, err := lnp.FalconDecodePK(ipk)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	return &User{
		b2:    b2,
		c0:    deriveC0(ipk),
		ready: true,
	}, nil
}

// Clear wipes all secret state held by the User. It waits for any in-flight
// PresGen or CredVerify calls to finish. It is idempotent.
func (u *User) Clear() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	clear(u.r[:])
	clear(u.m[:])
	clear(u.b2[:])
	clear(u.c0[:])
	u.masked = false
	u.ready = false
	u.cacheMu.Lock()
	u.p2Cache = nil
	u.p2IdxRev = nil
	u.p2IdxCom = nil
	u.verifiedCredOK = false
	u.verifiedCredHash = [32]byte{}
	u.cacheMu.Unlock()
	runtime.KeepAlive(u)
}

// MaskAttrs commits to all NAttrs attributes (none revealed to the issuer)
// using fresh discrete Gaussian masking randomness r (sigma = 1.55*2^1,
// ||r||_2^2 <= 109^2) and generates the P1 issuance proof bound to empty context.
//
// It returns the 897-byte encoded commitment t and the P1 proof bytes
// separately; their concatenation append(t, proof...) is the wire format
// accepted by cbdc_issuer_issue / anoncreds.Issuer.Issue.
func (u *User) MaskAttrs(attrs [][]byte) (t []byte, proof []byte, err error) {
	return u.MaskAttrsWithRevealed(attrs, nil)
}

// MaskAttrsWithRevealed is like MaskAttrs but reveals the attribute indices
// idxRev to the issuer in the P1 statement, matching cbdc_user_maskattrs.
func (u *User) MaskAttrsWithRevealed(attrs [][]byte, idxRev []uint32) (t []byte, proof []byte, err error) {
	if u == nil {
		return nil, nil, errCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.ready {
		return nil, nil, errCleared
	}
	if !idxValid(idxRev) {
		return nil, nil, errors.Wrap(ErrInvalid, "invalid revealed attribute index")
	}

	flat, err := flattenAttrs(attrs)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		clear(flat[:])
		runtime.KeepAlive(&flat)
	}()

	var m [NAttrs]lnp.Poly
	defer func() {
		clear(m[:])
		runtime.KeepAlive(&m)
	}()
	lnp.EncAttrs(m[:], flat[:])
	if !l2SqrWithin(m[:], BndAttrsSqr) {
		return nil, nil, errors.Wrap(ErrInvalid, "attributes exceed P1 norm bound")
	}

	// Sample r ~ D_{Z, 1.55*2^1}^{16*64} until ||r||_2^2 <= 109^2.
	var r [16]lnp.Poly
	defer func() {
		clear(r[:])
		runtime.KeepAlive(&r)
	}()
	var seed [32]byte
	defer func() {
		clear(seed[:])
		runtime.KeepAlive(&seed)
	}()

	var rng lnp.RNG
	defer rng.Wipe()
	for {
		if _, err = rand.Read(seed[:]); err != nil {
			clear(r[:])
			clear(m[:])

			return nil, nil, errors.Wrap(err, "prover: reading masking randomness")
		}
		rng.Init(seed, 1)
		for i := range 16 {
			if i > 0 {
				rng.ReinitDom(seed, uint64(i+1))
			}
			lnp.PolyGrandom(&r[i], 1, &rng)
			lnp.PolyRedC(&r[i], &r[i], lnp.ModP)
		}
		if l2SqrWithin(r[:], BndRSqr) {
			break
		}
	}

	pp := getSchemePP()

	// t = AR * r + AM * m mod 12289 (centered).
	var tVec [8]lnp.Poly
	var prod lnp.Poly
	defer func() {
		clear(prod[:])
		runtime.KeepAlive(&prod)
	}()

	for i := range 8 {
		var acc lnp.Poly
		for j := range 16 {
			lnp.PolyMulModP(&prod, &pp.AR[i][j], &r[j])
			for k := range lnp.D {
				acc[k] += prod[k]
			}
		}
		for j := range NAttrs {
			lnp.PolyMulModP(&prod, &pp.AM[i][j], &m[j])
			for k := range lnp.D {
				acc[k] += prod[k]
			}
		}
		lnp.PolyRedC(&tVec[i], &acc, lnp.ModP)
	}

	// Build P1 statement: A = [AR | AMpriv] (8x21), u = AM * mpub - t mod 12289.
	A := make([][]lnp.Poly, lnp.P1Params.NPrime)
	for i := range lnp.P1Params.NPrime {
		A[i] = make([]lnp.Poly, lnp.P1Params.M1)
		for j := range 16 {
			A[i][j] = pp.AR[i][j]
		}
		for j := range NAttrs {
			if !slices.Contains(idxRev, uint32(j)) {
				A[i][16+j] = pp.AM[i][j]
			}
		}
	}

	var uVec [8]lnp.Poly
	for i := range 8 {
		var acc lnp.Poly
		for j := range NAttrs {
			if slices.Contains(idxRev, uint32(j)) {
				lnp.PolyMulModP(&prod, &pp.AM[i][j], &m[j])
				for k := range lnp.D {
					acc[k] += prod[k]
				}
			}
		}
		for k := range lnp.D {
			acc[k] -= tVec[i][k]
		}
		lnp.PolyRedC(&uVec[i], &acc, lnp.ModP)
	}

	// Build witness w = [r (16) | mpriv (5)].
	var w [16 + NAttrs]lnp.Poly
	defer func() {
		clear(w[:])
		runtime.KeepAlive(&w)
	}()
	copy(w[:16], r[:])
	for j := range NAttrs {
		if !slices.Contains(idxRev, uint32(j)) {
			w[16+j] = m[j]
		}
	}

	tBytes := EncVecModP(tVec[:])
	if len(tBytes) != MaskedTLen {
		clear(r[:])
		clear(m[:])

		return nil, nil, errors.Wrap(ErrInvalid, "failed to encode masked attributes t")
	}

	var proofBytes []byte
	var lastErr error
	for range proveTries {
		proofBytes, lastErr = lnp.ProveP1(A, uVec[:], w[:], nil)
		if lastErr == nil && len(proofBytes) <= lnp.P1Params.MaxProofLen {
			break
		}
		proofBytes = nil
	}
	if proofBytes == nil {
		clear(r[:])
		clear(m[:])
		if lastErr != nil {
			return nil, nil, errors.Wrap(ErrInvalid, lastErr.Error())
		}

		return nil, nil, errors.Wrap(ErrInvalid, "P1 proof generation failed")
	}

	// Commit new masking state only after proof succeeds.
	u.r = r
	u.m = m
	u.masked = true
	u.cacheMu.Lock()
	u.verifiedCredOK = false
	u.verifiedCredHash = [32]byte{}
	u.cacheMu.Unlock()

	return tBytes, proofBytes, nil
}

func decCred(cred []byte) (tau, s1, s2 [8]lnp.Poly, err error) {
	if len(cred) == 0 || len(cred) > MaxLenCred {
		return tau, s1, s2, errors.Wrapf(ErrInvalid, "invalid credential length %d", len(cred))
	}

	var tauBytes [64]byte
	defer func() {
		clear(tauBytes[:])
		runtime.KeepAlive(&tauBytes)
	}()

	dec := lnp.NewDecoder(cred)
	if err = dec.Bytes(tauBytes[:]); err != nil {
		return tau, s1, s2, errors.Wrap(ErrInvalid, err.Error())
	}
	for i := range 8 {
		if err = dec.Grandom3(s1[i][:], log2OBlindSig); err != nil {
			clear(s1[:])

			return tau, s1, s2, errors.Wrap(ErrInvalid, err.Error())
		}
	}
	for i := range 8 {
		if err = dec.Grandom3(s2[i][:], log2OBlindSig); err != nil {
			clear(s1[:])
			clear(s2[:])

			return tau, s1, s2, errors.Wrap(ErrInvalid, err.Error())
		}
	}
	if err = dec.End(); err != nil {
		clear(s1[:])
		clear(s2[:])

		return tau, s1, s2, errors.Wrap(ErrInvalid, err.Error())
	}
	off := dec.Offset()
	if off%8 != 0 || (off>>3) != len(cred) {
		clear(s1[:])
		clear(s2[:])

		return tau, s1, s2, errors.Wrap(ErrInvalid, "trailing bytes in credential")
	}

	for k := range 8 * lnp.D {
		tau[k/lnp.D][k%lnp.D] = int64((tauBytes[k>>3] >> uint(7-(k&7))) & 1)
	}

	return tau, s1, s2, nil
}

// credOK checks ||s1||^2 + ||s2||^2 <= 34034726, tau binary, and
// AR*r + ATAU*tau + AM*m + c0 == s1 + B2*s2 (mod 12289).
// Caller must hold u.mu.RLock (or Lock).
func (u *User) credOK(tau, s1, s2 *[8]lnp.Poly) bool {
	var l2Sum uint64
	for i := range 8 {
		n1 := lnp.PolyL2Sqr(&s1[i])
		if n1 > BndCredSqr || l2Sum > BndCredSqr-n1 {
			return false
		}
		l2Sum += n1
		n2 := lnp.PolyL2Sqr(&s2[i])
		if n2 > BndCredSqr || l2Sum > BndCredSqr-n2 {
			return false
		}
		l2Sum += n2
	}

	for i := range 8 {
		for k := range lnp.D {
			if tau[i][k] != 0 && tau[i][k] != 1 {
				return false
			}
		}
	}

	pp := getSchemePP()
	var prod, acc lnp.Poly
	var zero lnp.Poly
	defer func() {
		clear(prod[:])
		clear(acc[:])
		runtime.KeepAlive(&prod)
		runtime.KeepAlive(&acc)
	}()

	for i := range 8 {
		acc = u.c0[i]
		for j := range 16 {
			lnp.PolyMulModP(&prod, &pp.AR[i][j], &u.r[j])
			for k := range lnp.D {
				acc[k] += prod[k]
			}
		}
		for j := range 8 {
			lnp.PolyMulModP(&prod, &pp.ATAU[i][j], &tau[j])
			for k := range lnp.D {
				acc[k] += prod[k]
			}
		}
		for j := range NAttrs {
			lnp.PolyMulModP(&prod, &pp.AM[i][j], &u.m[j])
			for k := range lnp.D {
				acc[k] += prod[k]
			}
		}
		for j := range 8 {
			lnp.PolyMulModP(&prod, &u.b2[i][j], &s2[j])
			for k := range lnp.D {
				acc[k] -= prod[k]
			}
		}
		for k := range lnp.D {
			acc[k] -= s1[i][k]
		}
		lnp.PolyRedC(&acc, &acc, lnp.ModP)
		if acc != zero {
			return false
		}
	}

	return true
}

func comMatchesAttr(com *Commitment, mk *lnp.Poly) bool {
	if com == nil || !com.ready {
		return false
	}
	var chk [lnp.ComRows]lnp.Poly
	computeNym(&chk, mk, &com.rho)

	return chk == com.nymv
}

// CredVerify decodes the Falcon-512 credential cred and verifies it against
// the user's masked attributes and issuer public key, matching
// cbdc_user_credverify. Safe to call concurrently with PresGen and CredVerify.
func (u *User) CredVerify(cred []byte) error {
	if u == nil {
		return errCleared
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	if !u.ready {
		return errCleared
	}
	if !u.masked {
		return errors.Wrap(ErrInvalid, "user has no masked attributes")
	}

	tau, s1, s2, err := decCred(cred)
	defer func() {
		clear(tau[:])
		clear(s1[:])
		clear(s2[:])
		runtime.KeepAlive(&tau)
		runtime.KeepAlive(&s1)
		runtime.KeepAlive(&s2)
	}()
	if err != nil {
		return err
	}
	if !u.credOK(&tau, &s1, &s2) {
		return errors.Wrap(ErrInvalid, "credential verification failed")
	}

	return nil
}

// Export serializes the secret masking randomness r (1793 bytes) so it can be
// restored later with Import, matching cbdc_user_export.
func (u *User) Export() ([]byte, error) {
	if u == nil {
		return nil, errCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.ready {
		return nil, errCleared
	}
	if !u.masked {
		return nil, errors.Wrap(ErrInvalid, "no masking to export, call MaskAttrs or Import first")
	}
	out := EncVecModP(u.r[:])
	if len(out) != UserStateLen {
		return nil, errors.Wrap(ErrInvalid, "failed to encode user state")
	}

	return out, nil
}

// Import restores the secret masking randomness r from state (1793 bytes) and
// encodes the corresponding attributes attrs, matching cbdc_user_import.
func (u *User) Import(state []byte, attrs [][]byte) error {
	if u == nil {
		return errCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.ready {
		return errCleared
	}
	if len(state) != UserStateLen {
		return errors.Wrapf(ErrInvalid, "user state length %d != %d", len(state), UserStateLen)
	}

	flat, err := flattenAttrs(attrs)
	if err != nil {
		return err
	}
	defer func() {
		clear(flat[:])
		runtime.KeepAlive(&flat)
	}()

	var r [16]lnp.Poly
	defer func() {
		clear(r[:])
		runtime.KeepAlive(&r)
	}()
	n, err := lnp.DecVecModP(r[:], state)
	if err != nil || n != UserStateLen {
		return errors.Wrap(ErrInvalid, "malformed user state encoding")
	}
	if !l2SqrWithin(r[:], BndRSqr) {
		return errors.Wrap(ErrInvalid, "user state norm bound exceeded")
	}

	var m [NAttrs]lnp.Poly
	defer func() {
		clear(m[:])
		runtime.KeepAlive(&m)
	}()
	lnp.EncAttrs(m[:], flat[:])
	if !l2SqrWithin(m[:], BndAttrsSqr) {
		return errors.Wrap(ErrInvalid, "attribute norm bound exceeded")
	}

	clear(u.r[:])
	clear(u.m[:])
	u.r = r
	u.m = m
	u.masked = true
	u.cacheMu.Lock()
	u.verifiedCredOK = false
	u.verifiedCredHash = [32]byte{}
	u.cacheMu.Unlock()

	return nil
}

// PresGen generates a P2 presentation proof bound to ctx proving knowledge of
// the credential cred, selectively disclosing attributes at idxRev, and
// proving consistency with the attribute commitments coms at indices idxCom,
// matching cbdc_user_presgen.
//
// PresGen only reads User state and may run concurrently with other PresGen
// and CredVerify calls on the same User.
func (u *User) PresGen(cred []byte, idxRev []uint32, coms []*Commitment, idxCom []uint32, ctx []byte) ([]byte, error) {
	if u == nil {
		return nil, errCleared
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	if !u.ready {
		return nil, errCleared
	}
	if !u.masked {
		return nil, errors.Wrap(ErrInvalid, "user has no masked attributes")
	}
	if len(coms) != len(idxCom) || !comValid(idxRev, idxCom) {
		return nil, errors.Wrap(ErrInvalid, "invalid revealed or committed attribute indices")
	}

	tau, s1, s2, err := decCred(cred)
	defer func() {
		clear(tau[:])
		clear(s1[:])
		clear(s2[:])
		runtime.KeepAlive(&tau)
		runtime.KeepAlive(&s1)
		runtime.KeepAlive(&s2)
	}()
	if err != nil {
		return nil, err
	}
	credHash := sha256.Sum256(cred)
	u.cacheMu.RLock()
	credAlreadyOK := u.verifiedCredOK && u.verifiedCredHash == credHash
	u.cacheMu.RUnlock()

	if !credAlreadyOK {
		if !u.credOK(&tau, &s1, &s2) {
			return nil, errors.Wrap(ErrInvalid, "credential verification failed")
		}
		u.cacheMu.Lock()
		u.verifiedCredOK = true
		u.verifiedCredHash = credHash
		u.cacheMu.Unlock()
	}

	for i, com := range coms {
		if !comMatchesAttr(com, &u.m[idxCom[i]]) {
			return nil, errors.Wrapf(ErrInvalid, "commitment %d does not match attribute %d", i, idxCom[i])
		}
	}

	pp := getSchemePP()

	// Look up or build the read-only P2 statement cache for (idxRev, idxCom).
	// Contains only public matrices derived from ipk and scheme PP (no secrets).
	u.cacheMu.RLock()
	stmtCache := u.p2Cache
	cacheHit := stmtCache != nil && slices.Equal(u.p2IdxRev, idxRev) && slices.Equal(u.p2IdxCom, idxCom)
	u.cacheMu.RUnlock()

	if !cacheHit {
		A := make([][]lnp.Poly, lnp.NPrime)
		for i := range lnp.NPrime {
			A[i] = make([]lnp.Poly, lnp.M1)
		}
		for i := range 8 {
			for j := range 16 {
				A[i][j] = pp.AR[i][j]
			}
			for j := range 8 {
				A[i][16+j] = pp.ATAU[i][j]
			}
			A[i][24+i][0] = -1
			for j := range 8 {
				for k := range lnp.D {
					A[i][32+j][k] = -u.b2[i][j][k]
				}
			}
			for j := range NAttrs {
				if !slices.Contains(idxRev, uint32(j)) {
					A[i][40+j] = pp.AM[i][j]
				}
			}
		}
		for i, k := range idxCom {
			row := 8 + i*lnp.ComRows
			for j := range lnp.ComRows {
				A[row+j][40+int(k)] = pp.Acom[j][0]
				for c := range lnp.ComRho {
					A[row+j][40+NAttrs+i*lnp.ComRho+c] = pp.Acom[j][1+c]
				}
			}
		}
		stmtCache = lnp.NewProverStmtCache(A)
		u.cacheMu.Lock()
		u.p2Cache = stmtCache
		u.p2IdxRev = slices.Clone(idxRev)
		u.p2IdxCom = slices.Clone(idxCom)
		u.cacheMu.Unlock()
	}

	// Build P2 target vector uVec = [AMpub*mpub + c0; -nyms; 0...] matching cbdc_p2_statement_u.
	var uVec [lnp.NPrime]lnp.Poly
	if len(idxRev) > 0 {
		var prod lnp.Poly
		for i := range 8 {
			acc := u.c0[i]
			for _, revIdx := range idxRev {
				lnp.PolyMulModP(&prod, &pp.AM[i][revIdx], &u.m[revIdx])
				for k := range lnp.D {
					acc[k] += prod[k]
				}
			}
			lnp.PolyRedC(&uVec[i], &acc, lnp.ModP)
		}
		clear(prod[:])
	} else {
		copy(uVec[:8], u.c0[:])
	}

	for i, com := range coms {
		row := 8 + i*lnp.ComRows
		for j := range lnp.ComRows {
			for k := range lnp.D {
				uVec[row+j][k] = -com.nymv[j][k]
			}
			lnp.PolyRedC(&uVec[row+j], &uVec[row+j], lnp.ModP)
		}
	}

	// Build witness w = [r(16), tau(8), s1(8), s2(8), mpriv(5), rho_0(11), rho_1(11)].
	var w [lnp.M1]lnp.Poly
	defer func() {
		clear(w[:])
		runtime.KeepAlive(&w)
	}()
	copy(w[0:16], u.r[:])
	copy(w[16:24], tau[:])
	copy(w[24:32], s1[:])
	copy(w[32:40], s2[:])
	for j := range NAttrs {
		if !slices.Contains(idxRev, uint32(j)) {
			w[40+j] = u.m[j]
		}
	}
	for i, com := range coms {
		base := 40 + NAttrs + i*lnp.ComRho
		copy(w[base:base+lnp.ComRho], com.rho[:])
	}

	var lastErr error
	for range proveTries {
		var pres []byte
		pres, lastErr = lnp.ProveP2Cached(stmtCache, uVec[:], w[:], ctx)
		if lastErr == nil && len(pres) <= MaxLenPres {
			return pres, nil
		}
	}
	if lastErr != nil {
		return nil, errors.Wrap(ErrInvalid, lastErr.Error())
	}

	return nil, errors.Wrap(ErrInvalid, "P2 presentation proof generation failed")
}
