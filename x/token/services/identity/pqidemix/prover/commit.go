/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package prover implements pure-Go + Go-Asm (CGO_ENABLED=0) proving for the
// pqidemix Profile128 anonymous credential scheme: attribute commitments
// (nyms), blind issuance masking and P1 proofs, Falcon-512 credential
// verification, user state export/import, and selective-disclosure P2
// presentations, bit-exact with the C anoncreds / liblazer.a implementation.
package prover

import (
	"crypto/rand"
	"runtime"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/internal/lnp"
)

const (
	// PubKeyLen is the byte length of a Falcon-512 issuer public key (Profile128).
	PubKeyLen = 897
	// AttrLen is the byte length of a single credential attribute.
	AttrLen = lnp.AttrLen
	// NAttrs is the number of credential attributes.
	NAttrs = lnp.NAttrs
	// MaxCom is the maximum number of committed attributes in a presentation.
	MaxCom = lnp.MaxCom
	// NymLen is the serialized byte length of a commitment (nym).
	NymLen = lnp.NymLen
	// OpeningLen is the serialized byte length of a commitment opening.
	OpeningLen = lnp.OpeningLen
	// UserStateLen is the serialized byte length of an exported user state (16 polys).
	UserStateLen = 16*lnp.D*lnp.LogModP/8 + 1
	// MaskedTLen is the serialized byte length of the masked attribute commitment t (8 polys).
	MaskedTLen = 8*lnp.D*lnp.LogModP/8 + 1
	// MaxLenCred is the maximum byte length of a serialized Falcon-512 credential.
	MaxLenCred = 3000
	// MaxLenPres is the maximum byte length of a serialized P2 presentation proof.
	MaxLenPres = lnp.MaxProofLen

	// BndRSqr is the squared L2 norm bound on the masking randomness r (109^2).
	BndRSqr uint64 = 109 * 109
	// BndAttrsSqr is the squared L2 norm bound on all encoded attributes in P1 (91^2).
	BndAttrsSqr uint64 = 91 * 91
	// BndCredSqr is the squared L2 norm bound on Falcon-512 preimage (s1, s2).
	BndCredSqr uint64 = 34034726
	// BndComSqr is the squared L2 norm bound on commitment randomness rho (41^2).
	BndComSqr uint64 = uint64(lnp.BndComSqr)

	log2OBlindSig = 7
	proveTries    = 4
	comDom        = "panurus/pqidemix/anoncreds/com/v1"
	c0Dom         = "panurus/pqidemix/anoncreds/c0/v1"
)

// ErrInvalid is returned when an input is malformed, a norm bound is exceeded,
// or verification/proving fails.
var ErrInvalid = errors.New("prover: invalid input")

var errCleared = errors.Wrap(ErrInvalid, "object was cleared")

type schemePP struct {
	AR      [8][16]lnp.Poly
	AM      [8][NAttrs]lnp.Poly
	ATAU    [8][8]lnp.Poly
	Acom    [lnp.ComRows][1 + lnp.ComRho]lnp.Poly
	AcomNTT [lnp.ComRows][1 + lnp.ComRho][lnp.D]int64
}

var (
	ppOnce sync.Once
	ppData *schemePP
)

func getSchemePP() *schemePP {
	ppOnce.Do(func() {
		ppData = initSchemePP()
	})

	return ppData
}

func initSchemePP() *schemePP {
	pp := &schemePP{}

	// cbdc_seed(cbdc_blindsigpp, 0)
	var blindsigSeed [32]byte
	hs := lnp.NewShake128()
	hs.Absorb([]byte{0})
	hs.Squeeze(blindsigSeed[:])

	// cbdc_seed_dom(cbdc_compp, "panurus/pqidemix/anoncreds/com/v1")
	var comSeed [32]byte
	hs = lnp.NewShake128()
	hs.Absorb([]byte(comDom))
	hs.Squeeze(comSeed[:])

	// cbdc_urandom_mat(AR, 8, 16, blindsigpp, 1)
	for i := range 8 {
		for j := range 16 {
			dom := (uint64(1) << 32) | uint64(i*16+j)
			lnp.PolyUrandom(&pp.AR[i][j], lnp.ModP, lnp.LogModP, blindsigSeed, dom)
			lnp.PolyRedC(&pp.AR[i][j], &pp.AR[i][j], lnp.ModP)
		}
	}

	// cbdc_urandom_mat(AM, 8, NAttrs, blindsigpp, 2)
	for i := range 8 {
		for j := range NAttrs {
			dom := (uint64(2) << 32) | uint64(i*NAttrs+j)
			lnp.PolyUrandom(&pp.AM[i][j], lnp.ModP, lnp.LogModP, blindsigSeed, dom)
			lnp.PolyRedC(&pp.AM[i][j], &pp.AM[i][j], lnp.ModP)
		}
	}

	// cbdc_urandom_mat(ATAU, 8, 8, blindsigpp, 3)
	for i := range 8 {
		for j := range 8 {
			dom := (uint64(3) << 32) | uint64(i*8+j)
			lnp.PolyUrandom(&pp.ATAU[i][j], lnp.ModP, lnp.LogModP, blindsigSeed, dom)
			lnp.PolyRedC(&pp.ATAU[i][j], &pp.ATAU[i][j], lnp.ModP)
		}
	}

	// cbdc_urandom_mat(Acom, ComRows, 1+ComRho, compp, 1)
	const comCols = 1 + lnp.ComRho
	for i := range lnp.ComRows {
		for j := range comCols {
			dom := (uint64(1) << 32) | uint64(i*comCols+j)
			lnp.PolyUrandom(&pp.Acom[i][j], lnp.ModP, lnp.LogModP, comSeed, dom)
			lnp.PolyRedC(&pp.Acom[i][j], &pp.Acom[i][j], lnp.ModP)
			lnp.PolyToP0NTT(&pp.AcomNTT[i][j], &pp.Acom[i][j])
		}
	}

	return pp
}

// EncVecModP encodes polys over R_p (p = 12289) using 14 bits per coefficient
// (reduced to [0, 12289)) followed by the terminating 1-bit padding byte,
// matching cbdc_enc_vec in anoncreds.c.
func EncVecModP(polys []lnp.Poly) []byte {
	outLen := len(polys)*lnp.D*lnp.LogModP/8 + 1
	out := make([]byte, outLen)
	enc := lnp.NewEncoder(out)
	var tmp lnp.Poly
	defer func() {
		clear(tmp[:])
		runtime.KeepAlive(&tmp)
	}()

	for i := range polys {
		lnp.PolyRedP(&tmp, &polys[i], lnp.ModP)
		enc.Urandom3(tmp[:], lnp.ModP, lnp.LogModP)
	}
	written := enc.End()
	if written < 0 || enc.Err() != nil {
		return nil
	}

	return out[:written]
}

func l2SqrWithin(polys []lnp.Poly, bound uint64) bool {
	var sum uint64
	for i := range polys {
		n := lnp.PolyL2Sqr(&polys[i])
		if n > bound || sum > bound-n {
			return false
		}
		sum += n
	}

	return true
}

func computeNym(dst *[lnp.ComRows]lnp.Poly, a *lnp.Poly, rho *[lnp.ComRho]lnp.Poly) {
	pp := getSchemePP()
	var vecNTT [1 + lnp.ComRho][lnp.D]int64
	defer func() {
		clear(vecNTT[:])
		runtime.KeepAlive(&vecNTT)
	}()

	lnp.PolyToP0NTT(&vecNTT[0], a)
	for c := range lnp.ComRho {
		lnp.PolyToP0NTT(&vecNTT[1+c], &rho[c])
	}
	for i := range lnp.ComRows {
		lnp.P0NTTDotToPolyModP(&dst[i], pp.AcomNTT[i][:], vecNTT[:])
	}
}

// Commitment holds a commitment (nym = Acom * (attr, rho) mod 12289) to a
// 32-byte attribute together with its secret opening randomness rho.
// Call Clear when done to wipe secret state.
type Commitment struct {
	Nym   []byte
	nymv  [lnp.ComRows]lnp.Poly
	rho   [lnp.ComRho]lnp.Poly
	a     lnp.Poly
	attr  [AttrLen]byte
	ready bool
}

// Commit commits to the 32-byte attribute attr using fresh randomness rho
// sampled uniformly in [-2, 2] subject to ||rho||_2^2 <= 41^2, matching
// cbdc_user_commit.
func Commit(attr []byte) (*Commitment, error) {
	if len(attr) != AttrLen {
		return nil, errors.Wrapf(ErrInvalid, "attribute length %d != %d", len(attr), AttrLen)
	}

	var a [1]lnp.Poly
	lnp.EncAttrs(a[:], attr)
	defer func() {
		clear(a[:])
		runtime.KeepAlive(&a)
	}()

	com := &Commitment{}
	var seed [32]byte
	defer func() {
		clear(seed[:])
		runtime.KeepAlive(&seed)
	}()

	for {
		if _, err := rand.Read(seed[:]); err != nil {
			clear(com.rho[:])

			return nil, errors.Wrap(err, "prover: reading commitment randomness")
		}
		lnp.PolyvecUrandomBnd(com.rho[:], -2, 2, seed, 1)
		if l2SqrWithin(com.rho[:], BndComSqr) {
			break
		}
	}

	computeNym(&com.nymv, &a[0], &com.rho)
	nym := EncVecModP(com.nymv[:])
	if len(nym) != NymLen {
		com.Clear()

		return nil, errors.Wrap(ErrInvalid, "failed to encode nym")
	}

	com.Nym = nym
	com.a = a[0]
	copy(com.attr[:], attr)
	com.ready = true

	return com, nil
}

// CommitWithOpening rebuilds a Commitment to attr from a serialized 1233-byte
// opening previously returned by Opening, matching cbdc_commit_import.
func CommitWithOpening(attr, opening []byte) (*Commitment, error) {
	if len(attr) != AttrLen {
		return nil, errors.Wrapf(ErrInvalid, "attribute length %d != %d", len(attr), AttrLen)
	}
	if len(opening) != OpeningLen {
		return nil, errors.Wrapf(ErrInvalid, "opening length %d != %d", len(opening), OpeningLen)
	}

	com := &Commitment{}
	n, err := lnp.DecVecModP(com.rho[:], opening)
	if err != nil || n != OpeningLen {
		clear(com.rho[:])

		return nil, errors.Wrap(ErrInvalid, "malformed opening encoding")
	}
	if !l2SqrWithin(com.rho[:], BndComSqr) {
		clear(com.rho[:])

		return nil, errors.Wrap(ErrInvalid, "opening norm bound exceeded")
	}

	var a [1]lnp.Poly
	lnp.EncAttrs(a[:], attr)
	defer func() {
		clear(a[:])
		runtime.KeepAlive(&a)
	}()

	computeNym(&com.nymv, &a[0], &com.rho)
	nym := EncVecModP(com.nymv[:])
	if len(nym) != NymLen {
		com.Clear()

		return nil, errors.Wrap(ErrInvalid, "failed to encode nym")
	}

	com.Nym = nym
	com.a = a[0]
	copy(com.attr[:], attr)
	com.ready = true

	return com, nil
}

// Opening returns the serialized 1233-byte opening randomness of the
// commitment, matching cbdc_commit_export.
func (c *Commitment) Opening() ([]byte, error) {
	if c == nil || !c.ready {
		return nil, errCleared
	}
	out := EncVecModP(c.rho[:])
	if len(out) != OpeningLen {
		return nil, errors.Wrap(ErrInvalid, "failed to encode opening")
	}

	return out, nil
}

// Clear wipes the secret opening randomness and attribute from the commitment.
// It is idempotent. The public Nym slice reference is cleared without mutating
// its backing array so callers retaining com.Nym are unaffected.
func (c *Commitment) Clear() {
	if c == nil {
		return
	}
	clear(c.rho[:])
	clear(c.a[:])
	clear(c.attr[:])
	clear(c.nymv[:])
	c.Nym = nil
	c.ready = false
	runtime.KeepAlive(c)
}
