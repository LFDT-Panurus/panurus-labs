/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package verifier implements pure-Go + Go-Asm (CGO_ENABLED=0) verification
// of pqidemix Profile128 presentations (P2) and attribute commitment openings
// (nyms), bit-exact with the C anoncreds / liblazer.a verifier.
package verifier

import (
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

	comDom = "panurus/pqidemix/anoncreds/com/v1"
	c0Dom  = "panurus/pqidemix/anoncreds/c0/v1"
)

// ErrInvalid is returned when an input is malformed or verification fails.
var ErrInvalid = errors.New("verifier: invalid input or proof")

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

// OpeningVerify verifies that nym (337 bytes) is a valid commitment to attr
// (32 bytes) under opening (1233 bytes), checking canonical mod-12289
// decoding, ||rho||_2^2 <= 41^2, and a0*Enc(attr) + A'_com*rho == nym mod 12289.
// It is bit-exact with cbdc_opening_verify and requires no cgo.
func OpeningVerify(nym, attr, opening []byte) error {
	if len(nym) != NymLen {
		return errors.Wrapf(ErrInvalid, "nym length %d != %d", len(nym), NymLen)
	}
	if len(attr) != AttrLen {
		return errors.Wrapf(ErrInvalid, "attr length %d != %d", len(attr), AttrLen)
	}
	if len(opening) != OpeningLen {
		return errors.Wrapf(ErrInvalid, "opening length %d != %d", len(opening), OpeningLen)
	}

	var nymv [lnp.ComRows]lnp.Poly
	n, err := lnp.DecVecModP(nymv[:], nym)
	if err != nil || n != NymLen {
		return errors.Wrap(ErrInvalid, "malformed nym encoding")
	}

	var rho [lnp.ComRho]lnp.Poly
	n, err = lnp.DecVecModP(rho[:], opening)
	if err != nil || n != OpeningLen {
		return errors.Wrap(ErrInvalid, "malformed opening encoding")
	}

	// Check ||rho||_2^2 <= 41^2.
	var l2Sqr uint64
	for i := range rho {
		pNorm := lnp.PolyL2Sqr(&rho[i])
		if pNorm > uint64(lnp.BndComSqr) || l2Sqr > uint64(lnp.BndComSqr)-pNorm {
			return errors.Wrap(ErrInvalid, "opening norm bound exceeded")
		}
		l2Sqr += pNorm
	}

	// Encode attr into 1 polynomial over R_p.
	var a [1]lnp.Poly
	lnp.EncAttrs(a[:], attr)

	pp := getSchemePP()

	// Compute got[i] = Acom[i][0]*a[0] + sum_{c=0..10} Acom[i][1+c]*rho[c] mod 12289
	// using single-prime p0 NTT (max exact coeff <= 2.6e9 << p0/2 ~ 5.6e14).
	var vecNTT [1 + lnp.ComRho][lnp.D]int64
	lnp.PolyToP0NTT(&vecNTT[0], &a[0])
	for c := range lnp.ComRho {
		lnp.PolyToP0NTT(&vecNTT[1+c], &rho[c])
	}
	var acc lnp.Poly
	for i := range lnp.ComRows {
		lnp.P0NTTDotToPolyModP(&acc, pp.AcomNTT[i][:], vecNTT[:])
		if acc != nymv[i] {
			return errors.Wrap(ErrInvalid, "commitment opening mismatch")
		}
	}

	return nil
}
