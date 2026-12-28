/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package anoncreds

import (
	"crypto/rand"
	"runtime"
	"slices"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/internal/falcon512"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/internal/lnp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/prover"
)

const (
	issuerC0Dom       = "panurus/pqidemix/anoncreds/c0/v1"
	issuerLog2OBlind  = 7 // ceil(log2(165 / 1.55))
	issuerTauBytesLen = 64
	issuerMaxLenCred  = prover.MaxLenCred
	issuerMaskedTLen  = prover.MaskedTLen
)

type issuerPP struct {
	AR   [8][16]lnp.Poly
	AM   [8][NAttrs]lnp.Poly
	ATAU [8][8]lnp.Poly
}

var (
	issuerPPOnce sync.Once
	issuerPPData *issuerPP
)

func getIssuerPP() *issuerPP {
	issuerPPOnce.Do(func() {
		pp := &issuerPP{}
		var blindsigSeed [32]byte
		hs := lnp.NewShake128()
		hs.Absorb([]byte{0})
		hs.Squeeze(blindsigSeed[:])

		for i := range 8 {
			for j := range 16 {
				dom := (uint64(1) << 32) | uint64(i*16+j)
				lnp.PolyUrandom(&pp.AR[i][j], lnp.ModP, lnp.LogModP, blindsigSeed, dom)
				lnp.PolyRedC(&pp.AR[i][j], &pp.AR[i][j], lnp.ModP)
			}
		}
		for i := range 8 {
			for j := range NAttrs {
				dom := (uint64(2) << 32) | uint64(i*NAttrs+j)
				lnp.PolyUrandom(&pp.AM[i][j], lnp.ModP, lnp.LogModP, blindsigSeed, dom)
				lnp.PolyRedC(&pp.AM[i][j], &pp.AM[i][j], lnp.ModP)
			}
		}
		for i := range 8 {
			for j := range 8 {
				dom := (uint64(3) << 32) | uint64(i*8+j)
				lnp.PolyUrandom(&pp.ATAU[i][j], lnp.ModP, lnp.LogModP, blindsigSeed, dom)
				lnp.PolyRedC(&pp.ATAU[i][j], &pp.ATAU[i][j], lnp.ModP)
			}
		}
		issuerPPData = pp
	})

	return issuerPPData
}

func deriveIssuerC0(ipk []byte) [8]lnp.Poly {
	var seed [32]byte
	hs := lnp.NewShake128()
	hs.Absorb([]byte(issuerC0Dom))
	hs.Absorb(ipk)
	hs.Squeeze(seed[:])

	var c0 [8]lnp.Poly
	for i := range 8 {
		lnp.PolyUrandom(&c0[i], lnp.ModP, lnp.LogModP, seed, uint64(i+1))
		lnp.PolyRedC(&c0[i], &c0[i], lnp.ModP)
	}

	return c0
}

func idxRevValid(idxRev []uint32) bool {
	if len(idxRev) > NAttrs {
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

	return true
}

// IssuerKeygen generates a fresh Falcon-512 issuer keypair (ipk: 897 B,
// isk: 1281 B) in pure Go.
func IssuerKeygen() (ipk, isk []byte, err error) {
	ipk, isk, err = falcon512.Keygen()
	if err != nil {
		return nil, nil, errors.Wrap(err, "anoncreds: issuer keygen failed")
	}

	return ipk, isk, nil
}

// Issuer holds the pure-Go state of a Falcon-512 credential issuer.
// Issue acquires a read lock and may run concurrently; Clear acquires an
// exclusive write lock and wipes the issuer secret key.
type Issuer struct {
	mu    sync.RWMutex
	sk    [PrivKeyLen]byte
	c0    [8]lnp.Poly
	ready bool
}

// NewIssuer returns a pure-Go Issuer for the Falcon-512 keypair (ipk, isk).
// It validates canonical key encoding, the integer NTRU equation f*G - g*F = q,
// and that isk derives ipk.
func NewIssuer(ipk, isk []byte) (*Issuer, error) {
	if len(ipk) != PubKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "len(ipk) = %d != %d", len(ipk), PubKeyLen)
	}
	if len(isk) != PrivKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "len(isk) = %d != %d", len(isk), PrivKeyLen)
	}
	if err := falcon512.CheckKeypair(isk, ipk); err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}
	iss := &Issuer{
		c0:    deriveIssuerC0(ipk),
		ready: true,
	}
	copy(iss.sk[:], isk)

	return iss, nil
}

// Clear wipes the issuer private key after waiting for any in-flight Issue
// calls to complete. It is idempotent.
func (s *Issuer) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.sk[:])
	clear(s.c0[:])
	s.ready = false
	runtime.KeepAlive(s)
}

// Issue verifies the masked attributes mask = enc(t) || P1 against the
// attributes revealed to the issuer (attrsRev, with NAttrs=5 slices of 32 bytes
// each; unrevealed slots are ignored) at indices idxRev, and returns a blind
// Falcon-512 credential (tau || s1 || s2).
func (s *Issuer) Issue(attrsRev [][]byte, idxRev []uint32, mask []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrCleared
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.ready {
		return nil, ErrCleared
	}
	if !idxRevValid(idxRev) {
		return nil, errors.Wrap(ErrInvalid, "invalid revealed attribute indices")
	}
	if len(attrsRev) != NAttrs {
		return nil, errors.Wrapf(ErrInvalid, "expected %d attributes, got %d", NAttrs, len(attrsRev))
	}
	var flatAttrs [NAttrs * AttrLen]byte
	defer func() {
		clear(flatAttrs[:])
		runtime.KeepAlive(&flatAttrs)
	}()
	for i, a := range attrsRev {
		if len(a) != AttrLen {
			return nil, errors.Wrapf(ErrInvalid, "attribute %d length %d != %d", i, len(a), AttrLen)
		}
		if slices.Contains(idxRev, uint32(i)) {
			copy(flatAttrs[i*AttrLen:(i+1)*AttrLen], a)
		}
	}

	if len(mask) <= issuerMaskedTLen || len(mask) > MaxLenMask() {
		return nil, errors.Wrapf(ErrInvalid, "invalid masked attributes length %d", len(mask))
	}

	// Decode commitment t (exact 897 bytes, canonical mod 12289).
	var tVec [8]lnp.Poly
	n, err := lnp.DecVecModP(tVec[:], mask[:issuerMaskedTLen])
	if err != nil || n != issuerMaskedTLen {
		return nil, errors.Wrap(ErrInvalid, "malformed masked attributes commitment t")
	}

	// Encode revealed attributes mpub (unrevealed slots are zero).
	var m [NAttrs]lnp.Poly
	lnp.EncAttrs(m[:], flatAttrs[:])

	pp := getIssuerPP()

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
	var prod lnp.Poly
	for i := range 8 {
		var acc lnp.Poly
		for _, revIdx := range idxRev {
			lnp.PolyMulModP(&prod, &pp.AM[i][revIdx], &m[revIdx])
			for k := range lnp.D {
				acc[k] += prod[k]
			}
		}
		for k := range lnp.D {
			acc[k] -= tVec[i][k]
		}
		lnp.PolyRedC(&uVec[i], &acc, lnp.ModP)
	}

	// Verify P1 proof on the exact remainder mask[n:] with empty context.
	if err := lnp.VerifyP1(A, uVec[:], mask[n:], nil); err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	// Sample 64-byte random tau and expand MSB-first into 8 binary polynomials
	// (matching cbdc_expand_tau in anoncreds.c).
	var tauBytes [issuerTauBytesLen]byte
	var tau [8]lnp.Poly
	defer func() {
		clear(tauBytes[:])
		clear(tau[:])
		runtime.KeepAlive(&tauBytes)
		runtime.KeepAlive(&tau)
	}()
	if _, err := rand.Read(tauBytes[:]); err != nil {
		return nil, errors.Wrap(err, "anoncreds: reading tau randomness")
	}
	for k := range 8 * lnp.D {
		tau[k/lnp.D][k%lnp.D] = int64((tauBytes[k>>3] >> uint(7-(k&7))) & 1)
	}

	// Target tp = ATAU*tau + t + c0 mod 12289 (centered).
	var tp [8]lnp.Poly
	for i := range 8 {
		acc := s.c0[i]
		for j := range 8 {
			lnp.PolyMulModP(&prod, &pp.ATAU[i][j], &tau[j])
			for k := range lnp.D {
				acc[k] += prod[k]
			}
		}
		for k := range lnp.D {
			acc[k] += tVec[i][k]
		}
		lnp.PolyRedC(&tp[i], &acc, lnp.ModP)
	}

	var tf [falcon512.N]int16
	lnp.PolyFromIsoRing(&tf, &tp)

	s1, s2, err := falcon512.PreimageSample(&tf, s.sk[:])
	defer func() {
		clear(s1[:])
		clear(s2[:])
		runtime.KeepAlive(&s1)
		runtime.KeepAlive(&s2)
	}()
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	var s1v, s2v [8]lnp.Poly
	defer func() {
		clear(s1v[:])
		clear(s2v[:])
		runtime.KeepAlive(&s1v)
		runtime.KeepAlive(&s2v)
	}()
	lnp.PolyToIsoRing(&s1v, &s1)
	lnp.PolyToIsoRing(&s2v, &s2)

	// Encode credential: tau_(64 B) || Grandom3(s1v, 7) || Grandom3(s2v, 7) || End().
	out := make([]byte, issuerMaxLenCred)
	enc := lnp.NewEncoder(out)
	enc.Bytes(tauBytes[:])
	for i := range 8 {
		enc.Grandom3(s1v[i][:], issuerLog2OBlind)
	}
	for i := range 8 {
		enc.Grandom3(s2v[i][:], issuerLog2OBlind)
	}
	nBytes := enc.End()
	if nBytes <= 0 || nBytes > issuerMaxLenCred {
		clear(out)
		runtime.KeepAlive(out)

		return nil, errors.Wrap(ErrInvalid, "credential encoding overflow")
	}

	return out[:nBytes], nil
}
