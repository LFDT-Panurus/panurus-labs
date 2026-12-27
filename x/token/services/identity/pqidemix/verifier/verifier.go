/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verifier

import (
	"slices"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/internal/lnp"
)

// StmtCache holds a precomputed, immutable P2 verification statement cache for
// a fixed Falcon-512 issuer public key and (idxRev, idxCom) attribute layout.
// It is 100% read-only after construction and safe for concurrent sharing
// across goroutines without locking.
type StmtCache struct {
	c0     [8]lnp.Poly
	idxRev []uint32
	idxCom []uint32
	inner  *lnp.StmtCache
}

func inSlice(idx []uint32, j uint32) bool {
	return slices.Contains(idx, j)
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
		if v >= NAttrs || inSlice(idxRev, v) {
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

// NewStmtCache decodes the Falcon-512 issuer public key ipk, derives the public
// target c0, builds the 14x67 P2 statement matrix A for the given (idxRev,
// idxCom) layout, and precomputes the read-only CRT/SHAKE128 statement cache.
func NewStmtCache(ipk []byte, idxRev, idxCom []uint32) (*StmtCache, error) {
	if len(ipk) != PubKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "ipk length %d != %d", len(ipk), PubKeyLen)
	}
	if !comValid(idxRev, idxCom) {
		return nil, errors.Wrap(ErrInvalid, "invalid revealed or committed attribute indices")
	}

	b2, err := lnp.FalconDecodePK(ipk)
	if err != nil {
		return nil, errors.Wrap(ErrInvalid, err.Error())
	}

	pp := getSchemePP()

	// Build 14x67 P2 matrix A matching cbdc_p2_statement_A.
	A := make([][]lnp.Poly, lnp.NPrime)
	for i := range lnp.NPrime {
		A[i] = make([]lnp.Poly, lnp.M1)
	}

	// [AR (8x16), ATAU (8x8), -I_8 (8x8), -B2 (8x8), AMpriv (8x5)]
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
				A[i][32+j][k] = -b2[i][j][k]
			}
		}
		for j := range NAttrs {
			if !inSlice(idxRev, uint32(j)) {
				A[i][40+j] = pp.AM[i][j]
			}
		}
	}

	// Commitment blocks: rows 8 + i*ComRows .. 8 + (i+1)*ComRows - 1.
	for i, k := range idxCom {
		row := 8 + i*lnp.ComRows
		for j := range lnp.ComRows {
			A[row+j][40+int(k)] = pp.Acom[j][0]
			for c := range lnp.ComRho {
				A[row+j][40+NAttrs+i*lnp.ComRho+c] = pp.Acom[j][1+c]
			}
		}
	}

	return &StmtCache{
		c0:     deriveC0(ipk),
		idxRev: slices.Clone(idxRev),
		idxCom: slices.Clone(idxCom),
		inner:  lnp.NewStmtCache(A),
	}, nil
}

// PresVer verifies a pqidemix Profile128 P2 presentation proof pres bound to
// context ctx against the precomputed StmtCache, revealed attributes attrs
// (NAttrs=5 slices of 32 bytes each, unrevealed zeroed), revealed indices
// idxRev, attribute commitments nyms, and committed indices idxCom.
//
// PresVer is pure-Go + Go-Asm (CGO_ENABLED=0) and safe to call concurrently
// across goroutines sharing the same cache.
func PresVer(cache *StmtCache, attrs [][]byte, idxRev []uint32, nyms [][]byte, idxCom []uint32, pres, ctx []byte) error {
	if cache == nil || cache.inner == nil {
		return errors.Wrap(ErrInvalid, "nil statement cache")
	}
	if len(attrs) != NAttrs {
		return errors.Wrapf(ErrInvalid, "expected %d attributes, got %d", NAttrs, len(attrs))
	}
	for i, a := range attrs {
		if len(a) != AttrLen {
			return errors.Wrapf(ErrInvalid, "attribute %d length %d != %d", i, len(a), AttrLen)
		}
	}
	if !slices.Equal(idxRev, cache.idxRev) {
		return errors.Wrap(ErrInvalid, "idxRev does not match statement cache")
	}
	if !slices.Equal(idxCom, cache.idxCom) {
		return errors.Wrap(ErrInvalid, "idxCom does not match statement cache")
	}
	if len(nyms) != len(idxCom) {
		return errors.Wrapf(ErrInvalid, "nyms length %d != idxCom length %d", len(nyms), len(idxCom))
	}
	if len(pres) == 0 || len(pres) > lnp.MaxProofLen {
		return errors.Wrapf(ErrInvalid, "invalid presentation proof length %d", len(pres))
	}

	// Decode nyms canonically mod 12289.
	var nymv [MaxCom][lnp.ComRows]lnp.Poly
	for i, nym := range nyms {
		if len(nym) != NymLen {
			return errors.Wrapf(ErrInvalid, "nym %d length %d != %d", i, len(nym), NymLen)
		}
		n, err := lnp.DecVecModP(nymv[i][:], nym)
		if err != nil || n != NymLen {
			return errors.Wrapf(ErrInvalid, "malformed nym %d", i)
		}
	}

	// Build target vector u = [AM_pub * m_pub + c0; -nyms; 0...].
	var u [lnp.NPrime]lnp.Poly
	if len(idxRev) > 0 {
		var flatAttrs [NAttrs * AttrLen]byte
		for i := range NAttrs {
			copy(flatAttrs[i*AttrLen:(i+1)*AttrLen], attrs[i])
		}
		var m [NAttrs]lnp.Poly
		lnp.EncAttrs(m[:], flatAttrs[:])

		pp := getSchemePP()
		var prod lnp.Poly
		for i := range 8 {
			acc := cache.c0[i]
			for _, revIdx := range idxRev {
				lnp.PolyMulModP(&prod, &pp.AM[i][revIdx], &m[revIdx])
				for k := range lnp.D {
					acc[k] += prod[k]
				}
			}
			lnp.PolyRedC(&u[i], &acc, lnp.ModP)
		}
	} else {
		copy(u[:8], cache.c0[:])
	}

	for i := range idxCom {
		row := 8 + i*lnp.ComRows
		for j := range lnp.ComRows {
			for k := range lnp.D {
				u[row+j][k] = -nymv[i][j][k]
			}
			lnp.PolyRedC(&u[row+j], &u[row+j], lnp.ModP)
		}
	}

	if err := lnp.VerifyP2(cache.inner, u[:], pres, ctx); err != nil {
		return errors.Wrap(ErrInvalid, err.Error())
	}

	return nil
}
