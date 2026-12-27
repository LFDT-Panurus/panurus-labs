/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import (
	"math"
	"sync"
)

// ProfileParams encapsulates all LNP-tbox ring, compression, norm, and
// rejection-sampling parameters that differ between the P1 and P2 Profile128
// parameter sets (matching x/token/services/identity/pqidemix/ca/cissuer/pqidemix_params.h).
type ProfileParams struct {
	// Ring parameters.
	Q       int64
	QMinus1 int64
	Log2Q   int
	Inv2    int64
	Inv4    int64

	// Compression parameters (dcompress_params_t).
	M        int64
	MBy2     int64
	Gamma    int64
	GammaBy2 int64
	Pow2D    int64
	Pow2DBy2 int64
	DCompD   int
	MIsOdd   int
	Log2M    int

	// Norm and CRT reconstruction parameters.
	Bsq    int64
	PModQ  int64
	PpModQ [3]int64
	PInv   int64

	// ABDLOP / LNP dimensions.
	M1     int
	Z      int
	M1Ext  int
	M2     int
	L      int
	LExt   int
	KMSIS  int
	NBin   int
	NPrime int
	Nex    int
	Lambda int

	// Gaussian standard deviation log2 parameters.
	Log2Stdev1 int
	Log2Stdev2 int
	Log2Stdev3 int
	Log2Stdev4 int

	// Rejection sampling modes (1 = standard, 2 = bimodal for rej3/4 or onetime for rej2).
	Rej1 int
	Rej2 int
	Rej3 int
	Rej4 int

	// Exact 192-bit little-endian limbs of round(M_i * 2^128) and float64 M_i values.
	ScM1Limbs [3]uint64
	ScM2Limbs [3]uint64
	ScM3Limbs [3]uint64
	ScM4Limbs [3]uint64
	ScM1      float64
	ScM2      float64
	ScM3      float64
	ScM4      float64

	// Precomputed squared standard deviations.
	Stdev1Sq int64
	Stdev2Sq int64
	Stdev3Sq int64
	Stdev4Sq int64

	// Norm proof bounds and index partitions.
	Bz3sqr int64
	Bz4    int64
	L2Bsq  []int64
	NVec   []int
	Ps     []int
	Es     [][]int

	// Proof size bounds and public parameter seed domain (1 for P1, 2 for P2).
	ProofLen     int
	MaxProofLen  int
	PPSeedDomain byte
}

func limbsToFloat64(l [3]uint64) float64 {
	return float64(l[2]) + float64(l[1])*math.Exp2(-64) + float64(l[0])*math.Exp2(-128)
}

// P1Params holds the exact Profile128 parameters for the P1 (8x21) proof system.
var P1Params = ProfileParams{
	Q:       8796093022501,
	QMinus1: 8796093022500,
	Log2Q:   44,
	Inv2:    -4398046511250,
	Inv4:    -2199023255625,

	M:        41267150,
	MBy2:     20633575,
	Gamma:    213150,
	GammaBy2: 106575,
	Pow2D:    512,
	Pow2DBy2: 256,
	DCompD:   9,
	MIsOdd:   0,
	Log2M:    26,

	Bsq:    57347083065578,
	PModQ:  3256163544233,
	PpModQ: [3]int64{1707916545, 1669841025, 1579305345},
	PInv:   579773402899,

	M1:     21,
	Z:      2,
	M1Ext:  23,
	M2:     67,
	L:      0,
	LExt:   12,
	KMSIS:  21,
	NBin:   0,
	NPrime: 8,
	Nex:    23,
	Lambda: 4,

	Log2Stdev1: 18,
	Log2Stdev2: 14,
	Log2Stdev3: 13,
	Log2Stdev4: 22,

	Rej1: 1,
	Rej2: 2,
	Rej3: 2,
	Rej4: 2,

	ScM1Limbs: [3]uint64{15430799231550145576, 15465489199979264390, 1},
	ScM2Limbs: [3]uint64{10124897120273965625, 1242004950827002743, 1},
	ScM3Limbs: [3]uint64{17548352852960088280, 372648949419549295, 1},
	ScM4Limbs: [3]uint64{17548352852960088280, 372648949419549295, 1},
	ScM1:      limbsToFloat64([3]uint64{15430799231550145576, 15465489199979264390, 1}),
	ScM2:      limbsToFloat64([3]uint64{10124897120273965625, 1242004950827002743, 1}),
	ScM3:      limbsToFloat64([3]uint64{17548352852960088280, 372648949419549295, 1}),
	ScM4:      limbsToFloat64([3]uint64{17548352852960088280, 372648949419549295, 1}),

	Stdev1Sq: 165098542858,
	Stdev2Sq: 644916183,
	Stdev3Sq: 161229046,
	Stdev4Sq: 42265226971709,

	Bz3sqr: 111012260217,
	Bz4:    104018739,
	L2Bsq:  []int64{11881, 8281},
	NVec:   []int{16, 5},
	Ps:     nil,
	Es: [][]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
		{16, 17, 18, 19, 20},
	},

	ProofLen:     23274,
	MaxProofLen:  23274*6/5 + 1,
	PPSeedDomain: 1,
}

// P2Params holds the exact Profile128 parameters for the P2 (14x67) proof system.
var P2Params = ProfileParams{
	Q:       Q,
	QMinus1: QMinus1,
	Log2Q:   Log2Q,
	Inv2:    Inv2,
	Inv4:    Inv4,

	M:        M,
	MBy2:     MBy2,
	Gamma:    Gamma,
	GammaBy2: GammaBy2,
	Pow2D:    Pow2D,
	Pow2DBy2: Pow2DBy2,
	DCompD:   DCompD,
	MIsOdd:   MIsOdd,
	Log2M:    Log2M,

	Bsq:    Bsq,
	PModQ:  PModQ,
	PpModQ: PpModQ,
	PInv:   PInv,

	M1:     M1,
	Z:      Z,
	M1Ext:  M1Ext,
	M2:     M2,
	L:      L,
	LExt:   LExt,
	KMSIS:  KMSIS,
	NBin:   NBin,
	NPrime: NPrime,
	Nex:    nex,
	Lambda: Lambda,

	Log2Stdev1: Log2Stdev1,
	Log2Stdev2: Log2Stdev2,
	Log2Stdev3: Log2Stdev3,
	Log2Stdev4: Log2Stdev4,

	Rej1: 1,
	Rej2: 2,
	Rej3: 2,
	Rej4: 2,

	ScM1Limbs: [3]uint64{15430799231550145576, 15465489199979264390, 1},
	ScM2Limbs: [3]uint64{3394828966292431271, 1415092342073142506, 1},
	ScM3Limbs: [3]uint64{17548352852960088280, 372648949419549295, 1},
	ScM4Limbs: [3]uint64{17548352852960088280, 372648949419549295, 1},
	ScM1:      limbsToFloat64([3]uint64{15430799231550145576, 15465489199979264390, 1}),
	ScM2:      limbsToFloat64([3]uint64{3394828966292431271, 1415092342073142506, 1}),
	ScM3:      limbsToFloat64([3]uint64{17548352852960088280, 372648949419549295, 1}),
	ScM4:      limbsToFloat64([3]uint64{17548352852960088280, 372648949419549295, 1}),

	Stdev1Sq: 169060907886838,
	Stdev2Sq: 644916183,
	Stdev3Sq: 165098542858,
	Stdev4Sq: 692473478704487505,

	Bz3sqr: Bz3sqr,
	Bz4:    Bz4,
	L2Bsq:  L2Bsq[:],
	NVec:   NVec[:],
	Ps:     Ps[:],
	Es:     Es[:],

	ProofLen:     ProofLen,
	MaxProofLen:  MaxProofLen,
	PPSeedDomain: 2,
}

var (
	p1PPOnce sync.Once
	p1PP     *PublicParams
)

// GetP1PublicParams returns the singleton read-only P1 PublicParams, expanding
// A1 (21x23), A2Prime (21x46), and BPrime (12x46) into the 3-prime CRT/NTT
// domain once on first call (matching cbdc_seed(1) + lin_pp_init for p1_param).
// Safe for concurrent use.
func GetP1PublicParams() *PublicParams {
	p1PPOnce.Do(func() {
		p1PP = initPublicParamsForProfile(&P1Params)
	})

	return p1PP
}

func initPublicParamsForProfile(p *ProfileParams) *PublicParams {
	pp := &PublicParams{}

	hs := NewShake128()
	hs.Absorb([]byte{p.PPSeedDomain})
	hs.Squeeze(pp.PPSeed[:])

	var tmp Poly
	m2Cols := p.M2 - p.KMSIS

	for i := range p.KMSIS {
		for j := range p.M1Ext {
			dom := (uint64(0) << 32) | uint64(i*p.M1Ext+j) //nolint:gosec // bounds guaranteed by loop invariants
			PolyUrandom(&tmp, p.Q, p.Log2Q, pp.PPSeed, dom)
			PolyToCRT(&pp.A1[i][j], &tmp)
		}
	}

	for i := range p.KMSIS {
		for j := range m2Cols {
			dom := (uint64(1) << 32) | uint64(i*m2Cols+j) //nolint:gosec // bounds guaranteed by loop invariants
			PolyUrandom(&tmp, p.Q, p.Log2Q, pp.PPSeed, dom)
			PolyToCRT(&pp.A2Prime[i][j], &tmp)
		}
	}

	for i := range p.L + p.LExt {
		for j := range m2Cols {
			dom := (uint64(2) << 32) | uint64(i*m2Cols+j) //nolint:gosec // bounds guaranteed by loop invariants
			PolyUrandom(&tmp, p.Q, p.Log2Q, pp.PPSeed, dom)
			PolyToCRT(&pp.BPrime[i][j], &tmp)
		}
	}

	return pp
}

// CRTFromPolyForQ converts src from 3-prime NTT/CRT representation back to
// centered coefficients mod q in dst using the ECRT constants pModQ and ppModQ
// (matching lazer's poly_fromcrt for arbitrary odd modulus q < 2^51, including
// both P1 and P2). src is not modified.
func CRTFromPolyForQ(dst *Poly, src *CRTPoly, q, pModQ int64, ppModQ [3]int64) {
	if q == Q && pModQ == PModQ && ppModQ == PpModQ {
		CRTFromPoly(dst, src)

		return
	}

	var r [3][D]uint64
	for pi := range 3 {
		nttInverseScaledDispatch(&r[pi], &src[pi], pi, moduliINTTKD64U[pi])
	}

	qu := uint64(q) //nolint:gosec // q > 0 and q < 2^51
	qHalf := (q - 1) >> 1
	var qInvNeg uint64
	var ppMont [3]uint64
	if q == P1Params.Q && ppModQ == P1Params.PpModQ {
		qInvNeg = qP1MontInvNeg
		ppMont = qP1PpMont
	} else {
		qInvNeg = montInvNeg(qu)
		for pi := range 3 {
			ppMont[pi] = toMontDomain(uint64(ppModQ[pi]), qu) //nolint:gosec // ppModQ[pi] > 0
		}
	}

	for j := range D {
		var sumModQ uint64
		var z float64

		for pi := range 3 {
			p := ModuliP[pi]
			pHalf := (p - 1) >> 1

			x := int64(r[pi][j]) //nolint:gosec // values are in [0, p) where p < 2^50
			if x > pHalf {
				x -= p
			}

			term := montMulU(modPos(x, q), ppMont[pi], qu, qInvNeg)
			sumModQ = addMod(sumModQ, term, qu)
			z += float64(x) * invModuliPF64[pi]
		}

		roundZ := int64(math.Round(z))
		val := int64(sumModQ) - roundZ*pModQ
		for val > qHalf {
			val -= q
		}
		for val < -qHalf {
			val += q
		}
		dst[j] = val
	}
}
