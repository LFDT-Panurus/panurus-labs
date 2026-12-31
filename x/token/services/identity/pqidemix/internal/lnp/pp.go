/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import "sync"

// PublicParams holds the pre-expanded, read-only 3-prime CRT-domain public
// matrices used by P1 (whose smaller modulus Q_P1 uses 3-prime Garner
// reconstruction).
type PublicParams struct {
	PPSeed  [32]byte
	A1      [KMSIS][M1Ext]CRTPoly
	A2Prime [KMSIS][M2 - KMSIS]CRTPoly
	BPrime  [L + LExt][M2 - KMSIS]CRTPoly
}

// PublicParamsP2 holds the pre-expanded, read-only 2-prime prime-major
// CRT-domain public matrices for the P2 LNP-tbox proof system. Storing each
// prime slice contiguously ([2][rows][cols][D]int64) shrinks P2 public params
// by 33% and lets crtPolyDot512IFMA stream aBase at 512 B stride with zero
// dead prime-2 cache lines.
type PublicParamsP2 struct {
	PPSeed  [32]byte
	A1      [2][KMSIS][M1Ext][D]int64
	A2Prime [2][KMSIS][M2 - KMSIS][D]int64
	BPrime  [2][L + LExt][M2 - KMSIS][D]int64
}

var (
	p2PPOnce sync.Once
	p2PP     *PublicParamsP2
)

// GetP2PublicParams returns the singleton read-only P2 PublicParamsP2,
// expanding A1, A2Prime, and BPrime into the 2-prime prime-major CRT/NTT
// domain once on first call. Safe for concurrent use.
func GetP2PublicParams() *PublicParamsP2 {
	p2PPOnce.Do(func() {
		p2PP = initP2PublicParams()
	})

	return p2PP
}

func initP2PublicParams() *PublicParamsP2 {
	pp := &PublicParamsP2{}

	// cbdc_seed(cbdc_p2pp, 2): SHAKE128({0x02})[:32]
	hs := NewShake128()
	hs.Absorb([]byte{2})
	hs.Squeeze(pp.PPSeed[:])

	var tmp Poly
	var crtTmp CRTPoly

	// abdlop_keygen: A1 from (ppseed, dom=0), A2prime from (ppseed, dom=1),
	// Bprime from (ppseed, dom=2), using polymat_urandom's dom layout
	// (uint64(dom)<<32 | uint64(row*ncols + col)).
	for i := range KMSIS {
		for j := range M1Ext {
			dom := (uint64(0) << 32) | uint64(i*M1Ext+j)
			PolyUrandom(&tmp, Q, Log2Q, pp.PPSeed, dom)
			PolyToCRT2(&crtTmp, &tmp)
			pp.A1[0][i][j] = crtTmp[0]
			pp.A1[1][i][j] = crtTmp[1]
		}
	}

	const m2Cols = M2 - KMSIS
	for i := range KMSIS {
		for j := range m2Cols {
			dom := (uint64(1) << 32) | uint64(i*m2Cols+j)
			PolyUrandom(&tmp, Q, Log2Q, pp.PPSeed, dom)
			PolyToCRT2(&crtTmp, &tmp)
			pp.A2Prime[0][i][j] = crtTmp[0]
			pp.A2Prime[1][i][j] = crtTmp[1]
		}
	}

	for i := range L + LExt {
		for j := range m2Cols {
			dom := (uint64(2) << 32) | uint64(i*m2Cols+j)
			PolyUrandom(&tmp, Q, Log2Q, pp.PPSeed, dom)
			PolyToCRT2(&crtTmp, &tmp)
			pp.BPrime[0][i][j] = crtTmp[0]
			pp.BPrime[1][i][j] = crtTmp[1]
		}
	}

	return pp
}
