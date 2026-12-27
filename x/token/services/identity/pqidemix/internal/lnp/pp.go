/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import "sync"

// PublicParams holds the pre-expanded, read-only CRT-domain public matrices
// for the P2 LNP-tbox proof system (matching lazer's lin_pp_t initialized by
// lin_pp_init with cbdc_p2pp and p2_param).
type PublicParams struct {
	PPSeed  [32]byte
	A1      [KMSIS][M1Ext]CRTPoly
	A2Prime [KMSIS][M2 - KMSIS]CRTPoly
	BPrime  [L + LExt][M2 - KMSIS]CRTPoly
}

var (
	p2PPOnce sync.Once
	p2PP     *PublicParams
)

// GetP2PublicParams returns the singleton read-only P2 PublicParams, expanding
// A1, A2Prime, and BPrime into the 3-prime CRT/NTT domain once on first call.
// Safe for concurrent use.
func GetP2PublicParams() *PublicParams {
	p2PPOnce.Do(func() {
		p2PP = initP2PublicParams()
	})

	return p2PP
}

func initP2PublicParams() *PublicParams {
	pp := &PublicParams{}

	// cbdc_seed(cbdc_p2pp, 2): SHAKE128({0x02})[:32]
	hs := NewShake128()
	hs.Absorb([]byte{2})
	hs.Squeeze(pp.PPSeed[:])

	var tmp Poly

	// abdlop_keygen: A1 from (ppseed, dom=0), A2prime from (ppseed, dom=1),
	// Bprime from (ppseed, dom=2), using polymat_urandom's dom layout
	// (uint64(dom)<<32 | uint64(row*ncols + col)).
	for i := range KMSIS {
		for j := range M1Ext {
			dom := (uint64(0) << 32) | uint64(i*M1Ext+j)
			PolyUrandom(&tmp, Q, Log2Q, pp.PPSeed, dom)
			PolyToCRT(&pp.A1[i][j], &tmp)
		}
	}

	const m2Cols = M2 - KMSIS
	for i := range KMSIS {
		for j := range m2Cols {
			dom := (uint64(1) << 32) | uint64(i*m2Cols+j)
			PolyUrandom(&tmp, Q, Log2Q, pp.PPSeed, dom)
			PolyToCRT(&pp.A2Prime[i][j], &tmp)
		}
	}

	for i := range L + LExt {
		for j := range m2Cols {
			dom := (uint64(2) << 32) | uint64(i*m2Cols+j)
			PolyUrandom(&tmp, Q, Log2Q, pp.PPSeed, dom)
			PolyToCRT(&pp.BPrime[i][j], &tmp)
		}
	}

	return pp
}
