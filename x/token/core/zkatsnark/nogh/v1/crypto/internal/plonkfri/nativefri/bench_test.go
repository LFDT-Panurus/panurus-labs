/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package nativefri_test

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/plonkfri/nativefri"
)

func benchRandPoly(b *testing.B, n int) []fr.Element {
	b.Helper()

	p := make([]fr.Element, n)
	for i := range p {
		_, err := p[i].SetRandom()
		require.NoError(b, err)
	}

	return p
}

func benchEvalPoly(p []fr.Element, z fr.Element) fr.Element {
	var r fr.Element
	for i := len(p) - 1; i >= 0; i-- {
		r.Mul(&r, &z).Add(&r, &p[i])
	}

	return r
}

func BenchmarkNativeFRI(b *testing.B) {
	for _, degreeBound := range []uint64{1 << 10, 1 << 12} {
		b.Run(fmt.Sprintf("degree=%d", degreeBound), func(b *testing.B) {
			s, err := nativefri.NewScheme(degreeBound, sha256.New)
			require.NoError(b, err)

			k := int(degreeBound) // #nosec G115
			polys := [][]fr.Element{
				benchRandPoly(b, k),
				benchRandPoly(b, k/2+1),
				benchRandPoly(b, k/4+1),
			}
			var z fr.Element
			_, err = z.SetRandom()
			require.NoError(b, err)

			seed := []byte("zkatsnark-fri-bench")
			committed, err := s.Commit(polys...)
			require.NoError(b, err)

			claim := nativefri.Claim{Point: z}
			for pi, p := range polys {
				claim.Polys = append(claim.Polys, nativefri.PolyRef{Commitment: 0, Poly: pi})
				claim.Values = append(claim.Values, benchEvalPoly(p, z))
			}

			proof, err := s.Open(seed, []*nativefri.Committed{committed}, []nativefri.Claim{claim})
			require.NoError(b, err)

			b.Run("Commit", func(b *testing.B) {
				for b.Loop() {
					_, err := s.Commit(polys...)
					require.NoError(b, err)
				}
			})

			b.Run("Open", func(b *testing.B) {
				for b.Loop() {
					_, err := s.Open(seed, []*nativefri.Committed{committed}, []nativefri.Claim{claim})
					require.NoError(b, err)
				}
			})

			b.Run("Verify", func(b *testing.B) {
				for b.Loop() {
					err := s.Verify(seed, []nativefri.Commitment{committed.Commitment}, []nativefri.Claim{claim}, proof)
					require.NoError(b, err)
				}
			})
		})
	}
}
