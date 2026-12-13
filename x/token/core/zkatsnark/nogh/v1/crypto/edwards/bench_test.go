/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package edwards_test

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
)

func benchmarkSuiteOps(b *testing.B, curveID ecc.ID) {
	b.Helper()

	suite, err := edwards.ForCurve(curveID)
	require.NoError(b, err)

	rcvIn1, err := suite.RandomScalar()
	require.NoError(b, err)
	rcvIn2, err := suite.RandomScalar()
	require.NoError(b, err)
	rcvOut1, err := suite.RandomScalar()
	require.NoError(b, err)
	rcvOut2, err := suite.RandomScalar()
	require.NoError(b, err)

	cvIn1, err := suite.ValueCommit(100, rcvIn1)
	require.NoError(b, err)
	cvIn2, err := suite.ValueCommit(50, rcvIn2)
	require.NoError(b, err)
	cvOut1, err := suite.ValueCommit(80, rcvOut1)
	require.NoError(b, err)
	cvOut2, err := suite.ValueCommit(70, rcvOut2)
	require.NoError(b, err)

	msg := []byte("zkatsnark-binding-benchmark-action-hash")
	rcvsIn := [][]byte{rcvIn1, rcvIn2}
	rcvsOut := [][]byte{rcvOut1, rcvOut2}
	ins := []edwards.Coords{cvIn1, cvIn2}
	outs := []edwards.Coords{cvOut1, cvOut2}

	b.Run("ValueCommit", func(b *testing.B) {
		var sink edwards.Coords
		for b.Loop() {
			sink, err = suite.ValueCommit(100, rcvIn1)
			require.NoError(b, err)
		}
		_ = sink
	})

	b.Run("BindingKey_2in2out", func(b *testing.B) {
		var sink edwards.Coords
		for b.Loop() {
			sink, err = suite.BindingKey(ins, outs, 0)
			require.NoError(b, err)
		}
		_ = sink
	})

	b.Run("SignBinding_2in2out", func(b *testing.B) {
		var sink []byte
		for b.Loop() {
			sink, err = suite.SignBinding(msg, rcvsIn, rcvsOut)
			require.NoError(b, err)
		}
		_ = sink
	})

	bvk, err := suite.BindingKey(ins, outs, 0)
	require.NoError(b, err)
	sig, err := suite.SignBinding(msg, rcvsIn, rcvsOut)
	require.NoError(b, err)

	b.Run("VerifyBinding_2in2out", func(b *testing.B) {
		for b.Loop() {
			require.NoError(b, suite.VerifyBinding(bvk, msg, sig))
		}
	})
}

func BenchmarkEdwards(b *testing.B) {
	for _, curveID := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		b.Run(curveID.String(), func(b *testing.B) {
			benchmarkSuiteOps(b, curveID)
		})
	}
}

func BenchmarkValueCommitSum(b *testing.B) {
	c := edwards.Jubjub()
	s, err := c.RandomScalar()
	require.NoError(b, err)
	pt, err := c.ValueCommit(42, s)
	require.NoError(b, err)

	for _, count := range []int{2, 4, 8} {
		pts := make([]edwards.Coords, 0, count)
		suite, err := edwards.ForCurve(ecc.BLS12_381)
		require.NoError(b, err)
		rawPt, err := suite.ValueCommit(42, s.Marshal())
		require.NoError(b, err)
		for range count {
			pts = append(pts, rawPt)
		}
		_ = pt

		b.Run(fmt.Sprintf("points=%d", count), func(b *testing.B) {
			for b.Loop() {
				_, err := suite.BindingKey(pts, nil, 0)
				require.NoError(b, err)
			}
		})
	}
}

func BenchmarkSchnorr(b *testing.B) {
	msg := []byte("zkatsnark-schnorr-benchmark-msg")

	b.Run("Jubjub", func(b *testing.B) {
		c := edwards.Jubjub()
		sk, err := c.RandomScalar()
		require.NoError(b, err)
		pk := c.DerivePublicKey(sk, c.G)
		sig, err := c.Sign(sk, msg, c.G)
		require.NoError(b, err)

		b.Run("Sign", func(b *testing.B) {
			for b.Loop() {
				_, err := c.Sign(sk, msg, c.G)
				require.NoError(b, err)
			}
		})
		b.Run("Verify", func(b *testing.B) {
			for b.Loop() {
				require.NoError(b, c.Verify(pk, msg, sig, c.G))
			}
		})
	})

	b.Run("BabyJubjub", func(b *testing.B) {
		c := edwards.BabyJubjub()
		sk, err := c.RandomScalar()
		require.NoError(b, err)
		pk := c.DerivePublicKey(sk, c.G)
		sig, err := c.Sign(sk, msg, c.G)
		require.NoError(b, err)

		b.Run("Sign", func(b *testing.B) {
			for b.Loop() {
				_, err := c.Sign(sk, msg, c.G)
				require.NoError(b, err)
			}
		})
		b.Run("Verify", func(b *testing.B) {
			for b.Loop() {
				require.NoError(b, c.Verify(pk, msg, sig, c.G))
			}
		})
	})
}
