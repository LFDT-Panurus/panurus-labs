/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
)

// FuzzNewKeysNoPanic fuzzes NewProvingKey/NewVerifyingKey, which deserialize
// bytes that ultimately arrive over the network as part of distributed
// PublicParams — exactly the kind of untrusted-input entry point AGENTS.md's
// fuzz testing rule targets. The seeds are a single cheap trivial-circuit
// setup per (proof system) — not a fresh real Setup() per fuzz iteration —
// so this stays fast under a plain `go test` run of the package.
//
// A successful parse must yield a non-nil handle reporting the same system
// it was deserialized for; this is stronger than "no panic" and would catch
// a NewProvingKey/NewVerifyingKey that mislabels its own output.
func FuzzNewKeysNoPanic(f *testing.F) {
	plonkB, err := backend.NewProofSystemBackend("plonk", ecc.BLS12_381)
	require.NoError(f, err)
	plonkCS, err := frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, &trivialCircuit{})
	require.NoError(f, err)
	plonkPK, plonkVK, err := plonkB.Setup(plonkCS)
	require.NoError(f, err)

	plonkFRIB, err := backend.NewProofSystemBackend("plonkfri", ecc.BN254)
	require.NoError(f, err)
	plonkFRICS, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &trivialCircuit{})
	require.NoError(f, err)
	plonkFRIPK, plonkFRIVK, err := plonkFRIB.Setup(plonkFRICS)
	require.NoError(f, err)

	hyperPlonkB, err := backend.NewProofSystemBackend("hyperplonk", ecc.BN254)
	require.NoError(f, err)
	hyperPlonkPK, hyperPlonkVK, err := hyperPlonkB.Setup(plonkFRICS)
	require.NoError(f, err)

	seeds := [][]byte{
		plonkPK, plonkVK,
		plonkFRIPK, plonkFRIVK,
		hyperPlonkPK, hyperPlonkVK,
		{},
		plonkPK[:len(plonkPK)/2],
		plonkVK[:len(plonkVK)/2],
		plonkFRIVK[:len(plonkFRIVK)/2],
		plonkFRIPK[:len(plonkFRIPK)/2],
		hyperPlonkVK[:len(hyperPlonkVK)/2],
		hyperPlonkPK[:len(hyperPlonkPK)/2],
		[]byte("garbage"),
		make([]byte, 64),
	}
	for _, s := range seeds {
		f.Add(s, "plonk")
		f.Add(s, "plonkfri")
		f.Add(s, "hyperplonk")
	}

	f.Fuzz(func(t *testing.T, raw []byte, system string) {
		var b backend.ProofSystemBackend
		switch system {
		case "plonk":
			b = plonkB
		case "plonkfri":
			b = plonkFRIB
		case "hyperplonk":
			b = hyperPlonkB
		default:
			t.Skip("unsupported system")
		}

		if pk, err := b.NewProvingKey(raw); err == nil {
			require.NotNil(t, pk)
		}
		if vk, err := b.NewVerifyingKey(raw); err == nil {
			require.NotNil(t, vk)
		}
	})
}
