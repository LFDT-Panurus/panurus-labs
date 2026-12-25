/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/transcript"
)

func TestRound0PoWGrindingPQBudgeted(t *testing.T) {
	base, err := NewParamsWithOptions(12, 3, 4, 128, UniqueDecoding, 0, 0)
	require.NoError(t, err)
	powP, err := NewParamsWithOptions(12, 3, 4, 128, UniqueDecoding, 0, 16)
	require.NoError(t, err)

	// PQ-budgeted 16-bit PoW gives 8 bits of query soundness -> ~6.25% fewer Round-0 queries.
	require.Less(t, powP.Rounds[0].Queries, base.Rounds[0].Queries)
	require.Equal(t, 16, powP.Rounds[0].PoWBits)
	for i := 1; i < len(powP.Rounds); i++ {
		require.Equal(t, 0, powP.Rounds[i].PoWBits)
		require.Equal(t, base.Rounds[i].Queries, powP.Rounds[i].Queries)
	}
	require.NoError(t, powP.Check())

	// Prove and verify with Round-0 PoW enabled.
	tbl := make(polynomial.MultiLin, 1<<powP.NumVars)
	for i := range tbl {
		tbl[i].SetUint64(uint64(i*7 + 1))
	}
	c, err := Commit(powP, tbl)
	require.NoError(t, err)
	defer c.Release()

	pt := make([]fr.Element, powP.NumVars)
	for i := range pt {
		pt[i].SetUint64(uint64(i + 3))
	}
	forms := []Form{At(pt)}
	vals := Evaluations([]*Committed{c}, forms)

	var pTr transcript.Transcript
	pTr.Reset("whir/pow/test")
	proof, err := OpenBatch(&pTr, powP, []*Committed{c}, forms, vals)
	require.NoError(t, err)
	defer proof.Release()

	var vTr transcript.Transcript
	vTr.Reset("whir/pow/test")
	require.NoError(t, VerifyBatch(&vTr, powP, []Digest{c.Root}, []int{1}, []bool{false}, forms, vals, proof))

	// Tampered nonce must be rejected with ErrPoW.
	bad := *proof
	bad.Round0PoWNonce ^= 1
	var badTr transcript.Transcript
	badTr.Reset("whir/pow/test")
	err = VerifyBatch(&badTr, powP, []Digest{c.Root}, []int{1}, []bool{false}, forms, vals, &bad)
	require.ErrorIs(t, err, ErrPoW)
}
