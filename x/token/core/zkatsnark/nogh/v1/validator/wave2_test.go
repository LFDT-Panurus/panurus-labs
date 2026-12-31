/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	token2 "github.com/LFDT-Panurus/panurus/token/token"
)

func TestValidator_SigCircuitBreaker_TripAndRecover(t *testing.T) {
	v := &Validator{}
	require.False(t, v.SigBreakerOpen())

	// A single invalid signature trips the circuit breaker (> 1.00% EWMA).
	v.recordSigResult(false)
	require.True(t, v.SigBreakerOpen())

	// Sustained valid signatures monotonically decay EWMA below 0.50% without
	// integer-truncation stall and close the breaker.
	for range 64 {
		v.recordSigResult(true)
	}
	require.False(t, v.SigBreakerOpen(), "circuit breaker must recover after sustained valid signatures")
	require.Less(t, v.sigBreakerState.Load()>>1, uint64(sigBreakerRecovery))
}

type countingSigProvider struct {
	calls atomic.Int64
}

func (p *countingSigProvider) HasBeenSignedBy(_ context.Context, _ driver.Identity, _ driver.Verifier) ([]byte, error) {
	p.calls.Add(1)

	return []byte("sig"), nil
}

func (p *countingSigProvider) Signatures() [][]byte { return nil }

type mockLedgerMap struct {
	states map[token2.ID][]byte
}

func (l *mockLedgerMap) GetState(id token2.ID) ([]byte, error) {
	raw, ok := l.states[id]
	if !ok {
		return nil, errors.Errorf("missing token %s", id)
	}

	return raw, nil
}

type mockOwnerDeserializer struct {
	driver.Deserializer
}

func (d *mockOwnerDeserializer) GetOwnerVerifier(_ context.Context, _ driver.Identity) (driver.Verifier, error) {
	return nil, nil
}

func TestTransferSignatureValidate_CostOrderedEarlyReject(t *testing.T) {
	// 2-input transfer where input 0 exists on ledger with matching commitment,
	// but input 1 is missing from ledger. Cost-ordered early-reject MUST fail
	// in Phase 1 before calling HasBeenSignedBy on input 0.
	out0 := &snarktoken.OutputDescription{
		CommitmentOut: []byte("comm-0"),
		Recipient:     driver.Identity("owner-0"),
	}
	raw0, err := out0.Serialize()
	require.NoError(t, err)

	id0 := token2.ID{TxId: "tx0", Index: 0}
	id1 := token2.ID{TxId: "tx1", Index: 1}

	action := &snarktoken.TransferAction{
		InputIDs: []*token2.ID{&id0, &id1},
		Inputs: []snarktoken.SpendDescription{
			{CommitmentIn: []byte("comm-0")},
			{CommitmentIn: []byte("comm-1")},
		},
	}

	sigProv := &countingSigProvider{}
	ctx := &Context{
		TransferAction:    action,
		Ledger:            &mockLedgerMap{states: map[token2.ID][]byte{id0: raw0}},
		Deserializer:      &mockOwnerDeserializer{},
		SignatureProvider: sigProv,
	}

	err = TransferSignatureValidate(context.Background(), ctx)
	require.Error(t, err)
	require.Zero(t, sigProv.calls.Load(), "HasBeenSignedBy must not be called when a later input fails Phase 1 ledger check")
}

type countingLedger struct {
	calls atomic.Int64
}

func (l *countingLedger) GetState(_ token2.ID) ([]byte, error) {
	l.calls.Add(1)

	return nil, errors.New("unexpected GetState")
}

func TestTransferSigAndZKValidate_Phase0ShapeEarlyRejectBeforeLedger(t *testing.T) {
	v := &Validator{}
	ledger := &countingLedger{}
	sigProv := &countingSigProvider{}
	// Malformed action with zero outputs must fail Phase 0 shape check before
	// touching Ledger.GetState or SignatureProvider.HasBeenSignedBy.
	id0 := token2.ID{TxId: "tx0", Index: 0}
	ctx := &Context{
		TransferAction: &snarktoken.TransferAction{
			InputIDs: []*token2.ID{&id0},
			Inputs:   []snarktoken.SpendDescription{{CommitmentIn: []byte("comm-0")}},
		},
		Ledger:            ledger,
		Deserializer:      &mockOwnerDeserializer{},
		SignatureProvider: sigProv,
	}
	// Use a non-nil pp with CommitmentScheme so Phase 0 shape validation runs.
	v.pp = pp.DefaultPublicParams()
	err := v.TransferSigAndZKValidate(context.Background(), ctx)
	require.Error(t, err)
	require.Zero(t, ledger.calls.Load(), "Phase 0 shape early-reject must not call Ledger.GetState")
	require.Zero(t, sigProv.calls.Load(), "Phase 0 shape early-reject must not call HasBeenSignedBy")
}

func TestTryClaimVerifyWorker_MonotonicCutoff(t *testing.T) {
	limit := runtime.GOMAXPROCS(0)
	if limit < 2 {
		t.Skip("requires GOMAXPROCS >= 2")
	}
	maxOverlap := max(1, limit/4)

	// Up to maxOverlap active verifiers may claim a Sig || ZK worker.
	for range maxOverlap {
		backend.EnterVerifySlot()
	}
	defer func() {
		for range maxOverlap {
			backend.LeaveVerifySlot()
		}
	}()
	// All maxOverlap active verifiers must simultaneously claim a Sig || ZK worker.
	for i := range maxOverlap {
		require.True(t, backend.TryClaimVerifyWorker(), "should claim worker %d/%d at active == max(1, GOMAXPROCS/4)", i+1, maxOverlap)
	}
	for range maxOverlap {
		backend.ReleaseVerifyWorker()
	}

	// Exceeding maxOverlap must refuse overlap to guarantee monotonic W-scaling.
	backend.EnterVerifySlot()
	defer backend.LeaveVerifySlot()
	require.False(t, backend.TryClaimVerifyWorker(), "must refuse overlap when active > max(1, GOMAXPROCS/4)")
}
