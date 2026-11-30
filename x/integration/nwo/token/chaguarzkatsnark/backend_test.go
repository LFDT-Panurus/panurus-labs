/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package chaguarzkatsnark

import (
	"testing"
	"time"

	"github.com/LFDT-Panurus/panurus/integration/nwo/token/chaguar"
	tokentopology "github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingProvider struct{ lookups int }

//nolint:ireturn // the return type is fixed by the ClientProvider interface
func (p *countingProvider) Client(string) api.RemoteViewClient {
	p.lookups++

	return nil
}

func newTMS(transient bool) *tokentopology.TMS {
	return &tokentopology.TMS{Network: "n", Channel: "c", Namespace: "ns", Driver: "zkatsnark", Transient: transient}
}

func newBackend() *Backend {
	return NewBackend(&chaguar.Backend{ClientProvider: &countingProvider{}, InstallDelay: time.Millisecond})
}

func TestInstallPublicParamsSkipsTransientTMS(t *testing.T) {
	b := newBackend()
	tms := newTMS(true)

	require.NoError(t, b.InstallPublicParams(tms, []byte("pp")))
	assert.False(t, b.HasPublicParamsInstall(tms))
}

func TestInstallPublicParamsRecordsNonTransientTMS(t *testing.T) {
	b := newBackend()
	tms := newTMS(false)

	require.NoError(t, b.InstallPublicParams(tms, []byte("pp")))
	assert.True(t, b.HasPublicParamsInstall(tms))
}

func TestPrepareNamespaceSkipsTransientTMS(t *testing.T) {
	// a transient TMS has no orgs and no backend topology: the delegate would fail on it
	require.NotPanics(t, func() { newBackend().PrepareNamespace(newTMS(true)) })
}
