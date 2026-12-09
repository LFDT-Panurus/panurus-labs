/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1_test

import (
	"context"
	"testing"

	math "github.com/IBM/mathlib"
	cfab "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/actions"
	cid "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/identity"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/token"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/stretchr/testify/require"
)

const testPrecision = 32

// party is an owner with an eid-commitment identity.
type party struct {
	eid   string
	owner []byte
	ai    []byte
}

type fakePPM struct {
	common.PublicParametersManager[*setup.PublicParams]
	pp *setup.PublicParams
}

func (f *fakePPM) PublicParams() *setup.PublicParams { return f.pp }

// fakeDes is a driver.Deserializer backed by the real committed-EID deserializer.
type fakeDes struct {
	driver.Deserializer
	real *cid.Deserializer
	ais  map[string][]byte
}

func (f *fakeDes) GetAuditInfo(_ context.Context, id driver.Identity, _ driver.AuditInfoProvider) ([]byte, error) {
	ai, ok := f.ais[string(id)]
	if !ok {
		return nil, errors.New("unknown identity")
	}

	return ai, nil
}

func (f *fakeDes) Recipients(id driver.Identity) ([]driver.Identity, error) {
	return []driver.Identity{id}, nil
}

func (f *fakeDes) MatchIdentity(ctx context.Context, id driver.Identity, ai []byte) error {
	return f.real.MatchIdentity(ctx, id, ai)
}

type fixture struct {
	t      *testing.T
	pp     *setup.PublicParams
	ppm    *fakePPM
	root   *crypto.TestCertificate
	des    *fakeDes
	issuer driver.Identity
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pp, err := setup.Setup(testPrecision)
	require.NoError(t, err)
	root := crypto.NewTestCertificate(t, crypto.NewTestCATemplate("root"), nil)
	cas, err := crypto.NewOwnerCAs([][]byte{root.PEM}, nil)
	require.NoError(t, err)
	real, err := cid.NewDeserializer(pp.Curve(), pp.EIDGenerators(), cas)
	require.NoError(t, err)
	f := &fixture{
		t: t, pp: pp, ppm: &fakePPM{pp: pp}, root: root,
		des:    &fakeDes{real: real, ais: map[string][]byte{}},
		issuer: []byte("issuer"),
	}
	f.des.ais[string(f.issuer)] = []byte("issuer-ai")

	return f
}

func (f *fixture) rand() *math.Zr {
	rng, err := f.pp.Curve().Rand()
	require.NoError(f.t, err)

	return f.pp.Curve().NewRandomZr(rng)
}

// partyFor builds a party whose certificate is signed by ca (the fixture root if nil) and
// whose audit info carries eid, with cert eid certEID.
func (f *fixture) newParty(eid string) *party {
	return f.partyWith(eid, eid, f.root)
}

func (f *fixture) partyWith(eid, certEID string, ca *crypto.TestCertificate) *party {
	f.t.Helper()
	r := f.rand()
	e, err := cid.Commit(f.pp.Curve(), f.pp.EIDGenerators(), eid, r)
	require.NoError(f.t, err)
	owner, err := identity.WrapWithType(cid.IdentityType, e.Bytes())
	require.NoError(f.t, err)
	cert := crypto.NewTestCertificate(f.t, crypto.NewTestLeafTemplate(certEID), ca)
	ai, err := (&cid.AuditInfo{EID: eid, R: r.Bytes(), Cert: cert.PEM}).Bytes()
	require.NoError(f.t, err)
	f.des.ais[string(owner)] = ai

	return &party{eid: eid, owner: owner, ai: ai}
}

func (f *fixture) issueService() *cfab.IssueService {
	return cfab.NewIssueService(f.ppm, nil, f.des)
}

func (f *fixture) issue(typ token.Type, values []uint64, owners ...[]byte) (*actions.IssueAction, *driver.IssueMetadata) {
	f.t.Helper()
	a, md, err := f.issueService().Issue(f.t.Context(), f.issuer, typ, values, owners, nil)
	require.NoError(f.t, err)

	return a.(*actions.IssueAction), md
}

type fakeLoader struct {
	toks map[string]cfab.LoadedToken
}

func (l *fakeLoader) LoadTokens(_ context.Context, ids []*token.ID) ([]cfab.LoadedToken, error) {
	res := make([]cfab.LoadedToken, 0, len(ids))
	for _, id := range ids {
		t, ok := l.toks[id.String()]
		if !ok {
			return nil, errors.Errorf("token [%s] not found", id)
		}
		res = append(res, t)
	}

	return res, nil
}

// vault issues tokens to owners and returns the loader, their IDs and clear tokens.
func (f *fixture) vault(typ token.Type, values []uint64, owners ...[]byte) (*fakeLoader, []*token.ID, []*actions.Output) {
	f.t.Helper()
	a, md := f.issue(typ, values, owners...)
	l := &fakeLoader{toks: map[string]cfab.LoadedToken{}}
	ids := make([]*token.ID, len(a.Outputs))
	for i, out := range a.Outputs {
		raw, err := out.Serialize()
		require.NoError(f.t, err)
		ids[i] = &token.ID{TxId: "tx", Index: uint64(i)}
		l.toks[ids[i].String()] = cfab.LoadedToken{Token: raw, Metadata: md.Outputs[i].OutputMetadata}
	}

	return l, ids, a.Outputs
}

func (f *fixture) transferService(l cfab.TokenLoader) *cfab.TransferService {
	return cfab.NewTransferService(logging.MustGetLogger("test"), f.ppm, nil, l, f.des)
}

func (f *fixture) transfer(l cfab.TokenLoader, ids []*token.ID, outs []*token.Token) (*actions.TransferAction, *driver.TransferMetadata, error) {
	a, md, err := f.transferService(l).Transfer(f.t.Context(), "anchor", nil, ids, outs, nil)
	if err != nil {
		return nil, nil, err
	}

	return a.(*actions.TransferAction), md, nil
}

func clearToken(owner []byte, typ token.Type, v uint64) *token.Token {
	q, err := token.UInt64ToQuantity(v, testPrecision)
	if err != nil {
		panic(err)
	}

	return &token.Token{Owner: owner, Type: typ, Quantity: q.Hex()}
}

// recommit replaces out with a fresh commitment to (typ, v).
func (f *fixture) recommit(out *actions.Output, typ token.Type, v uint64) *actions.Output {
	f.t.Helper()
	op := &ctoken.Opening{Type: typ, Value: v, BF: f.rand()}
	c, err := ctoken.Commit(op, f.pp.TokenGenerators(), f.pp.Curve())
	require.NoError(f.t, err)

	return &actions.Output{Owner: out.Owner, Data: c.Bytes(), Op: op}
}

func opBytes(t *testing.T, op *ctoken.Opening) []byte {
	t.Helper()
	raw, err := op.Serialize()
	require.NoError(t, err)

	return raw
}

func tokenType(s string) token.Type { return token.Type(s) }
