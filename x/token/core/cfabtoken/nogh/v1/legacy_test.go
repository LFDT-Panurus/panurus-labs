/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1_test

import (
	"context"
	"slices"
	"testing"

	bccsp "github.com/IBM/idemix/bccsp/types"
	mathlib "github.com/IBM/mathlib"
	cfab "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/actions"
	cdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	ctoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	fabtokenv1 "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1"
	fabactions "github.com/LFDT-Panurus/panurus/token/core/fabtoken/v1/actions"
	dlogsetup "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/setup"
	dlogtoken "github.com/LFDT-Panurus/panurus/token/core/zkatdlog/nogh/v1/token"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1/request"
	"github.com/LFDT-Panurus/panurus/token/services/identity"
	idemixcrypto "github.com/LFDT-Panurus/panurus/token/services/identity/idemix/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto/x509test"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

type x509Party struct {
	eid    string
	owner  driver.Identity
	ai     []byte
	signer driver.Signer
}

func newX509Party(t *testing.T, eid string, ca *x509test.TestCertificate) *x509Party {
	t.Helper()
	cert := x509test.NewTestCertificate(t, x509test.NewTestLeafTemplate(eid), ca)
	owner, err := identity.WrapWithType(x509.IdentityType, cert.PEM)
	require.NoError(t, err)
	rh, err := crypto.GetRevocationHandle(cert.PEM)
	require.NoError(t, err)
	ai, err := (&x509.AuditInfo{EID: eid, RH: rh}).Bytes()
	require.NoError(t, err)

	return &x509Party{
		eid:    eid,
		owner:  owner,
		ai:     ai,
		signer: crypto.NewEcdsaSigner(cert.Key),
	}
}

type mapSignerProvider map[string]driver.Signer

func (m mapSignerProvider) GetSigner(_ context.Context, id driver.Identity) (driver.Signer, error) {
	s, ok := m[string(id)]
	if !ok {
		return nil, errors.Errorf("no signer for [%s]", id.UniqueID())
	}

	return s, nil
}

type fakeAuditQE struct {
	driver.QueryEngine
	tokens map[string]*token.Token
}

func (q *fakeAuditQE) ListAuditTokens(_ context.Context, ids ...*token.ID) ([]*token.Token, error) {
	res := make([]*token.Token, len(ids))
	for i, id := range ids {
		tok, ok := q.tokens[id.String()]
		if !ok {
			return nil, errors.Errorf("audit token [%s] not found", id)
		}
		res[i] = tok
	}

	return res, nil
}

type fakeIssuerWallet struct {
	driver.IssuerWallet
	id driver.Identity
}

func (w *fakeIssuerWallet) GetIssuerIdentity(_ token.Type) (driver.Identity, error) {
	return w.id, nil
}

func makeFabtokenOutputAndMeta(t *testing.T, owner driver.Identity, typ token.Type, qty string, issuer driver.Identity) ([]byte, []byte) {
	t.Helper()
	out := &fabactions.Output{Owner: owner, Type: typ, Quantity: qty}
	rawTok, err := out.Serialize()
	require.NoError(t, err)
	md := &fabactions.OutputMetadata{Issuer: issuer}
	rawMeta, err := md.Serialize()
	require.NoError(t, err)

	return rawTok, rawMeta
}

func newTestIdemixIPK(t *testing.T, curve mathlib.CurveID) []byte {
	t.Helper()
	csp, err := idemixcrypto.NewBCCSPWithDummyKeyStore(curve)
	require.NoError(t, err)
	k, err := csp.KeyGen(&bccsp.IdemixIssuerKeyGenOpts{
		Temporary:      true,
		AttributeNames: []string{"OU", "Role", "EnrollmentID", "RevocationHandle"},
	})
	require.NoError(t, err)
	pk, err := k.PublicKey()
	require.NoError(t, err)
	raw, err := pk.Bytes()
	require.NoError(t, err)

	return raw
}

func makeDLogOutputAndMeta(t *testing.T, dlogPP *dlogsetup.PublicParams, owner driver.Identity, typ token.Type, val uint64, issuer driver.Identity) ([]byte, []byte) {
	t.Helper()
	curve := mathlib.Curves[dlogPP.Curve]
	toks, metas, err := dlogtoken.GetTokensWithWitness([]uint64{val}, typ, dlogPP.PedersenGenerators, curve, dlogPP.HashID)
	require.NoError(t, err)
	metas[0].Issuer = issuer
	dt := &dlogtoken.Token{Owner: owner, Data: toks[0]}
	rawTok, err := dt.Serialize()
	require.NoError(t, err)
	rawMeta, err := metas[0].Serialize()
	require.NoError(t, err)

	return rawTok, rawMeta
}

// realDesFixture wraps a real cdriver.Deserializer with an in-memory audit info map.
type realDesFixture struct {
	*cdriver.Deserializer
	ais map[string][]byte
}

func (d *realDesFixture) GetAuditInfo(_ context.Context, id driver.Identity, _ driver.AuditInfoProvider) ([]byte, error) {
	ai, ok := d.ais[string(id)]
	if !ok {
		return nil, errors.Errorf("no audit info for [%s]", id.UniqueID())
	}

	return ai, nil
}

func TestTokensServiceLegacyFormatsAndDeobfuscate(t *testing.T) {
	root := x509test.NewTestCertificate(t, x509test.NewTestCATemplate("root"), nil)
	cas, err := crypto.NewOwnerCAs([][]byte{root.PEM}, nil, nil)
	require.NoError(t, err)

	dlogPP64, err := dlogsetup.Setup(64, newTestIdemixIPK(t, mathlib.BN254), mathlib.BN254)
	require.NoError(t, err)
	dlogRaw, err := dlogPP64.Serialize()
	require.NoError(t, err)

	pp, err := setup.Setup(32)
	require.NoError(t, err)
	require.NoError(t, cdriver.SetOwnerCAs(pp, [][]byte{root.PEM}, nil))
	pp.LegacyDLogPublicParams = dlogRaw

	des, err := cdriver.NewDeserializer(pp, cas)
	require.NoError(t, err)

	ts, err := cfab.NewTokensService(pp, des)
	require.NoError(t, err)

	legacy, err := pp.LegacyDLog()
	require.NoError(t, err)
	resolver, err := ctoken.NewLegacyDLogResolver(legacy)
	require.NoError(t, err)

	us, err := cfab.NewTokensUpgradeService(logging.MustGetLogger("test"), des, nil, ts.SupportedTokenFormats(), resolver)
	require.NoError(t, err)

	// Disjointness: every fabtoken precision {16, 32, 64} is in either SupportedTokenFormats or UpgradeSupportedTokenFormatList.
	supported := ts.SupportedTokenFormats()
	for _, p := range ctoken.FabtokenPrecisions {
		f, err := fabtokenv1.SupportedTokenFormat(p)
		require.NoError(t, err)
		inPlace := slices.Contains(supported, f)
		upgradeable := slices.Contains(us.UpgradeSupportedTokenFormatList, f)
		assert.NotEqual(t, inPlace, upgradeable, "fabtoken precision %d must be in exactly one list", p)
		assert.Equal(t, p <= 32, inPlace, "fabtoken precision %d in-place expectation", p)
	}

	// Disjointness for comm formats: 16 and 32 are in-place; 64 is upgrade-only.
	for _, p := range dlogsetup.SupportedPrecisions {
		f, err := dlogtoken.SupportedTokenFormat(legacy.PP, p)
		require.NoError(t, err)
		assert.Equal(t, p <= 32, slices.Contains(supported, f), "comm precision %d in-place expectation", p)
	}

	// Deobfuscate and Recipients for fabtoken and comm
	aliceX509 := newX509Party(t, "alice", root)
	issuerX509 := newX509Party(t, "issuer", root)

	fabTok, fabMeta := makeFabtokenOutputAndMeta(t, aliceX509.owner, "USD", "0x10", issuerX509.owner)
	clearFab, gotIssuer, gotRecs, _, err := ts.Deobfuscate(t.Context(), fabTok, fabMeta)
	require.NoError(t, err)
	assert.Equal(t, token.Type("USD"), clearFab.Type)
	assert.Equal(t, "0x10", clearFab.Quantity)
	assert.Equal(t, []byte(aliceX509.owner), clearFab.Owner)
	assert.Equal(t, issuerX509.owner, gotIssuer)
	assert.Equal(t, []driver.Identity{aliceX509.owner}, gotRecs)

	recs, err := ts.Recipients(fabTok)
	require.NoError(t, err)
	assert.Equal(t, []driver.Identity{aliceX509.owner}, recs)

	commTok, commMeta := makeDLogOutputAndMeta(t, dlogPP64, aliceX509.owner, "EUR", 99, issuerX509.owner)
	clearComm, gotIssuer, gotRecs, gotFmt, err := ts.Deobfuscate(t.Context(), commTok, commMeta)
	require.NoError(t, err)
	assert.Equal(t, token.Type("EUR"), clearComm.Type)
	assert.Equal(t, []byte(aliceX509.owner), clearComm.Owner)
	assert.Equal(t, issuerX509.owner, gotIssuer)
	assert.Equal(t, []driver.Identity{aliceX509.owner}, gotRecs)
	wantFmt, err := dlogtoken.SupportedTokenFormat(dlogPP64, 64)
	require.NoError(t, err)
	assert.Equal(t, wantFmt, gotFmt)

	recs, err = ts.Recipients(commTok)
	require.NoError(t, err)
	assert.Equal(t, []driver.Identity{aliceX509.owner}, recs)

	// Without LegacyDLogPublicParams, comm Deobfuscate and Recipients fail closed.
	ppNoDLog, err := setup.Setup(32)
	require.NoError(t, err)
	tsNoDLog, err := cfab.NewTokensService(ppNoDLog, des)
	require.NoError(t, err)
	_, _, _, _, err = tsNoDLog.Deobfuscate(t.Context(), commTok, commMeta)
	require.Error(t, err)
	_, err = tsNoDLog.Recipients(commTok)
	require.Error(t, err)
}

func TestInPlaceTransferWithLegacyFabtokenAndCommInputs(t *testing.T) {
	for _, curve := range []mathlib.CurveID{mathlib.BN254, mathlib.BLS12_381_BBS_GURVY} {
		t.Run(mathlib.CurveIDToString(curve), func(t *testing.T) {
			f := newFixture(t)
			require.NoError(t, cdriver.SetOwnerCAs(f.pp, [][]byte{f.root.PEM}, nil))

			dlogPP, err := dlogsetup.Setup(32, newTestIdemixIPK(t, curve), curve)
			require.NoError(t, err)
			dlogRaw, err := dlogPP.Serialize()
			require.NoError(t, err)
			f.pp.LegacyDLogPublicParams = dlogRaw

			issuerX509 := newX509Party(t, "issuer", f.root)
			f.pp.AddIssuer(issuerX509.owner)
			f.issuer = issuerX509.owner

			cas, err := crypto.NewOwnerCAs([][]byte{f.root.PEM}, nil, nil)
			require.NoError(t, err)
			realDes, err := cdriver.NewDeserializer(f.pp, cas)
			require.NoError(t, err)
			des := &realDesFixture{Deserializer: realDes, ais: map[string][]byte{}}
			des.ais[string(issuerX509.owner)] = issuerX509.ai

			// Parties: alice (x509 legacy owner) and bob (committed-EID cfabtoken owner).
			aliceLegacy := newX509Party(t, "alice", f.root)
			des.ais[string(aliceLegacy.owner)] = aliceLegacy.ai
			bob := f.newParty("bob")
			des.ais[string(bob.owner)] = bob.ai

			// Build 3 inputs: 1 native hashcomm (10), 1 fabtoken (20), 1 comm (30) -> total 60.
			f.des.ais[string(issuerX509.owner)] = issuerX509.ai
			f.des.ais[string(bob.owner)] = bob.ai
			issueSvc := cfab.NewIssueService(f.ppm, nil, des)
			ia, imd, err := issueSvc.Issue(t.Context(), issuerX509.owner, "USD", []uint64{10}, [][]byte{bob.owner}, nil)
			require.NoError(t, err)
			nativeRaw, err := ia.(*actions.IssueAction).Outputs[0].Serialize()
			require.NoError(t, err)
			nativeMeta := imd.Outputs[0].OutputMetadata

			fabRaw, fabMeta := makeFabtokenOutputAndMeta(t, aliceLegacy.owner, "USD", "0x14", issuerX509.owner) // 20
			commRaw, commMeta := makeDLogOutputAndMeta(t, dlogPP, aliceLegacy.owner, "USD", 30, issuerX509.owner)

			idNative := &token.ID{TxId: "tx-native", Index: 0}
			idFab := &token.ID{TxId: "tx-fab", Index: 0}
			idComm := &token.ID{TxId: "tx-comm", Index: 0}

			loader := &fakeLoader{toks: map[string]cfab.LoadedToken{
				idNative.String(): {Token: nativeRaw, Metadata: nativeMeta},
				idFab.String():    {Token: fabRaw, Metadata: fabMeta},
				idComm.String():   {Token: commRaw, Metadata: commMeta},
			}}

			// Spend all three in one mixed transfer -> 60 to bob!
			trSvc := cfab.NewTransferService(logging.MustGetLogger("test"), f.ppm, nil, loader, des)
			trAction, trMeta, err := trSvc.Transfer(
				t.Context(),
				"anchor-mixed",
				nil,
				[]*token.ID{idNative, idFab, idComm},
				[]*token.Token{{Owner: bob.owner, Type: "USD", Quantity: "0x3c"}},
				nil,
			)
			require.NoError(t, err)

			// VerifyTransfer
			require.NoError(t, trSvc.VerifyTransfer(t.Context(), trAction, trMeta.Outputs))

			// Verify GetSerializedInputs returns verbatim legacy ledger bytes!
			serIns, err := trAction.GetSerializedInputs()
			require.NoError(t, err)
			assert.Equal(t, nativeRaw, serIns[0])
			assert.Equal(t, fabRaw, serIns[1])
			assert.Equal(t, commRaw, serIns[2])

			// Round-trip action bytes
			trRaw, err := trAction.Serialize()
			require.NoError(t, err)

			// Build TokenRequest + signatures (bob signs native input, aliceLegacy signs fab + comm inputs)
			// Note: bob's party in fixture doesn't hold a signer, so test fab+comm transfer with full validator below.
			// First verify fab+comm transfer with full validator & auditor!
			trActionLegacy, trMetaLegacy, err := trSvc.Transfer(
				t.Context(),
				"anchor-legacy",
				nil,
				[]*token.ID{idFab, idComm},
				[]*token.Token{{Owner: bob.owner, Type: "USD", Quantity: "0x32"}}, // 20 + 30 = 50
				nil,
			)
			require.NoError(t, err)
			require.NoError(t, trSvc.VerifyTransfer(t.Context(), trActionLegacy, trMetaLegacy.Outputs))

			trLegacyRaw, err := trActionLegacy.Serialize()
			require.NoError(t, err)
			req := &driver.TokenRequest{
				Actions: []*driver.TypedAction{{Type: request.ActionType_ACTION_TYPE_TRANSFER, Raw: trLegacyRaw}},
			}
			msg, err := req.MarshalToMessageToSign([]byte("anchor-legacy"))
			require.NoError(t, err)
			sigFab, err := aliceLegacy.signer.Sign(msg)
			require.NoError(t, err)
			sigComm, err := aliceLegacy.signer.Sign(msg)
			require.NoError(t, err)
			req.Signatures = []*driver.RequestSignature{
				{Action: &driver.ActionSignature{ActionID: 0, Signature: sigFab}},
				{Action: &driver.ActionSignature{ActionID: 0, Signature: sigComm}},
			}
			reqRaw, err := req.Bytes()
			require.NoError(t, err)

			// Validator check
			val, err := cdriver.NewValidator(logging.MustGetLogger("test"), f.pp, utils.DefaultResourceLimits())
			require.NoError(t, err)
			_, _, err = val.VerifyTokenRequestFromRaw(t.Context(), nil, "anchor-legacy", reqRaw)
			require.NoError(t, err)

			// Auditor check
			auditQE := &fakeAuditQE{tokens: map[string]*token.Token{
				idFab.String():  {Owner: aliceLegacy.owner, Type: "USD", Quantity: "0x14"},
				idComm.String(): {Owner: aliceLegacy.owner, Type: "USD", Quantity: "0x1e"},
			}}
			auditor := cfab.NewAuditorService(logging.MustGetLogger("test"), f.ppm, des, auditQE, noop.NewTracerProvider(), common.AuditRetryConfig{NumRetries: 1}, utils.DefaultResourceLimits())
			reqMeta := &driver.TokenRequestMetadata{
				Actions: []*driver.ActionMetadataEntry{{TransferMetadata: trMetaLegacy}},
			}
			require.NoError(t, auditor.AuditorCheck(t.Context(), req, reqMeta, "anchor-legacy"))

			// Negative: tampered audit store value must fail
			auditQE.tokens[idComm.String()] = &token.Token{Owner: aliceLegacy.owner, Type: "USD", Quantity: "0x1f"}
			require.Error(t, auditor.AuditorCheck(t.Context(), req, reqMeta, "anchor-legacy"))

			// Negative: comm input fails closed when LegacyDLogPublicParams is removed
			ppNoDLog := *f.pp
			ppNoDLog.LegacyDLogPublicParams = nil
			valNoDLog, err := cdriver.NewValidator(logging.MustGetLogger("test"), &ppNoDLog, utils.DefaultResourceLimits())
			require.NoError(t, err)
			_, _, err = valNoDLog.VerifyTokenRequestFromRaw(t.Context(), nil, "anchor-legacy", reqRaw)
			require.Error(t, err)

			_ = trRaw
		})
	}
}

func TestIssuerMediatedUpgradeFabtokenAndComm(t *testing.T) {
	f := newFixture(t)
	// 32-bit cfabtoken with MaxToken = 1000 so we also test splitting total > MaxToken into multiple outputs.
	f.pp.MaxToken = 1000
	require.NoError(t, cdriver.SetOwnerCAs(f.pp, [][]byte{f.root.PEM}, nil))

	dlogPP64, err := dlogsetup.Setup(64, newTestIdemixIPK(t, mathlib.BN254), mathlib.BN254)
	require.NoError(t, err)
	dlogRaw, err := dlogPP64.Serialize()
	require.NoError(t, err)
	f.pp.LegacyDLogPublicParams = dlogRaw

	issuerX509 := newX509Party(t, "issuer", f.root)
	f.pp.AddIssuer(issuerX509.owner)

	cas, err := crypto.NewOwnerCAs([][]byte{f.root.PEM}, nil, nil)
	require.NoError(t, err)
	realDes, err := cdriver.NewDeserializer(f.pp, cas)
	require.NoError(t, err)
	des := &realDesFixture{Deserializer: realDes, ais: map[string][]byte{}}
	des.ais[string(issuerX509.owner)] = issuerX509.ai

	aliceLegacy := newX509Party(t, "alice", f.root)
	des.ais[string(aliceLegacy.owner)] = aliceLegacy.ai
	aliceNew := f.newParty("alice")
	des.ais[string(aliceNew.owner)] = aliceNew.ai

	ts, err := cfab.NewTokensService(f.pp, des)
	require.NoError(t, err)
	legacy, err := f.pp.LegacyDLog()
	require.NoError(t, err)
	resolver, err := ctoken.NewLegacyDLogResolver(legacy)
	require.NoError(t, err)

	signers := mapSignerProvider{
		string(aliceLegacy.owner): aliceLegacy.signer,
	}
	us, err := cfab.NewTokensUpgradeService(logging.MustGetLogger("test"), des, signers, ts.SupportedTokenFormats(), resolver)
	require.NoError(t, err)

	issueSvc := cfab.NewIssueService(f.ppm, nil, des)
	issueSvc.TokensUpgradeService = us

	fab64Fmt, err := fabtokenv1.SupportedTokenFormat(64)
	require.NoError(t, err)
	comm64Fmt, err := dlogtoken.SupportedTokenFormat(dlogPP64, 64)
	require.NoError(t, err)

	// Upgrade 1: 64-bit fabtoken (value 1500) + 64-bit comm (value 800) -> total 2300 -> split into [1000, 1000, 300]!
	fabRaw, fabMeta := makeFabtokenOutputAndMeta(t, aliceLegacy.owner, "USD", "0x5dc", issuerX509.owner) // 1500
	commRaw, commMeta := makeDLogOutputAndMeta(t, dlogPP64, aliceLegacy.owner, "USD", 800, issuerX509.owner)

	idFab := token.ID{TxId: "tx-fab-64", Index: 0}
	idComm := token.ID{TxId: "tx-comm-64", Index: 1}
	ledgerToks := []token.LedgerToken{
		{ID: idFab, Token: fabRaw, TokenMetadata: fabMeta, Format: fab64Fmt},
		{ID: idComm, Token: commRaw, TokenMetadata: commMeta, Format: comm64Fmt},
	}

	ch, err := us.NewUpgradeChallenge()
	require.NoError(t, err)
	proof, err := us.GenUpgradeProof(t.Context(), ch, ledgerToks, nil)
	require.NoError(t, err)

	ia, imd, err := issueSvc.Issue(
		t.Context(),
		nil,
		"",
		nil,
		[][]byte{aliceNew.owner},
		&driver.IssueOptions{
			TokensUpgradeRequest: &driver.TokenUpgradeRequest{
				Challenge: ch,
				Tokens:    ledgerToks,
				Proof:     proof,
			},
			Wallet: &fakeIssuerWallet{id: issuerX509.owner},
		},
	)
	require.NoError(t, err)

	action := ia.(*actions.IssueAction)
	assert.Equal(t, 2, action.NumInputs())
	assert.Equal(t, 3, action.NumOutputs()) // 1000 + 1000 + 300 = 2300
	assert.Equal(t, uint64(1000), action.Outputs[0].Op.Value)
	assert.Equal(t, uint64(1000), action.Outputs[1].Op.Value)
	assert.Equal(t, uint64(300), action.Outputs[2].Op.Value)

	serIns, err := action.GetSerializedInputs()
	require.NoError(t, err)
	assert.Equal(t, [][]byte{fabRaw, commRaw}, serIns)

	// VerifyIssue
	require.NoError(t, issueSvc.VerifyIssue(t.Context(), ia, imd.Outputs))

	// Validator check
	iaRaw, err := action.Serialize()
	require.NoError(t, err)
	req := &driver.TokenRequest{
		Actions: []*driver.TypedAction{{Type: request.ActionType_ACTION_TYPE_ISSUE, Raw: iaRaw}},
	}
	msg, err := req.MarshalToMessageToSign([]byte("anchor-upgrade"))
	require.NoError(t, err)
	issuerSig, err := issuerX509.signer.Sign(msg)
	require.NoError(t, err)
	req.Signatures = []*driver.RequestSignature{{Action: &driver.ActionSignature{ActionID: 0, Signature: issuerSig}}}
	reqRaw, err := req.Bytes()
	require.NoError(t, err)

	val, err := cdriver.NewValidator(logging.MustGetLogger("test"), f.pp, utils.DefaultResourceLimits())
	require.NoError(t, err)
	_, _, err = val.VerifyTokenRequestFromRaw(t.Context(), nil, "anchor-upgrade", reqRaw)
	require.NoError(t, err)

	// Auditor check
	auditQE := &fakeAuditQE{tokens: map[string]*token.Token{
		idFab.String():  {Owner: aliceLegacy.owner, Type: "USD", Quantity: "0x5dc"},
		idComm.String(): {Owner: aliceLegacy.owner, Type: "USD", Quantity: "0x320"},
	}}
	auditor := cfab.NewAuditorService(logging.MustGetLogger("test"), f.ppm, des, auditQE, noop.NewTracerProvider(), common.AuditRetryConfig{NumRetries: 1}, utils.DefaultResourceLimits())
	reqMeta := &driver.TokenRequestMetadata{
		Actions: []*driver.ActionMetadataEntry{{IssueMetadata: imd}},
	}
	require.NoError(t, auditor.AuditorCheck(t.Context(), req, reqMeta, "anchor-upgrade"))

	// Negative: open issuer policy must reject upgrade issue in validator and auditor
	ppOpen := *f.pp
	ppOpen.IssuerIDs = nil
	valOpen, err := cdriver.NewValidator(logging.MustGetLogger("test"), &ppOpen, utils.DefaultResourceLimits())
	require.NoError(t, err)
	_, _, err = valOpen.VerifyTokenRequestFromRaw(t.Context(), nil, "anchor-upgrade", reqRaw)
	require.ErrorContains(t, err, "open issuer policy")

	// Negative: already-spendable format (fabtoken 16-bit on full 32-bit MaxToken) must be rejected by TokensUpgradeService
	ppFull32, err := setup.Setup(32)
	require.NoError(t, err)
	tsFull32, err := cfab.NewTokensService(ppFull32, des)
	require.NoError(t, err)
	usFull32, err := cfab.NewTokensUpgradeService(logging.MustGetLogger("test"), des, signers, tsFull32.SupportedTokenFormats(), nil)
	require.NoError(t, err)
	fab16Fmt, err := fabtokenv1.SupportedTokenFormat(16)
	require.NoError(t, err)
	_, err = usFull32.ProcessTokensUpgradeRequest(t.Context(), &driver.TokenUpgradeRequest{
		Challenge: ch,
		Tokens:    []token.LedgerToken{{ID: idFab, Token: fabRaw, TokenMetadata: fabMeta, Format: fab16Fmt}},
		Proof:     proof,
	})
	require.ErrorContains(t, err, "already supported")

	// Regression: upgrading a 64-bit fabtoken whose value exceeds 2^32-1 onto a 32-bit cfabtoken TMS
	// must succeed and split the total into outputs bounded by MaxTokenValue (2^32-1).
	require.NoError(t, cdriver.SetOwnerCAs(ppFull32, [][]byte{f.root.PEM}, nil))
	ppFull32.AddIssuer(issuerX509.owner)
	ppmFull32 := &fakePPM{pp: ppFull32}
	issueSvcFull32 := cfab.NewIssueService(ppmFull32, nil, des)
	issueSvcFull32.TokensUpgradeService = usFull32

	const largeVal uint64 = 5_000_000_000 // > 2^32 - 1 (4294967295)
	largeFabRaw, largeFabMeta := makeFabtokenOutputAndMeta(t, aliceLegacy.owner, "USD", "0x12a05f200", issuerX509.owner)
	idLargeFab := token.ID{TxId: "tx-fab-64-large", Index: 0}
	largeLedgerToks := []token.LedgerToken{
		{ID: idLargeFab, Token: largeFabRaw, TokenMetadata: largeFabMeta, Format: fab64Fmt},
	}
	chLarge, err := usFull32.NewUpgradeChallenge()
	require.NoError(t, err)
	proofLarge, err := usFull32.GenUpgradeProof(t.Context(), chLarge, largeLedgerToks, nil)
	require.NoError(t, err)

	iaLarge, imdLarge, err := issueSvcFull32.Issue(
		t.Context(),
		nil,
		"",
		nil,
		[][]byte{aliceNew.owner},
		&driver.IssueOptions{
			TokensUpgradeRequest: &driver.TokenUpgradeRequest{
				Challenge: chLarge,
				Tokens:    largeLedgerToks,
				Proof:     proofLarge,
			},
			Wallet: &fakeIssuerWallet{id: issuerX509.owner},
		},
	)
	require.NoError(t, err)
	largeAction := iaLarge.(*actions.IssueAction)
	require.Equal(t, 2, largeAction.NumOutputs())
	assert.Equal(t, ppFull32.MaxTokenValue(), largeAction.Outputs[0].Op.Value)
	assert.Equal(t, largeVal-ppFull32.MaxTokenValue(), largeAction.Outputs[1].Op.Value)
	require.NoError(t, issueSvcFull32.VerifyIssue(t.Context(), iaLarge, imdLarge.Outputs))

	iaLargeRaw, err := largeAction.Serialize()
	require.NoError(t, err)
	reqLarge := &driver.TokenRequest{
		Actions: []*driver.TypedAction{{Type: request.ActionType_ACTION_TYPE_ISSUE, Raw: iaLargeRaw}},
	}
	msgLarge, err := reqLarge.MarshalToMessageToSign([]byte("anchor-upgrade-large"))
	require.NoError(t, err)
	sigLarge, err := issuerX509.signer.Sign(msgLarge)
	require.NoError(t, err)
	reqLarge.Signatures = []*driver.RequestSignature{{Action: &driver.ActionSignature{ActionID: 0, Signature: sigLarge}}}
	reqLargeRaw, err := reqLarge.Bytes()
	require.NoError(t, err)

	valFull32, err := cdriver.NewValidator(logging.MustGetLogger("test"), ppFull32, utils.DefaultResourceLimits())
	require.NoError(t, err)
	_, _, err = valFull32.VerifyTokenRequestFromRaw(t.Context(), nil, "anchor-upgrade-large", reqLargeRaw)
	require.NoError(t, err)

	auditQELarge := &fakeAuditQE{tokens: map[string]*token.Token{
		idLargeFab.String(): {Owner: aliceLegacy.owner, Type: "USD", Quantity: "0x12a05f200"},
	}}
	auditorFull32 := cfab.NewAuditorService(logging.MustGetLogger("test"), ppmFull32, des, auditQELarge, noop.NewTracerProvider(), common.AuditRetryConfig{NumRetries: 1}, utils.DefaultResourceLimits())
	require.NoError(t, auditorFull32.AuditorCheck(
		t.Context(),
		reqLarge,
		&driver.TokenRequestMetadata{Actions: []*driver.ActionMetadataEntry{{IssueMetadata: imdLarge}}},
		"anchor-upgrade-large",
	))
}
