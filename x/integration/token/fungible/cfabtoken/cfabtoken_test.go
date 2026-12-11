/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cfabtoken

import (
	token "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/cfabtokenv1"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/common/sdk/chaguarcfabtoken"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/topology"
	integration2 "github.com/LFDT-Panurus/panurus/integration"
	token2 "github.com/LFDT-Panurus/panurus/integration/token"
	"github.com/LFDT-Panurus/panurus/integration/token/common"
	"github.com/hyperledger-labs/fabric-smart-client/integration"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fabricx"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc"
	"github.com/hyperledger-labs/fabric-smart-client/node"
	. "github.com/onsi/ginkgo/v2"
)

// endorserNode is the single FSC endorser the Chaguar topology deploys.
const endorserNode = "endorser-1"

const (
	AuditorAsIssuer = 1 << iota
	NoAuditor
	WebEnabled
	WithEndorsers
)

// The scenarios of the zkatsnark suite that this suite leaves out, and why:
//   - T3 (identity revocation), T4/T5 (remote owner wallets): owners are plain x509 wallets, there is
//     no idemix CA, so no revocation handle and no remote (credential-less) wallet.
//   - T8 (Fabric CA owners): owners come from the owner CA of the TMS, not from a Fabric CA.
//   - T2.1 (public parameters update by appending an auditor): the public parameters hold one auditor,
//     so the previous auditor stops being recognized.
//   - T12, T14 (multisig, policy identities): the driver accepts committed-EID owners and HTLC scripts
//     wrapping them only.
//   - T15 (lazer owners), T17, T18 (token upgrade): no lazer owners, no upgrade path from another driver.
//   - Aries and HSM variants: they apply to idemix and to HSM-backed x509 keys, which are not covered here.
var _ = Describe("EndToEnd", func() {
	for _, t := range integration2.LibP2PNoReplicationOnly {
		Describe("T1 Fungible with Auditor ne Issuer and Endorsers", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T1"), func() {
				// aries=true: the second owner wallet of charlie is not issued by a Fabric CA
				fungible.TestAll(ts.II, "auditor", nil, true, selector)
			})
		})

		Describe("Extras with websockets", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, WithEndorsers|WebEnabled, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("Update public params (new auditor and issuer)", Label("T2"), func() {
				fungible.TestPublicParamsUpdate(
					ts.II,
					"newAuditor",
					fungible.PrepareUpdatedPublicParams(ts.II, "newAuditor", "newIssuer", "default", false),
					"default",
					false,
					selector,
					false,
					fungible.WithRestartAfterUpdate(endorserNode),
				)
			})
		})

		Describe("Fungible with Auditor = Issuer", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, WithEndorsers|AuditorAsIssuer, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T6"), func() { fungible.TestAll(ts.II, "issuer", nil, true, selector) })
			It("Update public params", Label("T7"), func() {
				fungible.TestPublicParamsUpdate(
					ts.II,
					"newIssuer",
					fungible.PrepareUpdatedPublicParams(ts.II, "newIssuer", "newIssuer", "default", false),
					"default",
					true,
					selector,
					false,
				)
			})
		})

		Describe("Malicious Transactions", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, WithEndorsers|NoAuditor, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("Malicious Transactions", Label("T9"), func() { fungible.TestMaliciousTransactions(ts.II, selector) })
		})

		// What a ledger reader sees: commitments and the hash of the request, not the clear values.
		Describe("Committed privacy", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("ledger holds commitments only, auditor sees enrollment ids", Label("T10"), func() {
				fungible.TestCommittedPrivacy(ts.II, "auditor", selector)
			})
		})

		Describe("Redeem to yourself", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("Test redeem", Label("T13"), func() { fungible.TestRedeem(ts.II, selector, "default") })
		})
	}

	for _, tokenSelector := range integration2.TokenSelectors {
		Describe("TokenSelector Test", integration2.WebSocketNoReplication.Label, Label(tokenSelector), func() {
			ts, replicaSelector := newTestSuite(integration2.WebSocketNoReplication.CommType, WithEndorsers, integration2.WebSocketNoReplication.ReplicationFactor, tokenSelector, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T11"), func() { fungible.TestSelector(ts.II, "auditor", replicaSelector) })
		})
	}
})

// publicParamsInstaller installs the public parameters that the token platform recorded while the
// network was starting.
type publicParamsInstaller interface {
	InstallPendingPublicParams()
}

// testSuite starts the network as the embedded suite does, and then installs the public parameters
// of the Chaguar backend, which requires the FSC nodes to be up.
type testSuite struct {
	*integration.TestSuite
	installer publicParamsInstaller
}

// Setup starts the network and installs the public parameters.
func (s *testSuite) Setup() {
	// never reuse the infrastructure of a previous network
	s.II = nil
	s.TestSuite.Setup()
	s.installer.InstallPendingPublicParams()
}

// TearDown stops the network with token2.StopInfrastructure and then clears II. It is safe to call
// on a network whose Setup failed part-way.
func (s *testSuite) TearDown() {
	if s.II == nil {
		return
	}
	token2.StopInfrastructure(s.II)
	s.II = nil
}

// newTestSuite returns a suite running a cfabtoken network on fabricx, configured by mask.
func newTestSuite(commType fsc.P2PCommunicationType, mask int, factor int, tokenSelector string, names ...string) (*testSuite, *token2.ReplicaSelector) {
	opts, selector := token2.NewReplicationOptions(factor, names...)
	tmsOpts := common.Opts{
		Backend:  fabricx.PlatformName, // select fabricx platform for NWO
		CommType: commType,
		DefaultTMSOpts: common.TMSOpts{
			TokenSDKDriver: cfabtokenv1.DriverIdentifier,
			// no Fabric CA: the owners are issued by the owner CA of the TMS
			Aries: true,
		},
		NoAuditor:           mask&NoAuditor > 0,
		AuditorAsIssuer:     mask&AuditorAsIssuer > 0,
		WebEnabled:          mask&WebEnabled > 0,
		SDKs:                []node.SDK{&chaguarcfabtoken.SDK{}}, // add Chaguar SDK
		Monitoring:          false,
		ReplicationOpts:     opts,
		FSCBasedEndorsement: mask&WithEndorsers > 0,
		FSCLogSpec:          "info",
		TokenSelector:       tokenSelector,
	}

	ts := &testSuite{}
	ts.TestSuite = integration.NewTestSuite(func() (*integration.Infrastructure, error) {
		i, err := integration.New(StartPortCfabtoken(), "./testdata", topology.Topology(tmsOpts)...)
		if err != nil {
			return nil, err
		}
		i.DeleteOnStart = true
		i.DeleteOnStop = false
		if integration.WithRaceDetection {
			i.EnableRaceDetector()
		}
		i.RegisterPlatformFactory(fabricx.NewPlatformFactory())
		tokenPlatformFactory := token.NewPlatformFactory(i)
		i.RegisterPlatformFactory(tokenPlatformFactory)
		i.Generate()
		ts.installer = tokenPlatformFactory

		return i, nil
	})

	return ts, selector
}
