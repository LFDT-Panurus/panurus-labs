/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cfabtoken

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	token "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/cfabtokenv1"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/common/sdk/chaguarcfabtoken"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/topology"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/views"
	cdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	integration2 "github.com/LFDT-Panurus/panurus/integration"
	nwotoken "github.com/LFDT-Panurus/panurus/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators/crypto/fabtokenv1"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators/crypto/zkatdlognoghv1"
	ntopology "github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	token2 "github.com/LFDT-Panurus/panurus/integration/token"
	"github.com/LFDT-Panurus/panurus/integration/token/common"
	"github.com/hyperledger-labs/fabric-smart-client/integration"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/chaguar"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
	node "github.com/hyperledger-labs/fabric-smart-client/platform/view/driver"
	. "github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
)

// endorserNode is the single FSC endorser the Chaguar topology deploys.
const endorserNode = "endorser-1"

// upgradeTMSAlias names the extra 32-bit cfabtoken TMS used by the legacy-token upgrade scenarios.
const upgradeTMSAlias ntopology.TMSAlias = "cfabtoken-32bits"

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
//   - T12, T14 (multisig, policy identities): new cfabtoken outputs accept committed-EID owners and
//     HTLC scripts wrapping them only.
//   - T15 (pqidemix owners): no pqidemix owners.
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

		// fabtoken 64 bits -> cfabtoken 32 bits: the fabtoken tokens are not spendable in place and
		// must be upgraded through the issuer (burn and re-issue).
		Describe("Fabtoken Upgrade with Auditor ne Issuer", t.Label, func() {
			ts, selector := newUpgradeTestSuite(t.CommType, fabtokenv1.DriverIdentifier, 64, t.ReplicationFactor, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T17"), func() {
				addDefaultOwnerCAToUpgradePP(ts.II)
				fungible.TestTokensUpgradeWithAlias(ts.II, "auditor", nil, selector, upgradeTMSAlias)
			})
		})

		// fabtoken 32 bits -> cfabtoken 32 bits: the fabtoken tokens are spendable in place.
		Describe("Fabtoken Local Upgrade with Auditor ne Issuer", t.Label, func() {
			ts, selector := newUpgradeTestSuite(t.CommType, fabtokenv1.DriverIdentifier, 32, t.ReplicationFactor, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T18"), func() {
				addDefaultOwnerCAToUpgradePP(ts.II)
				fungible.TestLocalTokensUpgradeWithAlias(ts.II, "auditor", nil, selector, upgradeTMSAlias)
			})
		})

		// zkatdlog (comm) 64 bits -> cfabtoken 32 bits: the comm tokens are not spendable in place
		// and must be upgraded through the issuer (burn and re-issue).
		Describe("DLog Upgrade with Auditor ne Issuer", t.Label, func() {
			ts, selector := newUpgradeTestSuite(t.CommType, zkatdlognoghv1.DriverIdentifier, 64, t.ReplicationFactor, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T19"), func() {
				testDLogToCfabtokenUpgrade(ts.II, "auditor", selector, false)
			})
		})

		// zkatdlog (comm) 32 bits -> cfabtoken 32 bits: the comm tokens are spendable in place.
		Describe("DLog Local Upgrade with Auditor ne Issuer", t.Label, func() {
			ts, selector := newUpgradeTestSuite(t.CommType, zkatdlognoghv1.DriverIdentifier, 32, t.ReplicationFactor, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T20"), func() {
				testDLogToCfabtokenUpgrade(ts.II, "auditor", selector, true)
			})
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
		Backend:  chaguar.PlatformName, // select fabricx platform for NWO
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

	return newSuite(tmsOpts), selector
}

// newUpgradeTestSuite returns a suite running on fabricx a network that starts with legacyDriver
// (fabtoken or zkatdlog) public parameters of the passed precision, plus a transient 32-bit
// cfabtoken TMS (alias upgradeTMSAlias) whose public parameters the upgrade tests install later.
func newUpgradeTestSuite(commType fsc.P2PCommunicationType, legacyDriver string, legacyPrecision int, factor int, names ...string) (*testSuite, *token2.ReplicaSelector) {
	opts, selector := token2.NewReplicationOptions(factor, names...)
	tmsOpts := common.Opts{
		Backend:  chaguar.PlatformName, // select fabricx platform for NWO
		CommType: commType,
		DefaultTMSOpts: common.TMSOpts{
			TokenSDKDriver:      legacyDriver,
			PublicParamsGenArgs: []string{strconv.Itoa(legacyPrecision)},
			Aries:               true,
		},
		ExtraTMSs: []common.TMSOpts{
			{
				Alias:               upgradeTMSAlias,
				TokenSDKDriver:      cfabtokenv1.DriverIdentifier,
				PublicParamsGenArgs: []string{"32"},
				Aries:               true,
			},
		},
		SDKs:                []node.SDK{&chaguarcfabtoken.SDK{}},
		ReplicationOpts:     opts,
		FSCBasedEndorsement: true,
		FSCLogSpec:          "info",
	}

	return newSuite(tmsOpts), selector
}

func newSuite(tmsOpts common.Opts) *testSuite {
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
		i.RegisterPlatformFactory(chaguar.NewPlatformFactory())
		tokenPlatformFactory := token.NewPlatformFactory(i)
		i.RegisterPlatformFactory(tokenPlatformFactory)
		i.Generate()
		ts.installer = tokenPlatformFactory

		return i, nil
	})

	return ts
}

// addDefaultOwnerCAToUpgradePP updates the extra cfabtoken TMS's public parameters on disk
// so that its x509_owner_roots trust both the default (fabtoken) TMS's owner CA and the extra
// cfabtoken TMS's own owner CA. In a real migration the operator passes the existing owner CA
// via --owner-roots; in the test topology each TMS generates its own owner CA.
func addDefaultOwnerCAToUpgradePP(network *integration.Infrastructure) {
	tokenPlatform, ok := network.NWOCtx.PlatformsByName["token"].(*nwotoken.Platform)
	gomega.Expect(ok).To(gomega.BeTrue())

	defaultTMS := tokenPlatform.GetTopology().TMSs[0]
	upgradeTMS := fungible.GetTMSByAlias(network, upgradeTMSAlias)

	defaultCAPEM, err := os.ReadFile(filepath.Join(tokenPlatform.TokenDir(), "crypto", defaultTMS.ID(), "owner-ca", cfabtokenv1.OwnerCACertFileName))
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	upgradeCAPEM, err := os.ReadFile(filepath.Join(tokenPlatform.TokenDir(), "crypto", upgradeTMS.ID(), "owner-ca", cfabtokenv1.OwnerCACertFileName))
	gomega.Expect(err).NotTo(gomega.HaveOccurred())

	ppFile := tokenPlatform.PublicParametersFile(upgradeTMS)
	cfabPPBytes, err := os.ReadFile(ppFile)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())

	cfabPP, err := setup.NewPublicParamsFromBytes(cfabPPBytes, setup.DriverName, setup.ProtocolV1)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	gomega.Expect(cdriver.SetOwnerCAs(cfabPP, [][]byte{defaultCAPEM, upgradeCAPEM}, nil)).NotTo(gomega.HaveOccurred())
	gomega.Expect(cfabPP.Validate()).NotTo(gomega.HaveOccurred())

	updatedPPBytes, err := cfabPP.Serialize()
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	gomega.Expect(os.WriteFile(ppFile, updatedPPBytes, 0o600)).NotTo(gomega.HaveOccurred()) //nolint:gosec // test-only path from tokenPlatform.PublicParametersFile
}

// testDLogToCfabtokenUpgrade starts on zkatdlog (comm), issues tokens to alice, embeds the
// zkatdlog public parameters into the 32-bit cfabtoken public parameters, switches the network
// to cfabtoken, and verifies either in-place spending (inPlace=true, 32-bit comm -> 32-bit cfabtoken)
// or issuer-mediated burn-and-re-issue (inPlace=false, 64-bit comm -> 32-bit cfabtoken).
func testDLogToCfabtokenUpgrade(network *integration.Infrastructure, auditorID string, sel *token2.ReplicaSelector, inPlace bool) {
	auditor := sel.Get(auditorID)
	issuer := sel.Get("issuer")
	alice := sel.Get("alice")
	bob := sel.Get("bob")
	charlie := sel.Get("charlie")
	manager := sel.Get("manager")
	endorsers := fungible.GetEndorsers(network, sel)
	fungible.RegisterAuditor(network, auditor)

	tokenPlatform, ok := network.NWOCtx.PlatformsByName["token"].(*nwotoken.Platform)
	gomega.Expect(ok).To(gomega.BeTrue())

	time.Sleep(10 * time.Second)
	fungible.SetKVSEntry(network, issuer, "auditor", auditor.Id())
	fungible.CheckPublicParams(network, issuer, auditor, alice, bob, charlie, manager)

	gomega.Eventually(fungible.DoesWalletExist).WithArguments(network, issuer, "", views.IssuerWallet).WithTimeout(1 * time.Minute).WithPolling(15 * time.Second).Should(gomega.BeTrue())
	gomega.Eventually(fungible.DoesWalletExist).WithArguments(network, alice, "", views.OwnerWallet).WithTimeout(1 * time.Minute).WithPolling(15 * time.Second).Should(gomega.BeTrue())

	fungible.IssueSuccessfulCash(network, "", "EUR", 110, alice, auditor, true, issuer, endorsers...)
	fungible.CheckBalanceAndHolding(network, alice, "", "EUR", 110, auditor)
	fungible.CheckBalanceAndHolding(network, bob, "", "EUR", 0, auditor)
	fungible.CheckOwnerStore(network, nil, issuer, alice, bob, charlie, manager)
	fungible.CheckAuditorStore(network, auditor, "", nil)

	// Embed the active zkatdlog public parameters into the cfabtoken public parameters.
	defaultTMS := tokenPlatform.GetTopology().TMSs[0]
	dlogPPBytes, err := os.ReadFile(tokenPlatform.PublicParametersFile(defaultTMS))
	gomega.Expect(err).NotTo(gomega.HaveOccurred())

	upgradeTMS := fungible.GetTMSByAlias(network, upgradeTMSAlias)
	cfabPPBytes, err := os.ReadFile(tokenPlatform.PublicParametersFile(upgradeTMS))
	gomega.Expect(err).NotTo(gomega.HaveOccurred())

	cfabPP, err := setup.NewPublicParamsFromBytes(cfabPPBytes, setup.DriverName, setup.ProtocolV1)
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	cfabPP.LegacyDLogPublicParams = dlogPPBytes
	gomega.Expect(cfabPP.Validate()).NotTo(gomega.HaveOccurred())
	updatedPPBytes, err := cfabPP.Serialize()
	gomega.Expect(err).NotTo(gomega.HaveOccurred())

	fungible.UpdatePublicParamsAndWait(network, updatedPPBytes, upgradeTMS, issuer, auditor, alice, bob, charlie, manager)

	gomega.Eventually(fungible.DoesWalletExist).WithArguments(network, issuer, "", views.IssuerWallet).WithTimeout(1 * time.Minute).WithPolling(15 * time.Second).Should(gomega.BeTrue())
	gomega.Eventually(fungible.DoesWalletExist).WithArguments(network, alice, "", views.OwnerWallet).WithTimeout(1 * time.Minute).WithPolling(15 * time.Second).Should(gomega.BeTrue())
	gomega.Eventually(fungible.DoesWalletExist).WithArguments(network, auditor, "", views.AuditorWallet).WithTimeout(1 * time.Minute).WithPolling(15 * time.Second).Should(gomega.BeTrue())

	// Under zkatdlog, the extra cfabtoken TMS's non-anonymous x509 default identity clears Default
	// on idemix/alice, so zkatdlog's ensureDefaultIdentity falls back to "alice.id1" when issuing
	// the initial comm tokens. Under cfabtoken, the committed-EID identity is anonymous so ""
	// resolves to "alice". Query/spend/upgrade alice's "alice.id1" wallet, which holds the legacy
	// comm tokens and resolves to cfabtoken's committed-EID KMP (priority 0) for new outputs.
	const aliceWallet = "alice.id1"

	if !inPlace {
		fungible.CheckOwnerStore(network, func(errMsgs []string) error {
			if len(errMsgs) != 1 {
				return errors.Errorf("expected one error but got %v", errMsgs)
			}
			if !strings.Contains(errMsgs[0], "token format not supported [") {
				return errors.Errorf("expected error format not supported [%v]", errMsgs)
			}

			return nil
		}, alice)
		fungible.CheckOwnerStore(network, nil, issuer, bob, charlie, manager)
		fungible.CheckAuditorStore(network, auditor, "", nil)
		fungible.CheckBalanceAndHolding(network, alice, aliceWallet, "EUR", 110, auditor)
		fungible.CheckBalanceAndHolding(network, bob, "", "EUR", 0, auditor)

		fungible.TransferCash(network, alice, aliceWallet, "EUR", 110, bob, auditor, "insufficient funds, only [0] tokens of type [EUR] are available, but [110] were requested and no other process has any tokens locked")
		fungible.TokensUpgrade(network, nil, alice, aliceWallet, "EUR", auditor, issuer)
		fungible.CheckBalanceAndHolding(network, alice, aliceWallet, "EUR", 110, auditor)
		fungible.CheckBalanceAndHolding(network, bob, "", "EUR", 0, auditor)
	} else {
		fungible.CheckOwnerStore(network, nil, issuer, alice, bob, charlie, manager)
		fungible.CheckAuditorStore(network, auditor, "", nil)
		fungible.CheckBalanceAndHolding(network, alice, aliceWallet, "EUR", 110, auditor)
		fungible.CheckBalanceAndHolding(network, bob, "", "EUR", 0, auditor)
	}

	fungible.TransferCash(network, alice, aliceWallet, "EUR", 110, bob, auditor)
	fungible.CheckOwnerStore(network, nil, issuer, alice, bob, charlie, manager)
	fungible.CheckAuditorStore(network, auditor, "", nil)
	fungible.CheckBalanceAndHolding(network, alice, aliceWallet, "EUR", 0, auditor)
	fungible.CheckBalanceAndHolding(network, bob, "", "EUR", 110, auditor)
}
