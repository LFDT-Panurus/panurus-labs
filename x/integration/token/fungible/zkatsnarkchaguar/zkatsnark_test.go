/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnarkchaguar

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	token "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/zkatsnarkv1"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/common/sdk/chaguarzkatsnark"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/topology"
	integration2 "github.com/LFDT-Panurus/panurus/integration"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators/crypto/fabtokenv1"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators/crypto/zkatdlognoghv1"
	token2 "github.com/LFDT-Panurus/panurus/integration/token"
	"github.com/LFDT-Panurus/panurus/integration/token/common"
	"github.com/hyperledger-labs/fabric-smart-client/integration"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/chaguar"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
	node "github.com/hyperledger-labs/fabric-smart-client/platform/view/driver"
	. "github.com/onsi/ginkgo/v2"
)

// endorserNode is the single FSC endorser the Chaguar topology deploys.
const endorserNode = "endorser-1"

const None = 0
const (
	Aries = 1 << iota
	AuditorAsIssuer
	NoAuditor
	HSM
	WebEnabled
	WithEndorsers
	// PQIdemixOwners issues pqidemix (post-quantum) owner wallets.
	PQIdemixOwners
)

var _ = Describe("EndToEnd", func() {
	for _, t := range integration2.LibP2PNoReplicationOnly {
		Describe("T1 Fungible with Auditor ne Issuer and Endorsers", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T1"), func() {
				fungible.TestAll(ts.II, "auditor", nil, true, selector)
			})
		})
		Describe("Extras with websockets", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers|WebEnabled, t.ReplicationFactor, "", "alice", "bob", "charlie")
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
					// #2255: the endorser must keep endorsing commit-able transactions
					// after a restart that follows a public parameters update
					fungible.WithRestartAfterUpdate(endorserNode),
				)
			})
			It("Update public params (append new auditor and issuer)", Label("T2.1"), func() {
				fungible.TestPublicParamsUpdate(
					ts.II,
					"newAuditor",
					fungible.PrepareUpdatedPublicParams(ts.II, "newAuditor", "newIssuer", "default", true),
					"default",
					false,
					selector,
					true,
					fungible.WithRestartAfterUpdate(endorserNode),
				)
			})
			It("Test Identity Revocation", Label("T3"), func() { fungible.TestRevokeIdentity(ts.II, "auditor", selector) })
			It("Test Remote Wallet (GRPC)", Label("T4"), func() { fungible.TestRemoteOwnerWallet(ts.II, "auditor", selector, false) })
			It("Test Remote Wallet (WebSocket)", Label("T5"), func() { fungible.TestRemoteOwnerWallet(ts.II, "auditor", selector, true) })
		})

		Describe("Fungible with Auditor = Issuer", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers|AuditorAsIssuer, t.ReplicationFactor, "", "alice", "bob", "charlie")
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

		// Without Aries, the owner identities are issued by the token platform's idemix CA (BN254).
		Describe("Fungible with Auditor ne Issuer + Fabric CA", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T8"), func() { fungible.TestAll(ts.II, "auditor", nil, false, selector) })
		})

		Describe("Malicious Transactions", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers|NoAuditor, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("Malicious Transactions", Label("T9"), func() { fungible.TestMaliciousTransactions(ts.II, selector) })
		})

		Describe("Multisig", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T12"), func() { fungible.TestMultiSig(ts.II, selector) })
		})

		Describe("PolicyIdentity", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("OR and AND succeeded", Label("T14"), func() {
				fungible.TestPolicyOR(ts.II, selector)
				fungible.TestPolicyAND(ts.II, selector)
			})
		})

		// Owner wallets are pqidemix (post-quantum) wallets. Not in ZKATSNARK_ITEST_LABELS: it has never run (it needs Docker and the Fabric binaries).
		// WithPQIdemixOwners raises token.validation.limits on the nodes, a pqidemix signature being about 43 KiB.
		Describe("Redeem with pqidemix owners", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers|PQIdemixOwners, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("Test redeem", Label("T15"), func() { fungible.TestRedeem(ts.II, selector, "default") })
		})

		Describe("Redeem to yourself", t.Label, func() {
			ts, selector := newTestSuite(t.CommType, Aries|WithEndorsers, t.ReplicationFactor, "", "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("Test redeem", Label("T13"), func() { fungible.TestRedeem(ts.II, selector, "default") })
		})

		// fabtoken 64 bits -> ZKAT-SNARK 32 bits: the fabtoken tokens are not spendable in place and
		// must be upgraded through the issuer (burn and re-issue).
		Describe("Tokens Upgrade with Auditor ne Issuer", t.Label, func() {
			ts, selector := newUpgradeTestSuite(t.CommType, 64, t.ReplicationFactor, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T17"), func() {
				fungible.TestTokensUpgradeWithAlias(ts.II, "auditor", nil, selector, upgradeTMSAlias)
			})
		})

		// fabtoken 32 bits -> ZKAT-SNARK 32 bits: the fabtoken tokens are spendable in place.
		Describe("Tokens Local Upgrade with Auditor ne Issuer", t.Label, func() {
			ts, selector := newUpgradeTestSuite(t.CommType, 32, t.ReplicationFactor, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T18"), func() {
				fungible.TestLocalTokensUpgradeWithAlias(ts.II, "auditor", nil, selector, upgradeTMSAlias)
			})
		})

		// ZKAT-DLOG 32 bits (BLS12-381) -> ZKAT-SNARK 32 bits (BLS12-381): the ZKAT-DLOG tokens
		// are spendable in place inside ordinary transfers.
		Describe("Tokens Local Upgrade from ZKAT-DLOG with Auditor ne Issuer", t.Label, func() {
			ts, selector := newDLogUpgradeTestSuite(t.CommType, 32, t.ReplicationFactor, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T19"), func() {
				fungible.TestLocalTokensUpgradeWithAlias(ts.II, "auditor", nil, selector, upgradeTMSAlias)
			})
		})

		// Transparent pure-Go Binius64+1 proof system with sha256-binius commitments
		// (default 16-bit precision matching TestAll overflow checks, default BaseFold rate rho=1/8).
		Describe("Fungible with Binius64", t.Label, func() {
			ts, selector := newBinius64TestSuite(t.CommType, Aries|WithEndorsers, t.ReplicationFactor, 0, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T20"), func() {
				fungible.TestAll(ts.II, "auditor", nil, true, selector)
			})
			It("Update public params (append new auditor and issuer)", Label("T20.1"), func() {
				fungible.TestPublicParamsUpdate(
					ts.II,
					"newAuditor",
					fungible.PrepareUpdatedPublicParams(ts.II, "newAuditor", "newIssuer", "default", true),
					"default",
					false,
					selector,
					true,
					fungible.WithRestartAfterUpdate(endorserNode),
				)
			})
		})
	}

	for _, tokenSelector := range integration2.TokenSelectors {
		Describe("TokenSelector Test", integration2.WebSocketNoReplication.Label, Label(tokenSelector), func() {
			ts, replicaSelector := newTestSuite(integration2.WebSocketNoReplication.CommType, Aries|WithEndorsers, integration2.WebSocketNoReplication.ReplicationFactor, tokenSelector, "alice", "bob", "charlie")
			BeforeEach(ts.Setup)
			AfterEach(ts.TearDown)
			It("succeeded", Label("T11"), func() { fungible.TestSelector(ts.II, "auditor", replicaSelector) })
		})
	}
})

// upgradeTMSAlias is the alias of the transient ZKAT-SNARK TMS the upgrade scenarios switch to.
const upgradeTMSAlias = "zkatsnark-32bits"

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

// newTestSuite returns a suite running a ZKAT-SNARK network on fabricx, configured by mask.
func newTestSuite(commType fsc.P2PCommunicationType, mask int, factor int, tokenSelector string, names ...string) (*testSuite, *token2.ReplicaSelector) {
	opts, selector := token2.NewReplicationOptions(factor, names...)
	tmsOpts := common.Opts{
		Backend:  chaguar.PlatformName, // select fabricx platform for NWO
		CommType: commType,
		DefaultTMSOpts: common.TMSOpts{
			TokenSDKDriver: zkatsnarkv1.DriverIdentifier,
			Aries:          mask&Aries > 0,
		},
		NoAuditor:           mask&NoAuditor > 0,
		AuditorAsIssuer:     mask&AuditorAsIssuer > 0,
		HSM:                 mask&HSM > 0,
		WebEnabled:          mask&WebEnabled > 0,
		SDKs:                []node.SDK{&chaguarzkatsnark.SDK{}}, // add Chaguar SDK
		Monitoring:          false,
		ReplicationOpts:     opts,
		FSCBasedEndorsement: mask&WithEndorsers > 0,
		FSCLogSpec:          "info",
		TokenSelector:       tokenSelector,
	}

	var topologyOpts []topology.Option
	if mask&PQIdemixOwners > 0 {
		topologyOpts = append(topologyOpts, topology.WithPQIdemixOwners())
	}

	return newSuite(tmsOpts, topologyOpts...), selector
}

// newBinius64TestSuite returns a suite running a ZKAT-SNARK network on fabricx
// backed by the transparent pure-Go binius64 proof system (sha256-binius commitments,
// default 16-bit precision to match fungible.TestAll's 16-bit overflow assertions).
func newBinius64TestSuite(commType fsc.P2PCommunicationType, mask int, factor int, whirLogInvRate int, names ...string) (*testSuite, *token2.ReplicaSelector) {
	opts, selector := token2.NewReplicationOptions(factor, names...)
	tmsOpts := common.Opts{
		Backend:  chaguar.PlatformName,
		CommType: commType,
		DefaultTMSOpts: common.TMSOpts{
			TokenSDKDriver: zkatsnarkv1.DriverIdentifier,
			Aries:          mask&Aries > 0,
		},
		NoAuditor:           mask&NoAuditor > 0,
		AuditorAsIssuer:     mask&AuditorAsIssuer > 0,
		HSM:                 mask&HSM > 0,
		WebEnabled:          mask&WebEnabled > 0,
		SDKs:                []node.SDK{&chaguarzkatsnark.SDK{}},
		Monitoring:          false,
		ReplicationOpts:     opts,
		FSCBasedEndorsement: mask&WithEndorsers > 0,
		FSCLogSpec:          "info",
	}

	return newSuite(tmsOpts, topology.WithBinius64(whirLogInvRate)), selector
}

// newUpgradeTestSuite returns a suite running on fabricx a network that starts with fabtoken public
// parameters of the passed precision, plus a transient 32-bit ZKAT-SNARK TMS (alias upgradeTMSAlias)
// whose public parameters the upgrade tests install later.
func newUpgradeTestSuite(commType fsc.P2PCommunicationType, fabtokenPrecision int, factor int, names ...string) (*testSuite, *token2.ReplicaSelector) {
	opts, selector := token2.NewReplicationOptions(factor, names...)
	tmsOpts := common.Opts{
		Backend:  chaguar.PlatformName, // select fabricx platform for NWO
		CommType: commType,
		DefaultTMSOpts: common.TMSOpts{
			TokenSDKDriver:      fabtokenv1.DriverIdentifier,
			PublicParamsGenArgs: []string{strconv.Itoa(fabtokenPrecision)},
		},
		ExtraTMSs: []common.TMSOpts{
			{
				Alias:               upgradeTMSAlias,
				TokenSDKDriver:      zkatsnarkv1.DriverIdentifier,
				PublicParamsGenArgs: []string{"32"},
				Aries:               true,
			},
		},
		SDKs:                []node.SDK{&chaguarzkatsnark.SDK{}}, // Chaguar SDK with the ZKAT-SNARK and fabtoken drivers
		ReplicationOpts:     opts,
		FSCBasedEndorsement: true,
		FSCLogSpec:          "info",
	}

	return newSuite(tmsOpts), selector
}

// newDLogUpgradeTestSuite returns a suite running on fabricx a network that starts with
// BLS12-381 ZKAT-DLOG (aries) public parameters of the passed precision, plus a transient
// 32-bit BLS12-381 ZKAT-SNARK TMS (alias upgradeTMSAlias) embedding those ZKAT-DLOG public
// parameters and migration keys for in-place ZKAT-DLOG -> ZKAT-SNARK upgrades.
func newDLogUpgradeTestSuite(commType fsc.P2PCommunicationType, dlogPrecision int, factor int, names ...string) (*testSuite, *token2.ReplicaSelector) {
	opts, selector := token2.NewReplicationOptions(factor, names...)
	tmsOpts := common.Opts{
		Backend:  chaguar.PlatformName,
		CommType: commType,
		DefaultTMSOpts: common.TMSOpts{
			TokenSDKDriver:      zkatdlognoghv1.DriverIdentifier,
			PublicParamsGenArgs: []string{strconv.Itoa(dlogPrecision)},
			Aries:               true,
		},
		ExtraTMSs: []common.TMSOpts{
			{
				Alias:               upgradeTMSAlias,
				TokenSDKDriver:      zkatsnarkv1.DriverIdentifier,
				PublicParamsGenArgs: []string{"32"},
				Aries:               true,
			},
		},
		SDKs:                []node.SDK{&chaguarzkatsnark.SDK{}},
		ReplicationOpts:     opts,
		FSCBasedEndorsement: true,
		FSCLogSpec:          "info",
	}

	return newSuiteWithP2PLimit(tmsOpts, 64<<20, topology.WithLegacyDLog()), selector
}

// newSuite returns a suite whose infrastructure runs the topology described by tmsOpts on chaguar.
func newSuite(tmsOpts common.Opts, topologyOpts ...topology.Option) *testSuite {
	return newSuiteWithP2PLimit(tmsOpts, 0, topologyOpts...)
}

// newSuiteWithP2PLimit returns a suite like newSuite and, when maxP2PMsgBytes > 0,
// raises fsc.p2p.maxRecvMsgSize and fsc.p2p.maxSendMsgSize in every generated node's
// core.yaml (needed when public parameters carry a migration proving key,
// which exceeds FSC's 10 MiB default P2P message limit).
func newSuiteWithP2PLimit(tmsOpts common.Opts, maxP2PMsgBytes int, topologyOpts ...topology.Option) *testSuite {
	ts := &testSuite{}
	ts.TestSuite = integration.NewTestSuite(func() (*integration.Infrastructure, error) {
		i, err := integration.New(StartPortZkatsnark(), "./testdata", topology.Topology(tmsOpts, topologyOpts...)...)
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
		if maxP2PMsgBytes > 0 {
			if err := raiseP2PMaxMessageSize(i.NWOCtx.RootDir(), maxP2PMsgBytes); err != nil {
				return nil, err
			}
		}
		ts.installer = tokenPlatformFactory

		return i, nil
	})

	return ts
}

func raiseP2PMaxMessageSize(rootDir string, maxBytes int) error {
	configs, err := filepath.Glob(filepath.Join(rootDir, "fsc", "nodes", "*", "core.yaml"))
	if err != nil {
		return err
	}
	const anchor = "    opts: {}"
	replacement := fmt.Sprintf("    maxRecvMsgSize: %d\n    maxSendMsgSize: %d\n%s", maxBytes, maxBytes, anchor)
	for _, path := range configs {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		updated := strings.Replace(string(raw), anchor, replacement, 1)
		if updated == string(raw) {
			return errors.Errorf("p2p anchor not found in %s", path)
		}
		if err := os.WriteFile(path, []byte(updated), 0o600); err != nil { //nolint:gosec // path comes from filepath.Glob under NWO rootDir
			return err
		}
	}

	return nil
}
