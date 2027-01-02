/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package topology

import (
	"fmt"

	tevm "github.com/LFDT-Panurus/panurus/integration/nwo/token/evm"

	cfabtokenplatform "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/cfabtoken"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/cfabtokenv1"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/generators/crypto/zkatsnarkv1"
	zkatsnarkplatform "github.com/LFDT-Panurus/panurus-labs/x/integration/nwo/token/zkatsnark"
	auditor2 "github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/sdk/auditor"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/sdk/endorser"
	issuer2 "github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/sdk/issuer"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/token/fungible/sdk/party"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token"
	fabric2 "github.com/LFDT-Panurus/panurus/integration/nwo/token/fabric"
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/generators/crypto/zkatdlognoghv1"
	ttopology "github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
	token2 "github.com/LFDT-Panurus/panurus/integration/token"
	"github.com/LFDT-Panurus/panurus/integration/token/common"
	endorsementfsc "github.com/LFDT-Panurus/panurus/token/services/network/fabric/endorsement/fsc"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/api"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/chaguar"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fabric"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/fsc/node"
	"github.com/hyperledger-labs/fabric-smart-client/integration/nwo/monitoring"
	"github.com/hyperledger-labs/fabric-smart-client/platform/view/services/tracing"
)

// Option customizes the token topology and its default TMS.
type Option func(tokenTopology *token.Topology, tms *ttopology.TMS)

// PQIdemixMaxSignatureBytes and PQIdemixMaxRequestBytes are the validation limits of a topology with pqidemix
// owners: a pqidemix signature is about 43 KiB, over the default 4 KiB, and a request carries one per input.
// TransparentProofMaxProofBytes, TransparentProofMaxActionBytes, and TransparentProofMaxRequestBytes raise
// proof/action/request caps for transparent backends such as binius64 (~200-206 KiB proofs, up to 2 MiB cap).
const (
	PQIdemixMaxSignatureBytes       = 128 << 10
	PQIdemixMaxRequestBytes         = 4 << 20
	TransparentProofMaxProofBytes   = 4 << 20
	TransparentProofMaxActionBytes  = 16 << 20
	TransparentProofMaxRequestBytes = 16 << 20
)

// WithBinius64 configures the default ZKAT-SNARK TMS to use the transparent pure-Go
// binius64 proof system with sha256-binius commitments and raises validation limits
// so Binius64+1 proofs and pqidemix signatures fit. A zero whirLogInvRate selects the
// default BaseFold inverse rate (3, rho = 1/8).
func WithBinius64(whirLogInvRate int) Option {
	return func(tokenTopology *token.Topology, tms *ttopology.TMS) {
		zkatsnarkv1.WithProofSystem(tms, setup.ProofSystemBinius64)
		zkatsnarkv1.WithCommitmentScheme(tms, setup.CommitmentSHA256Binius)
		if whirLogInvRate != 0 {
			zkatsnarkv1.WithWHIRLogInvRate(tms, whirLogInvRate)
		}
		tokenTopology.SetValidationLimits(utils.ResourceLimits{
			MaxSignatureBytes: PQIdemixMaxSignatureBytes,
			MaxProofBytes:     TransparentProofMaxProofBytes,
			MaxActionBytes:    TransparentProofMaxActionBytes,
			MaxRequestBytes:   TransparentProofMaxRequestBytes,
		})
	}
}

// WithPQIdemixOwners makes the owner wallets of the default TMS pqidemix (post-quantum) wallets, and raises
// the validation limits of every node so that their signatures fit. It only applies to the ZKAT-SNARK driver.
func WithPQIdemixOwners() Option {
	return func(tokenTopology *token.Topology, tms *ttopology.TMS) {
		zkatsnarkv1.WithPQIdemixOwners(tms)
		tokenTopology.SetValidationLimits(utils.ResourceLimits{
			MaxSignatureBytes: PQIdemixMaxSignatureBytes,
			MaxRequestBytes:   PQIdemixMaxRequestBytes,
		})
	}
}

// WithLegacyDLog notifies the extra ZKAT-SNARK TMS to embed the default TMS's
// ZKAT-DLOG public parameters and generate migration keys.
func WithLegacyDLog() Option {
	return func(tokenTopology *token.Topology, _ *ttopology.TMS) {
		for _, t := range tokenTopology.TMSs {
			if t.Transient && t.Driver == zkatsnarkv1.DriverIdentifier {
				zkatsnarkv1.WithLegacyDLog(t)
			}
		}
	}
}

// Topology returns the topologies of the fungible integration tests, configured by opts.
func Topology(opts common.Opts, options ...Option) []api.Topology {
	// the token topology rejects drivers it does not know
	zkatsnarkplatform.Register()
	cfabtokenplatform.Register()

	orgs := opts.Orgs
	if len(orgs) == 0 {
		orgs = []string{"Org1", "Org2"}
	}

	backendTopology, backendChannel := newBackendTopology(opts.Backend, orgs)

	// FSC
	fscTopology := fsc.NewTopology()
	fscTopology.P2PCommunicationType = opts.CommType
	fscTopology.WebEnabled = opts.WebEnabled
	if opts.Monitoring {
		fscTopology.EnablePrometheusMetrics()
		fscTopology.EnableTracing(tracing.File)
	}
	fscTopology.SetLogging(token2.RunnerDebug(opts.FSCLogSpec), "")

	issuer, auditor := addNodes(fscTopology, opts)
	endorserIDs := addEndorsers(fscTopology, opts, orgs)

	tokenTopology := token.NewTopology()
	tokenTopology.TokenSelector = opts.TokenSelector
	tms := tokenTopology.AddTMS(fscTopology.ListNodes(), backendTopology, backendChannel, opts.DefaultTMSOpts.TokenSDKDriver)
	configureDefaultTMS(tms, opts, orgs, endorserIDs)
	nodeList := fscTopology.ListNodes()

	if !opts.NoAuditor {
		tms.AddAuditor(auditor)
	}
	tms.AddIssuer(issuer)
	tms.AddIssuerByID("issuer.id1")

	if len(opts.SDKs) > 0 {
		addSDKs(fscTopology, opts, endorserIDs)
	}

	// any extra TMS
	for _, tmsOpts := range opts.ExtraTMSs {
		tms := tokenTopology.AddTMS(nodeList, backendTopology, backendChannel, tmsOpts.TokenSDKDriver)
		configureExtraTMS(tms, tmsOpts, opts, endorserIDs)
		if !opts.NoAuditor {
			tms.AddAuditor(auditor)
		}
		tms.AddIssuer(issuer)
		tms.AddIssuerByID("issuer.id1")
	}
	for _, option := range options {
		option(tokenTopology, tms)
	}
	// ZKAT-SNARK natively uses pqidemix owner wallets (~43 KiB signatures), so
	// automatically raise validation limits when any TMS runs zkatsnark and no
	// custom limits were explicitly configured.
	if tokenTopology.ValidationLimits == nil {
		for _, candidate := range tokenTopology.TMSs {
			if candidate.Driver == zkatsnarkv1.DriverIdentifier {
				tokenTopology.SetValidationLimits(utils.ResourceLimits{
					MaxSignatureBytes: PQIdemixMaxSignatureBytes,
					MaxRequestBytes:   PQIdemixMaxRequestBytes,
				})

				break
			}
		}
	}

	if opts.Monitoring {
		monitoringTopology := monitoring.NewTopology()
		// monitoringTopology.EnableHyperledgerExplorer()
		monitoringTopology.EnablePrometheusGrafana()

		return []api.Topology{
			backendTopology, tokenTopology, fscTopology,
			monitoringTopology,
		}
	}

	return []api.Topology{backendTopology, tokenTopology, fscTopology}
}

// newBackendTopology returns the ledger topology for the given backend, and the channel the
// token namespace lives on (empty for backends without channels).
//
//nolint:ireturn // the backend type is picked at runtime; callers only need api.Topology
func newBackendTopology(backend string, orgs []string) (api.Topology, string) {
	switch backend {
	case "fabric":
		fabricTopology := fabric.NewDefaultTopology()
		fabricTopology.EnableIdemix()
		fabricTopology.AddOrganizationsByName(orgs...)
		fabricTopology.SetNamespaceApproverOrgs(orgs[0])

		return fabricTopology, fabricTopology.Channels[0].Name
	case chaguar.PlatformName:
		chaguarTopology := chaguar.NewDefaultTopology()
		chaguarTopology.EnableIdemix()
		chaguarTopology.AddOrganizationsByName(orgs...)
		chaguarTopology.SetNamespaceApproverOrgs(orgs[0])

		return chaguarTopology, chaguarTopology.Channels[0].Name
	case tevm.TopologyName:
		// An EVM network has no organizations or channels to describe: what a node needs to reach the
		// chain is generated with the network and handed to it in its token configuration.
		return tevm.NewTopology(), ""
	case tevm.GatewayTopologyName:
		// Same shape as the EVM backend; the topology type routes to the gateway handler, not Besu.
		return tevm.NewGatewayTopology(), ""
	default:
		panic("unknown backend: " + backend)
	}
}

// addNodes adds the issuer, auditor and party nodes to the FSC topology, and returns the
// issuer and auditor nodes (the same node when the auditor acts as issuer).
func addNodes(fscTopology *fsc.Topology, opts common.Opts) (issuer, auditor *node.Node) {
	issuer = fscTopology.AddNodeByName("issuer").AddOptions(
		fabric.WithOrganization("Org1"),
		fabric.WithAnonymousIdentity(),
		token.WithDefaultIssuerIdentity(opts.HSM),
		token.WithIssuerIdentity("issuer.id1", opts.HSM),
		token.WithDefaultOwnerIdentity(),
		token.WithOwnerIdentity("issuer.owner"),
	)
	if opts.HSM {
		issuer.AddOptions(fabric.WithDefaultIdentityByHSM())
	}
	issuer.AddOptions(opts.ReplicationOpts.For("issuer")...)

	newIssuer := fscTopology.AddNodeByName("newIssuer").AddOptions(
		fabric.WithOrganization("Org1"),
		fabric.WithAnonymousIdentity(),
		token.WithDefaultIssuerIdentity(opts.HSM),
		token.WithIssuerIdentity("newIssuer.id1", opts.HSM),
		token.WithDefaultOwnerIdentity(),
		token.WithOwnerIdentity("newIssuer.owner"),
	)
	newIssuer.AddOptions(opts.ReplicationOpts.For("newIssuer")...)

	if opts.AuditorAsIssuer {
		issuer.AddOptions(
			token.WithAuditorIdentity(opts.HSM),
			fsc.WithAlias("auditor"),
		)
		auditor = issuer
		newIssuer.AddOptions(
			token.WithAuditorIdentity(opts.HSM),
			fsc.WithAlias("auditor"),
		)
	} else {
		auditor = fscTopology.AddNodeByName("auditor").AddOptions(
			fabric.WithOrganization("Org1"),
			fabric.WithAnonymousIdentity(),
			token.WithAuditorIdentity(opts.HSM),
		)
		auditor.AddOptions(opts.ReplicationOpts.For("auditor")...)
	}
	newAuditor := fscTopology.AddNodeByName("newAuditor").AddOptions(
		fabric.WithOrganization("Org1"),
		token.WithAuditorIdentity(opts.HSM),
	)
	newAuditor.AddOptions(opts.ReplicationOpts.For("newAuditor")...)

	alice := fscTopology.AddNodeByName("alice").AddOptions(
		fabric.WithOrganization("Org2"),
		fabric.WithAnonymousIdentity(),
		token.WithOwnerIdentity("alice.id1"),
		token.WithRemoteOwnerIdentity("alice_remote"),
		token.WithRemoteOwnerIdentity("alice_remote_2"),
	)
	alice.AddOptions(opts.ReplicationOpts.For("alice")...)

	bob := fscTopology.AddNodeByName("bob").AddOptions(
		fabric.WithOrganization("Org2"),
		fabric.WithAnonymousIdentity(),
		token.WithDefaultOwnerIdentity(),
		token.WithOwnerIdentity("bob.id1"),
		token.WithRemoteOwnerIdentity("bob_remote"),
	)
	bob.AddOptions(opts.ReplicationOpts.For("bob")...)

	charlie := fscTopology.AddNodeByName("charlie").AddOptions(
		fabric.WithOrganization("Org2"),
		fabric.WithAnonymousIdentity(),
		token.WithDefaultOwnerIdentity(),
		token.WithOwnerIdentity("charlie.id1"),
	)
	charlie.AddOptions(opts.ReplicationOpts.For("charlie")...)

	manager := fscTopology.AddNodeByName("manager").AddOptions(
		fabric.WithOrganization("Org2"),
		fabric.WithAnonymousIdentity(),
		token.WithDefaultOwnerIdentity(),
		token.WithOwnerIdentity("manager.id1"),
		token.WithOwnerIdentity("manager.id2"),
		token.WithOwnerIdentity("manager.id3"),
	)
	manager.AddOptions(opts.ReplicationOpts.For("manager")...)

	if opts.KeystoreGrowthCacheSize > 0 {
		// Its owner wallets are registered at runtime, so nothing touches a default wallet.
		dan := fscTopology.AddNodeByName(common.KeystoreGrowthNode).AddOptions(
			fabric.WithOrganization("Org2"),
			fabric.WithAnonymousIdentity(),
			token.WithDefaultCacheSize(opts.KeystoreGrowthCacheSize),
			token.WithStorageCleanupDisabled(),
		)
		dan.AddOptions(opts.ReplicationOpts.For(common.KeystoreGrowthNode)...)
	}

	return issuer, auditor
}

// addEndorsers adds the FSC endorser nodes when FSC-based endorsement is enabled, and returns
// their IDs.
func addEndorsers(fscTopology *fsc.Topology, opts common.Opts, orgs []string) []string {
	if !opts.FSCBasedEndorsement {
		return nil
	}

	var endorserIDs []string
	if opts.FSCEndorsementPolicyType == endorsementfsc.NamespacePolicy {
		// one endorser per org, so that the namespace endorsement policy can pick a
		// satisfying subset of endorsers across different MSPs
		for i, org := range orgs {
			endorserTemplate := fscTopology.NewTemplate("endorser")
			endorserTemplate.AddOptions(
				fabric.WithOrganization(org),
				fabric2.WithEndorserRole(),
			)
			endorserID := fmt.Sprintf("endorser-%d", i+1)
			fscTopology.AddNodeFromTemplate(endorserID, endorserTemplate).AddOptions(opts.ReplicationOpts.For(endorserID)...)
			endorserIDs = append(endorserIDs, endorserID)
		}

		return endorserIDs
	}

	endorserTemplate := fscTopology.NewTemplate("endorser")
	endorserTemplate.AddOptions(
		fabric.WithOrganization(orgs[0]),
		fabric2.WithEndorserRole(),
	)
	fscTopology.AddNodeFromTemplate("endorser-1", endorserTemplate).AddOptions(opts.ReplicationOpts.For("endorser-1")...)
	endorserIDs = append(endorserIDs, "endorser-1")
	if opts.Backend != chaguar.PlatformName {
		fscTopology.AddNodeFromTemplate("endorser-2", endorserTemplate).AddOptions(opts.ReplicationOpts.For("endorser-2")...)
		fscTopology.AddNodeFromTemplate("endorser-3", endorserTemplate).AddOptions(opts.ReplicationOpts.For("endorser-3")...)
		endorserIDs = append(endorserIDs, "endorser-2", "endorser-3")
	}

	return endorserIDs
}

// setDefaultParams applies the driver options and the public parameters generation arguments of the
// default TMS. Panurus SetDefaultParams does not know the ZKAT-SNARK and cfabtoken drivers and fails
// for them, so those drivers are handled here.
func setDefaultParams(tms *ttopology.TMS, opts common.TMSOpts) {
	if opts.TokenSDKDriver == cfabtokenv1.DriverIdentifier {
		// cfabtoken has no driver options: its owners are x509 wallets
		if len(opts.PublicParamsGenArgs) != 0 {
			tms.SetTokenGenPublicParams(opts.PublicParamsGenArgs...)
		} else {
			// max token value is 2^16
			tms.SetTokenGenPublicParams("16")
		}

		return
	}
	if opts.TokenSDKDriver != zkatsnarkv1.DriverIdentifier {
		common.SetDefaultParams(tms, opts)

		return
	}
	if opts.Aries {
		zkatsnarkv1.WithAries(tms)
	}
	if len(opts.PublicParamsGenArgs) != 0 {
		tms.SetTokenGenPublicParams(opts.PublicParamsGenArgs...)
	} else {
		// max token value is 2^16
		tms.SetTokenGenPublicParams("16")
	}
}

// configureDefaultTMS applies the namespace, public parameters, CA and endorsement settings to
// the default TMS.
func configureDefaultTMS(tms *ttopology.TMS, opts common.Opts, orgs []string, endorserIDs []string) {
	tms.SetNamespace("token_chaincode")
	setDefaultParams(tms, opts.DefaultTMSOpts)
	if !opts.DefaultTMSOpts.Aries {
		// Enable Fabric-CA
		fabric2.WithFabricCA(tms)
	}
	if opts.FSCBasedEndorsement {
		fabric2.WithFSCEndorsers(tms, endorserIDs...)
		if len(opts.FSCEndorsementPolicyType) > 0 {
			fabric2.WithFSCEndorsementPolicyType(tms, opts.FSCEndorsementPolicyType)
		}
	}
	if len(opts.NamespacePolicy) > 0 {
		fabric2.WithNamespacePolicy(tms, opts.NamespacePolicy)
	}
	if opts.EndorsersFromOwnOrg {
		fabric2.WithEndorsersFromOwnOrg(tms)
	}
	// The token chaincode is hosted by Org1 alone unless the namespace endorsement policy
	// spans more organizations: a policy naming an org whose peers do not host the
	// chaincode can never be satisfied.
	if opts.FSCEndorsementPolicyType == endorsementfsc.NamespacePolicy || len(opts.NamespacePolicy) > 0 {
		fabric2.SetOrgs(tms, orgs...)
	} else {
		fabric2.SetOrgs(tms, "Org1")
	}
}

// addSDKs installs the business SDKs on each node by role, then registers the remaining SDKs on
// every node.
func addSDKs(fscTopology *fsc.Topology, opts common.Opts, endorserIDs []string) {
	// auditors
	for _, node := range fscTopology.ListNodes("auditor", "newAuditor") {
		node.AddSDKWithBase(opts.SDKs[0], &auditor2.SDK{})
	}

	// issuers
	for _, node := range fscTopology.ListNodes("issuer", "newIssuer") {
		if opts.AuditorAsIssuer {
			node.AddSDKWithBase(opts.SDKs[0], &issuer2.SDK{}, &auditor2.SDK{})
		} else {
			node.AddSDKWithBase(opts.SDKs[0], &issuer2.SDK{})
		}
	}

	// parties
	for _, node := range fscTopology.ListNodes("alice", "bob", "charlie", "manager", common.KeystoreGrowthNode) {
		node.AddSDKWithBase(opts.SDKs[0], &party.SDK{})
	}

	// endorsers
	if opts.FSCBasedEndorsement {
		for _, node := range fscTopology.ListNodes(endorserIDs...) {
			node.AddSDKWithBase(opts.SDKs[0], &endorser.SDK{})
		}
	}

	// add the rest of Panuruss
	for i := 1; i < len(opts.SDKs); i++ {
		fscTopology.AddSDK(opts.SDKs[i])
	}
}

// configureExtraTMS applies the alias, namespace, driver options and public parameters of an
// extra TMS.
func configureExtraTMS(tms *ttopology.TMS, tmsOpts common.TMSOpts, opts common.Opts, endorserIDs []string) {
	tms.Alias = tmsOpts.Alias
	tms.Namespace = "token_chaincode"
	tms.Transient = true
	if tmsOpts.Aries {
		if tmsOpts.TokenSDKDriver == zkatsnarkv1.DriverIdentifier {
			zkatsnarkv1.WithAries(tms)
		} else {
			zkatdlognoghv1.WithAries(tms)
		}
	}
	if tmsOpts.CSP {
		zkatdlognoghv1.WithCSP(tms)
	}
	tms.SetTokenGenPublicParams(tmsOpts.PublicParamsGenArgs...)
	// The extra TMS shares the TMS ID of the default one, and their configuration extensions are
	// deep-merged into the same node configuration: without the same endorsement settings, the
	// extra TMS would wipe the default TMS's fsc_endorsement block.
	if opts.FSCBasedEndorsement {
		fabric2.WithFSCEndorsers(tms, endorserIDs...)
		if len(opts.FSCEndorsementPolicyType) > 0 {
			fabric2.WithFSCEndorsementPolicyType(tms, opts.FSCEndorsementPolicyType)
		}
	}
	if len(opts.NamespacePolicy) > 0 {
		fabric2.WithNamespacePolicy(tms, opts.NamespacePolicy)
	}
	if opts.EndorsersFromOwnOrg {
		fabric2.WithEndorsersFromOwnOrg(tms)
	}
}
