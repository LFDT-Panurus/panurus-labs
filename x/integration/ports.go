/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package integration holds the port ranges of the labs integration suites.
package integration

import (
	"github.com/hyperledger-labs/fabric-smart-client/integration"
)

// labsPortBase is the first port suite that the labs suites use. Panurus and FSC allocate their
// suites from FSC's BasePort upwards, one after the other, and stay below this index.
const labsPortBase = 60

const (
	// ZkatsnarkFungible is the port range of the ZKAT-SNARK fungible suite.
	ZkatsnarkFungible = integration.BasePort + integration.PortsPerSuite*(labsPortBase+iota)
	// CfabtokenFungible is the port range of the cfabtoken fungible suite.
	CfabtokenFungible
)
