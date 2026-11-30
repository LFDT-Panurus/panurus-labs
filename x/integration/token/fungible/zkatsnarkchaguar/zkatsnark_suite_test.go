/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package zkatsnarkchaguar

import (
	"testing"

	labsintegration "github.com/LFDT-Panurus/panurus-labs/x/integration"
	token2 "github.com/LFDT-Panurus/panurus/integration/token"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping test in short mode.")
	}

	RegisterFailHandler(Fail)
	RunSpecs(t, "EndToEnd Fungible (ZKAT-SNARK) Suite")
}

var _ = AfterSuite(token2.CleanupBuildArtifacts)

// StartPortZkatsnark returns the first port of the suite.
func StartPortZkatsnark() int {
	return labsintegration.ZkatsnarkFungible.StartPortForNode()
}
