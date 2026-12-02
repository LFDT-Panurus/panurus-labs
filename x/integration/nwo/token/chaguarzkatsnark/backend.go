/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package chaguarzkatsnark adapts the Panurus Chaguar backend to the ZKAT-SNARK test topologies.
package chaguarzkatsnark

import (
	"github.com/LFDT-Panurus/panurus/integration/nwo/token/chaguar"
	tokentopology "github.com/LFDT-Panurus/panurus/integration/nwo/token/topology"
)

// Backend wraps the Panurus Chaguar backend and skips transient TMSs, as the Fabric chaincode
// backend does. A transient TMS shares the namespace of a non-transient one and only carries public
// parameters that a test installs later with UpdatePublicParams (for example, in the upgrade tests).
type Backend struct {
	*chaguar.Backend
}

// NewBackend returns a Backend that delegates to the passed Chaguar backend.
func NewBackend(b *chaguar.Backend) *Backend {
	return &Backend{Backend: b}
}

// PrepareNamespace adds the token namespace of the passed TMS to its backend topology. It does nothing
// for a transient TMS.
func (b *Backend) PrepareNamespace(tms *tokentopology.TMS) {
	if tms.Transient {
		return
	}
	b.Backend.PrepareNamespace(tms)
}

// InstallPublicParams records the public parameters of the passed TMS for installation. It records
// nothing for a transient TMS.
func (b *Backend) InstallPublicParams(tms *tokentopology.TMS, ppRaw []byte) error {
	if tms.Transient {
		return nil
	}

	return b.Backend.InstallPublicParams(tms, ppRaw)
}
