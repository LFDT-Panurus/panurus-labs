/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/core"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// PPMFactory contains the static logic of the cfabtoken driver.
type PPMFactory struct{ ValidatorDriver }

// NewPPMFactory returns a new factory for the cfabtoken public parameters manager.
func NewPPMFactory() core.NamedFactory[driver.PPMFactory] {
	return core.NamedFactory[driver.PPMFactory]{
		Name:   core.DriverIdentifier(setup.DriverName, setup.ProtocolV1),
		Driver: &PPMFactory{},
	}
}

// NewPublicParametersManager returns a new cfabtoken public parameters manager for the passed public parameters.
func (d *PPMFactory) NewPublicParametersManager(params driver.PublicParameters) (driver.PublicParamsManager, error) {
	pp, ok := params.(*setup.PublicParams)
	if !ok {
		return nil, errors.Errorf("invalid public parameters type [%T]", params)
	}

	return common.NewPublicParamsManagerFromParams[*setup.PublicParams](pp)
}
