/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/setup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/validator"
	"github.com/LFDT-Panurus/panurus/token/core"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// ValidatorDriver is the cfabtoken validator driver.
type ValidatorDriver struct {
	PublicParametersDeserializer
}

// NewValidatorDriver returns a new factory for the cfabtoken validator driver.
func NewValidatorDriver() core.NamedFactory[driver.ValidatorDriver] {
	return core.NamedFactory[driver.ValidatorDriver]{
		Name:   core.DriverIdentifier(setup.DriverName, setup.ProtocolV1),
		Driver: ValidatorDriver{},
	}
}

// NewValidator returns a validator for pp. The x509 owner CAs come from the extra data of pp.
func (d ValidatorDriver) NewValidator(pp driver.PublicParameters, limits utils.ResourceLimits) (driver.Validator, error) {
	if pp == nil {
		return nil, errors.New("nil public parameters")
	}
	if err := pp.Validate(); err != nil {
		return nil, errors.Wrapf(err, "failed validating public parameters")
	}
	ppp, ok := pp.(*setup.PublicParams)
	if !ok {
		return nil, errors.Errorf("invalid public parameters type [%T]", pp)
	}
	logger := logging.DriverLoggerFromPP("panurus.driver.cfabtoken", string(core.DriverIdentifierFromPP(pp)))

	return NewValidator(logger, ppp, limits)
}

// NewValidator returns a validator for pp whose owner deserializer trusts the owner CAs of pp.
func NewValidator(logger logging.Logger, pp *setup.PublicParams, limits utils.ResourceLimits) (driver.Validator, error) {
	cas, err := OwnerCAsFromPP(pp)
	if err != nil {
		return nil, err
	}
	des, err := NewDeserializer(pp, cas)
	if err != nil {
		return nil, err
	}

	return validator.NewValidator(logger, pp, des, limits, nil, nil, nil), nil
}
