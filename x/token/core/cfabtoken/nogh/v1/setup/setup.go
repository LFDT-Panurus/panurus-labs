/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package setup defines the public parameters of the cfabtoken driver.
package setup

import (
	"bytes"
	stdjson "encoding/json"
	"io"

	"github.com/LFDT-Panurus/panurus/token/core"
	encoding "github.com/LFDT-Panurus/panurus/token/core/common/encoding/pp"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1/pp"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// DriverName is the name of the cfabtoken driver.
	DriverName = driver.TokenDriverName("cfabtoken")
	// ProtocolV1 is the v1 version.
	ProtocolV1 = driver.TokenDriverVersion(1)
	// DefaultPrecision is the default quantity precision.
	DefaultPrecision = uint64(64)
)

// PublicParams are the public parameters of cfabtoken.
type PublicParams struct {
	// DriverName is the name of the token driver.
	DriverName driver.TokenDriverName
	// DriverVersion is the version of the token driver.
	DriverVersion driver.TokenDriverVersion
	// QuantityPrecision is the precision of token quantities.
	QuantityPrecision uint64
	// MaxToken is the maximum quantity a token can hold.
	MaxToken uint64
	// Auditor is the auditor identity.
	Auditor []byte
	// IssuerIDs are the authorized issuers.
	IssuerIDs []driver.Identity
	// ExtraData contains custom data.
	ExtraData driver.Extras
	// LegacyDLogPublicParams is the optional serialized ZKAT-DLOG (zkatdlognogh.v1) public parameters
	// whose commitment tokens (comm) can be spent or upgraded by this cfabtoken TMS.
	LegacyDLogPublicParams []byte
}

// serialized is the wire form of PublicParams.
type serialized struct {
	TokenDriverName        string            `json:"token_driver_name"`
	TokenDriverVersion     uint32            `json:"token_driver_version"`
	QuantityPrecision      uint64            `json:"quantity_precision"`
	MaxToken               uint64            `json:"max_token"`
	Auditor                []byte            `json:"auditor,omitempty"`
	Issuers                [][]byte          `json:"issuers,omitempty"`
	Metadata               map[string][]byte `json:"metadata,omitempty"`
	LegacyDLogPublicParams []byte            `json:"legacy_dlog_public_params,omitempty"`
}

// Setup returns public parameters with the given precision.
func Setup(precision uint64) (*PublicParams, error) {
	return NewWith(DriverName, ProtocolV1, precision)
}

// WithVersion is like Setup with an explicit version.
func WithVersion(precision uint64, version driver.TokenDriverVersion) (*PublicParams, error) {
	return NewWith(DriverName, version, precision)
}

// NewPublicParamsFromBytes deserializes raw into public parameters labeled with the given name and version.
func NewPublicParamsFromBytes(raw []byte, driverName driver.TokenDriverName, driverVersion driver.TokenDriverVersion) (*PublicParams, error) {
	params := &PublicParams{DriverName: driverName, DriverVersion: driverVersion}
	if err := params.Deserialize(raw); err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal public parameters")
	}

	return params, nil
}

// NewWith returns public parameters with the given driver name, version and precision.
func NewWith(driverName driver.TokenDriverName, driverVersion driver.TokenDriverVersion, precision uint64) (*PublicParams, error) {
	if precision > 64 {
		return nil, errors.Errorf("invalid precision [%d], must be smaller or equal than 64", precision)
	}
	if precision == 0 {
		return nil, errors.New("invalid precision, should be greater than 0")
	}

	return &PublicParams{
		DriverName:        driverName,
		DriverVersion:     driverVersion,
		QuantityPrecision: precision,
		MaxToken:          maxToken(precision),
		ExtraData:         driver.Extras{},
	}, nil
}

func maxToken(precision uint64) uint64 {
	if precision >= 64 {
		return ^uint64(0)
	}

	return uint64(1<<precision) - 1
}

// TokenDriverName returns the token driver name.
func (p *PublicParams) TokenDriverName() driver.TokenDriverName {
	return p.DriverName
}

// TokenDriverVersion returns the token driver version.
func (p *PublicParams) TokenDriverVersion() driver.TokenDriverVersion {
	return p.DriverVersion
}

// TokenDataHiding returns true: ledger tokens are commitments.
func (p *PublicParams) TokenDataHiding() bool {
	return true
}

// CertificationDriver returns the empty label: cfabtoken has no certification.
func (p *PublicParams) CertificationDriver() string {
	return ""
}

// GraphHiding returns false: actions are transparent.
func (p *PublicParams) GraphHiding() bool {
	return false
}

// MaxTokenValue returns the maximum value of a token.
func (p *PublicParams) MaxTokenValue() uint64 {
	return p.MaxToken
}

func (p *PublicParams) toSerialized() *serialized {
	issuers := make([][]byte, len(p.IssuerIDs))
	for i, id := range p.IssuerIDs {
		issuers[i] = id
	}

	return &serialized{
		TokenDriverName:        string(p.DriverName),
		TokenDriverVersion:     uint32(p.DriverVersion),
		QuantityPrecision:      p.QuantityPrecision,
		MaxToken:               p.MaxToken,
		Auditor:                p.Auditor,
		Issuers:                issuers,
		Metadata:               p.ExtraData,
		LegacyDLogPublicParams: p.LegacyDLogPublicParams,
	}
}

// Bytes marshals the public parameters.
func (p *PublicParams) Bytes() ([]byte, error) {
	raw, err := stdjson.Marshal(p.toSerialized())
	if err != nil {
		return nil, errors.Wrap(err, "failed to marshal public parameters")
	}

	return raw, nil
}

// FromBytes unmarshals the output of Bytes. It does not call Validate.
func (p *PublicParams) FromBytes(data []byte) error {
	// unknown fields are rejected: fields that are not public parameters of this driver (curve, generators) must not load
	dec := stdjson.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	s := &serialized{}
	if err := dec.Decode(s); err != nil {
		return errors.Wrap(err, "failed to unmarshal public parameters")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the public parameters")
	}
	// the inner name and version must agree with the receiver, which Deserialize checked against the identifier
	if p.DriverName != "" && string(p.DriverName) != s.TokenDriverName {
		return errors.Errorf("driver name [%s] does not match [%s]", s.TokenDriverName, p.DriverName)
	}
	if p.DriverVersion != 0 && uint32(p.DriverVersion) != s.TokenDriverVersion {
		return errors.Errorf("driver version [%d] does not match [%d]", s.TokenDriverVersion, p.DriverVersion)
	}
	p.DriverName = driver.TokenDriverName(s.TokenDriverName)
	p.DriverVersion = driver.TokenDriverVersion(s.TokenDriverVersion)
	p.QuantityPrecision = s.QuantityPrecision
	p.MaxToken = s.MaxToken
	p.Auditor = s.Auditor
	p.IssuerIDs = nil
	for _, id := range s.Issuers {
		p.IssuerIDs = append(p.IssuerIDs, id)
	}
	p.ExtraData = s.Metadata
	if p.ExtraData == nil {
		p.ExtraData = driver.Extras{}
	}
	p.LegacyDLogPublicParams = s.LegacyDLogPublicParams

	return nil
}

// Serialize marshals the public parameters wrapped with the driver identifier.
func (p *PublicParams) Serialize() ([]byte, error) {
	raw, err := p.Bytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize public parameters")
	}

	return encoding.Marshal(&pp.PublicParameters{
		Identifier: string(core.DriverIdentifier(p.DriverName, p.DriverVersion)),
		Raw:        raw,
	})
}

// Deserialize unmarshals the output of Serialize. The receiver's DriverName and DriverVersion must be set.
func (p *PublicParams) Deserialize(raw []byte) error {
	container, err := encoding.Unmarshal(raw)
	if err != nil {
		return errors.Wrapf(err, "failed to deserialize public parameters")
	}
	expectedID := string(core.DriverIdentifier(p.DriverName, p.DriverVersion))
	if container.Identifier != expectedID {
		return errors.Errorf("invalid identifier, expecting [%s], got [%s]", expectedID, container.Identifier)
	}

	return p.FromBytes(container.Raw)
}

// AuditorIdentity returns the auditor identity.
func (p *PublicParams) AuditorIdentity() driver.Identity {
	return p.Auditor
}

// AddAuditor sets the auditor.
func (p *PublicParams) AddAuditor(auditor driver.Identity) {
	p.Auditor = auditor
}

// AddIssuer appends an issuer.
func (p *PublicParams) AddIssuer(issuer driver.Identity) {
	p.IssuerIDs = append(p.IssuerIDs, issuer)
}

// SetIssuers replaces the issuers.
func (p *PublicParams) SetIssuers(ids []driver.Identity) {
	p.IssuerIDs = ids
}

// SetAuditors sets the auditor to ids[0]; only one auditor is supported.
// It fails, leaving the auditor untouched, if ids is empty or has more than one entry.
func (p *PublicParams) SetAuditors(ids []driver.Identity) error {
	if len(ids) == 0 {
		return errors.New("no auditor identities provided")
	}
	if len(ids) > 1 {
		return errors.Errorf("only one auditor is supported, got [%d]", len(ids))
	}
	p.Auditor = ids[0]

	return nil
}

// Auditors returns the authorized auditors.
func (p *PublicParams) Auditors() []driver.Identity {
	if len(p.Auditor) == 0 {
		return []driver.Identity{}
	}

	return []driver.Identity{p.Auditor}
}

// Issuers returns the authorized issuers.
func (p *PublicParams) Issuers() []driver.Identity {
	return p.IssuerIDs
}

// Precision returns the quantity precision.
func (p *PublicParams) Precision() uint64 {
	return p.QuantityPrecision
}

// Validate checks the public parameters. The issuer list may be empty (anyone can issue).
func (p *PublicParams) Validate() error {
	if p.QuantityPrecision > 64 {
		return errors.Errorf("invalid precision [%d], must be at most 64", p.QuantityPrecision)
	}
	if p.QuantityPrecision == 0 {
		return errors.New("invalid precision, must be greater than 0")
	}
	if p.MaxToken == 0 {
		return errors.New("invalid max token value, must be greater than 0")
	}
	if mt := maxToken(p.QuantityPrecision); p.MaxToken > mt {
		return errors.Errorf("max token value is invalid [%d]>[%d]", p.MaxToken, mt)
	}
	for i, id := range p.IssuerIDs {
		if id.IsNone() {
			return errors.Errorf("empty issuer identity at index [%d]", i)
		}
	}
	if len(p.LegacyDLogPublicParams) != 0 {
		if _, err := p.LegacyDLog(); err != nil {
			return err
		}
	}

	return nil
}

// String returns a JSON representation of the public parameters.
func (p *PublicParams) String() string {
	res, err := stdjson.MarshalIndent(p.toSerialized(), " ", "  ")
	if err != nil {
		return err.Error()
	}

	return string(res)
}

// Extras returns the extra data.
func (p *PublicParams) Extras() driver.Extras {
	return p.ExtraData
}
