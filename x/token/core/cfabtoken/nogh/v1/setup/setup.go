/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package setup defines the public parameters of the cfabtoken driver.
package setup

import (
	stdjson "encoding/json"
	"strconv"

	math "github.com/IBM/mathlib"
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
	// DefaultCurve is the curve used for the commitments.
	DefaultCurve = math.BN254

	// NumTokenGens is the number of token commitment generators (type, value, bf).
	NumTokenGens = 3
	// NumEIDGens is the number of eid commitment generators (eid, r).
	NumEIDGens = 2

	tokenGenLabel = "cfabtoken.token." //nolint:gosec // domain label, not a credential
	eidGenLabel   = "cfabtoken.eid."
)

// PublicParams are the public parameters of cfabtoken.
type PublicParams struct {
	// DriverName is the name of the token driver.
	DriverName driver.TokenDriverName
	// DriverVersion is the version of the token driver.
	DriverVersion driver.TokenDriverVersion
	// CurveID is the curve identifier of the commitment group.
	CurveID math.CurveID
	// TokenGens are the generators of the token commitment: type, value, bf.
	TokenGens []*math.G1
	// EIDGens are the generators of the eid commitment: eid, r.
	EIDGens []*math.G1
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
}

// serialized is the wire form of PublicParams.
type serialized struct {
	TokenDriverName    string            `json:"token_driver_name"`
	TokenDriverVersion uint32            `json:"token_driver_version"`
	Curve              uint64            `json:"curve"`
	TokenGens          [][]byte          `json:"token_gens"`
	EIDGens            [][]byte          `json:"eid_gens"`
	QuantityPrecision  uint64            `json:"quantity_precision"`
	MaxToken           uint64            `json:"max_token"`
	Auditor            []byte            `json:"auditor,omitempty"`
	Issuers            [][]byte          `json:"issuers,omitempty"`
	Metadata           map[string][]byte `json:"metadata,omitempty"`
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
	tokenGens, eidGens := deriveGenerators(math.Curves[DefaultCurve])

	return &PublicParams{
		DriverName:        driverName,
		DriverVersion:     driverVersion,
		CurveID:           DefaultCurve,
		TokenGens:         tokenGens,
		EIDGens:           eidGens,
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

func deriveGens(c *math.Curve, label string, n int) []*math.G1 {
	gens := make([]*math.G1, n)
	for i := range gens {
		gens[i] = c.HashToG1([]byte(label + strconv.Itoa(i)))
	}

	return gens
}

func deriveGenerators(c *math.Curve) (tokenGens, eidGens []*math.G1) {
	return deriveGens(c, tokenGenLabel, NumTokenGens), deriveGens(c, eidGenLabel, NumEIDGens)
}

// Curve returns the curve of the commitment group.
func (p *PublicParams) Curve() *math.Curve {
	return math.Curves[p.CurveID]
}

// TokenGenerators returns the generators (type, value, bf) of the token commitment.
func (p *PublicParams) TokenGenerators() []*math.G1 {
	return p.TokenGens
}

// EIDGenerators returns the generators (eid, r) of the eid commitment.
func (p *PublicParams) EIDGenerators() []*math.G1 {
	return p.EIDGens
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

func gensToBytes(gens []*math.G1) ([][]byte, error) {
	res := make([][]byte, len(gens))
	for i, g := range gens {
		if g == nil {
			return nil, errors.Errorf("nil generator at index [%d]", i)
		}
		res[i] = g.Bytes()
	}

	return res, nil
}

func gensFromBytes(c *math.Curve, raw [][]byte, n int, name string) ([]*math.G1, error) {
	if len(raw) != n {
		return nil, errors.Errorf("invalid number of %s generators, expected [%d], got [%d]", name, n, len(raw))
	}
	res := make([]*math.G1, n)
	for i, b := range raw {
		g, err := c.NewG1FromBytes(b)
		if err != nil {
			return nil, errors.Wrapf(err, "invalid %s generator at index [%d]", name, i)
		}
		res[i] = g
	}

	return res, nil
}

func (p *PublicParams) toSerialized() (*serialized, error) {
	tg, err := gensToBytes(p.TokenGens)
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize token generators")
	}
	eg, err := gensToBytes(p.EIDGens)
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize eid generators")
	}
	issuers := make([][]byte, len(p.IssuerIDs))
	for i, id := range p.IssuerIDs {
		issuers[i] = id
	}

	return &serialized{
		TokenDriverName:    string(p.DriverName),
		TokenDriverVersion: uint32(p.DriverVersion),
		Curve:              uint64(p.CurveID), //nolint:gosec // curve IDs are small and non-negative
		TokenGens:          tg,
		EIDGens:            eg,
		QuantityPrecision:  p.QuantityPrecision,
		MaxToken:           p.MaxToken,
		Auditor:            p.Auditor,
		Issuers:            issuers,
		Metadata:           p.ExtraData,
	}, nil
}

// Bytes marshals the public parameters.
func (p *PublicParams) Bytes() ([]byte, error) {
	s, err := p.toSerialized()
	if err != nil {
		return nil, err
	}
	raw, err := stdjson.Marshal(s)
	if err != nil {
		return nil, errors.Wrap(err, "failed to marshal public parameters")
	}

	return raw, nil
}

// FromBytes unmarshals the output of Bytes. It does not call Validate.
func (p *PublicParams) FromBytes(data []byte) error {
	s := &serialized{}
	if err := stdjson.Unmarshal(data, s); err != nil {
		return errors.Wrap(err, "failed to unmarshal public parameters")
	}
	if s.Curve != uint64(DefaultCurve) {
		return errors.Errorf("unsupported curve [%d], expected [%d]", s.Curve, DefaultCurve)
	}
	c := math.Curves[DefaultCurve]
	tg, err := gensFromBytes(c, s.TokenGens, NumTokenGens, "token")
	if err != nil {
		return err
	}
	eg, err := gensFromBytes(c, s.EIDGens, NumEIDGens, "eid")
	if err != nil {
		return err
	}
	p.DriverVersion = driver.TokenDriverVersion(s.TokenDriverVersion)
	p.CurveID = DefaultCurve
	p.TokenGens = tg
	p.EIDGens = eg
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
// It fails, leaving the auditor untouched, if ids is empty.
func (p *PublicParams) SetAuditors(ids []driver.Identity) error {
	if len(ids) == 0 {
		return errors.New("no auditor identities provided")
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
// It recomputes the generators and rejects any difference.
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
	if p.CurveID != DefaultCurve {
		return errors.Errorf("unsupported curve [%d], expected [%d]", p.CurveID, DefaultCurve)
	}
	tokenGens, eidGens := deriveGenerators(math.Curves[DefaultCurve])
	if err := compareGens(tokenGens, p.TokenGens, "token"); err != nil {
		return err
	}

	return compareGens(eidGens, p.EIDGens, "eid")
}

func compareGens(expected, got []*math.G1, name string) error {
	if len(expected) != len(got) {
		return errors.Errorf("invalid number of %s generators, expected [%d], got [%d]", name, len(expected), len(got))
	}
	for i := range expected {
		if got[i] == nil || !expected[i].Equals(got[i]) {
			return errors.Errorf("%s generator at index [%d] differs from the derived one", name, i)
		}
	}

	return nil
}

// String returns a JSON representation of the public parameters.
func (p *PublicParams) String() string {
	s, err := p.toSerialized()
	if err != nil {
		return err.Error()
	}
	res, err := stdjson.MarshalIndent(s, " ", "  ")
	if err != nil {
		return err.Error()
	}

	return string(res)
}

// Extras returns the extra data.
func (p *PublicParams) Extras() driver.Extras {
	return p.ExtraData
}
