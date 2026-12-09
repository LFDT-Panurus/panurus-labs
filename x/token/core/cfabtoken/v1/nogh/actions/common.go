/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package actions implements the issue and transfer actions of cfabtoken.
// Actions are transparent: they carry the token openings. The ledger form of an
// output (owner and commitment) is what Serialize returns.
package actions

import (
	"encoding/binary"
	"sort"

	math "github.com/IBM/mathlib"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/v1/nogh/token"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	tok "github.com/LFDT-Panurus/panurus/token/token"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// ProtocolV1 is the version of the action wire format.
	ProtocolV1 byte = 1
	// MaxFieldLength bounds any length-prefixed field of an action.
	MaxFieldLength = 1 << 20
)

// Typed errors returned when an action exceeds a configured resource limit.
var (
	// ErrTooManyInputs is returned when a transfer action spends more inputs than allowed.
	ErrTooManyInputs = errors.New("action exceeds maximum allowed number of inputs")
	// ErrTooManyOutputs is returned when an action has more outputs than allowed.
	ErrTooManyOutputs = errors.New("action exceeds maximum allowed number of outputs")
	// ErrTooManyMetadataEntries is returned when an action has more metadata entries than allowed.
	ErrTooManyMetadataEntries = errors.New("action exceeds maximum allowed number of metadata entries")
	// ErrMetadataKeyTooLarge is returned when a metadata key exceeds the configured limit.
	ErrMetadataKeyTooLarge = errors.New("action metadata key exceeds maximum allowed size")
	// ErrMetadataValueTooLarge is returned when a metadata value exceeds the configured limit.
	ErrMetadataValueTooLarge = errors.New("action metadata value exceeds maximum allowed size")
)

// config holds the deserialization settings shared by the actions.
type config struct {
	limits  *utils.ResourceLimits
	curveID math.CurveID
	curve   bool
}

func (c *config) setLimits(l utils.ResourceLimits) { c.limits = &l }

func (c *config) effectiveLimits() utils.ResourceLimits {
	if c.limits == nil {
		return utils.DefaultResourceLimits()
	}

	return *c.limits
}

func (c *config) setCurve(id math.CurveID) {
	c.curveID = id
	c.curve = true
}

func (c *config) effectiveCurve() math.CurveID {
	if !c.curve {
		return math.BN254
	}

	return c.curveID
}

func checkMetadataLimits(metadata map[string][]byte, maxEntries, maxKeyBytes, maxValueBytes int) error {
	if len(metadata) > maxEntries {
		return errors.Wrapf(ErrTooManyMetadataEntries, "limit [%d]", maxEntries)
	}
	for k, v := range metadata {
		if len(k) > maxKeyBytes {
			return errors.Wrapf(ErrMetadataKeyTooLarge, "limit [%d] bytes", maxKeyBytes)
		}
		if len(v) > maxValueBytes {
			return errors.Wrapf(ErrMetadataValueTooLarge, "limit [%d] bytes", maxValueBytes)
		}
	}

	return nil
}

// checkSameType checks that all the openings share one type.
func checkSameType(ops []*token.Opening) error {
	var typ tok.Type
	for i, op := range ops {
		if i == 0 {
			typ = op.Type

			continue
		}
		if op.Type != typ {
			return errors.Errorf("mixed token types: [%s] and [%s]", typ, op.Type)
		}
	}

	return nil
}

func appendBytes(out, b []byte) []byte {
	out = binary.BigEndian.AppendUint32(out, uint32(len(b))) // #nosec G115 -- bounded by callers

	return append(out, b...)
}

func appendMetadata(out []byte, m map[string][]byte) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out = binary.BigEndian.AppendUint32(out, uint32(len(keys))) // #nosec G115 -- bounded by limits
	for _, k := range keys {
		out = appendBytes(out, []byte(k))
		out = appendBytes(out, m[k])
	}

	return out
}

type reader struct{ b []byte }

func (r *reader) version() error {
	if len(r.b) < 1 {
		return errors.New("empty input")
	}
	if r.b[0] != ProtocolV1 {
		return errors.Errorf("invalid version, expected [%d], got [%d]", ProtocolV1, r.b[0])
	}
	r.b = r.b[1:]

	return nil
}

func (r *reader) u32() (uint32, error) {
	if len(r.b) < 4 {
		return 0, errors.New("truncated input")
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]

	return v, nil
}

func (r *reader) u64() (uint64, error) {
	if len(r.b) < 8 {
		return 0, errors.New("truncated input")
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]

	return v, nil
}

func (r *reader) bytes() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if n > MaxFieldLength {
		return nil, errors.Errorf("field too long [%d]", n)
	}
	if uint64(len(r.b)) < uint64(n) {
		return nil, errors.New("truncated input")
	}
	out := append([]byte(nil), r.b[:n]...)
	r.b = r.b[n:]

	return out, nil
}

// count reads an element count and checks it against max before any allocation.
func (r *reader) count(max int, tooMany error) (int, error) {
	n, err := r.u32()
	if err != nil {
		return 0, err
	}
	if uint64(n) > uint64(max) { //nolint:gosec // max is a non-negative limit
		return 0, errors.Wrapf(tooMany, "limit [%d]", max)
	}

	return int(n), nil
}

func (r *reader) metadata(l utils.ResourceLimits) (map[string][]byte, error) {
	n, err := r.count(l.MaxMetadataEntries, ErrTooManyMetadataEntries)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	m := make(map[string][]byte, n)
	for range n {
		k, err := r.bytes()
		if err != nil {
			return nil, errors.Wrap(err, "failed reading metadata key")
		}
		if len(k) > l.MaxMetadataKeyBytes {
			return nil, errors.Wrapf(ErrMetadataKeyTooLarge, "limit [%d] bytes", l.MaxMetadataKeyBytes)
		}
		v, err := r.bytes()
		if err != nil {
			return nil, errors.Wrap(err, "failed reading metadata value")
		}
		if len(v) > l.MaxMetadataValueBytes {
			return nil, errors.Wrapf(ErrMetadataValueTooLarge, "limit [%d] bytes", l.MaxMetadataValueBytes)
		}
		if _, dup := m[string(k)]; dup {
			return nil, errors.New("duplicate metadata key")
		}
		m[string(k)] = v
	}

	return m, nil
}

func (r *reader) done() error {
	if len(r.b) != 0 {
		return errors.Errorf("trailing bytes [%d]", len(r.b))
	}

	return nil
}
