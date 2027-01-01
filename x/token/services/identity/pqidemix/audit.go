/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"bytes"
	"context"
	"encoding/binary"
	"runtime"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// AuditInfoVersionV1 is the only supported version of AuditInfo.
	AuditInfoVersionV1 = 1

	// maxAuditInfoLen bounds the size of an audit info before parsing it: the
	// binary encoding is ~43 KB (under Panurus's 50,000-byte MaxAuditInfoLength)
	// and legacy base64-JSON encoding is ~57-72 KB for Profile128.
	maxAuditInfoLen = 1 << 17

	auditInfoBinaryHeaderLen = 4 + 4 + 1 + 1 // magic + version + profile_id + ephem_alg_id
)

var auditInfoBinaryMagic = [4]byte{'P', 'Q', 'A', 'I'}

// AuditInfo lets an auditor learn the enrollment id and the revocation handle
// behind a pseudonym nymEID, and check them.
//
// Option 1 (Alice key recovery): OpeningEID is carried in the clear so that
// after key loss, Alice can obtain a new credential for the same EID (with a
// fresh revocation handle RH') and call KeyManager.Identity(ctx, oldAuditInfo)
// to derive a fresh ephemeral keypair and presentation bound to the exact same
// nymEID. A standalone auditor (holding no issuer credential) cannot sign under
// nymEID; see docs/services/identity-pqidemix-performance-design.md §3.2 for the
// malicious-issuer and revocation-binding trust boundaries.
//
// AuditInfo has no Match method on purpose: matching an identity needs the
// issuer public key to check the presentation. Use Deserializer.MatchIdentity
// or Deserializer.GetAuditInfoMatcher.
type AuditInfo struct {
	Version    int    `json:"version"`
	ProfileID  uint8  `json:"profile_id"`
	EphemAlgID uint8  `json:"ephem_alg_id"`
	EID        string `json:"eid"`
	RH         string `json:"rh"`
	// NymEID is the identity the audit info is for.
	NymEID []byte `json:"nym_eid"`
	// NymRH is the commitment to the revocation handle.
	NymRH []byte `json:"nym_rh"`
	// OpeningEID opens NymEID to the enrollment id.
	OpeningEID []byte `json:"opening_eid"`
	// OpeningRH opens NymRH to the revocation handle.
	OpeningRH []byte `json:"opening_rh"`
	// EPK is the ephemeral public key bound into Pres.
	EPK []byte `json:"epk"`
	// Pres is the presentation generated with the pseudonym.
	Pres []byte `json:"pres"`
}

// Bytes serializes the audit info in the compact canonical binary format
// (~43 KB for Profile128, staying below Panurus's 50,000-byte audit info limit).
func (a *AuditInfo) Bytes() ([]byte, error) {
	return marshalAuditInfoBinary(a)
}

func marshalAuditInfoBinary(a *AuditInfo) ([]byte, error) {
	if a == nil {
		return nil, errors.New("nil audit info")
	}
	if a.Version < 0 || a.Version > 0xffffffff {
		return nil, errors.Errorf("invalid audit info version [%d]", a.Version)
	}
	total := auditInfoBinaryHeaderLen + 8*4 +
		len(a.EID) + len(a.RH) +
		len(a.NymEID) + len(a.NymRH) +
		len(a.OpeningEID) + len(a.OpeningRH) +
		len(a.EPK) + len(a.Pres)
	if total > maxAuditInfoLen {
		return nil, errors.Errorf("audit info too large [%d]", total)
	}
	dst := make([]byte, 0, total)
	dst = append(dst, auditInfoBinaryMagic[:]...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(a.Version))
	dst = append(dst, a.ProfileID, a.EphemAlgID)
	dst = appendLenPrefixedString(dst, a.EID)
	dst = appendLenPrefixedString(dst, a.RH)
	dst = appendLenPrefixedBytes(dst, a.NymEID)
	dst = appendLenPrefixedBytes(dst, a.NymRH)
	dst = appendLenPrefixedBytes(dst, a.OpeningEID)
	dst = appendLenPrefixedBytes(dst, a.OpeningRH)
	dst = appendLenPrefixedBytes(dst, a.EPK)
	dst = appendLenPrefixedBytes(dst, a.Pres)

	return dst, nil
}

func appendLenPrefixedBytes(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b))) //nolint:gosec // caller bounds total <= maxAuditInfoLen

	return append(dst, b...)
}

func appendLenPrefixedString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // caller bounds total <= maxAuditInfoLen

	return append(dst, s...)
}

func isAuditInfoBinary(raw []byte) bool {
	return len(raw) >= 4 &&
		raw[0] == auditInfoBinaryMagic[0] &&
		raw[1] == auditInfoBinaryMagic[1] &&
		raw[2] == auditInfoBinaryMagic[2] &&
		raw[3] == auditInfoBinaryMagic[3]
}

func unmarshalAuditInfoBinaryInto(raw []byte, a *AuditInfo, scratch []byte) error {
	if len(raw) < auditInfoBinaryHeaderLen {
		return errors.New("truncated binary audit info header")
	}
	a.Version = int(binary.BigEndian.Uint32(raw[4:8]))
	a.ProfileID = raw[8]
	a.EphemAlgID = raw[9]

	off := auditInfoBinaryHeaderLen
	scratchUsed := 0
	readField := func() ([]byte, error) {
		if len(raw)-off < 4 {
			return nil, errors.New("truncated binary audit info field length")
		}
		n := int(binary.BigEndian.Uint32(raw[off : off+4]))
		off += 4
		if n < 0 || n > len(raw)-off {
			return nil, errors.New("truncated binary audit info field payload")
		}
		src := raw[off : off+n]
		off += n

		return src, nil
	}
	copyInto := func(src []byte) []byte {
		if len(src) == 0 {
			return []byte{}
		}
		if scratch != nil && scratchUsed+len(src) <= len(scratch) {
			dst := scratch[scratchUsed : scratchUsed+len(src)]
			copy(dst, src)
			scratchUsed += len(src)

			return dst
		}

		return bytes.Clone(src)
	}

	var err error
	var f []byte
	fail := func(err error) error {
		if scratchUsed > 0 {
			wipeBytes(scratch[:scratchUsed])
		}

		return err
	}

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.EID = string(f)

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.RH = string(f)

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.NymEID = copyInto(f)

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.NymRH = copyInto(f)

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.OpeningEID = copyInto(f)

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.OpeningRH = copyInto(f)

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.EPK = copyInto(f)

	if f, err = readField(); err != nil {
		return fail(err)
	}
	a.Pres = copyInto(f)

	if off != len(raw) {
		return fail(errors.New("trailing bytes in binary audit info"))
	}

	return nil
}

// EnrollmentID returns the enrollment id.
func (a *AuditInfo) EnrollmentID() string { return a.EID }

// RevocationHandle returns the revocation handle.
func (a *AuditInfo) RevocationHandle() string { return a.RH }

// Bounded free-list of scratch buffers for ephemeral AuditInfo decoding inside
// Deserializer.MatchIdentity, avoiding ~50 KB/op heap allocations under
// parallel verification. Opening bytes are wiped before returning to the pool.
var auditDecodeScratchCh = make(chan []byte, min(max(runtime.GOMAXPROCS(0), 1), 64))

func getAuditDecodeScratch() []byte {
	select {
	case b := <-auditDecodeScratchCh:
		return b
	default:
		return make([]byte, 65536)
	}
}

func putAuditDecodeScratch(b []byte) {
	select {
	case auditDecodeScratchCh <- b:
	default:
	}
}

func deserializeAuditInfoInto(raw []byte, a *AuditInfo, scratch []byte) error {
	if len(raw) == 0 || len(raw) > maxAuditInfoLen {
		return errors.Errorf("invalid audit info length [%d]", len(raw))
	}
	if isAuditInfoBinary(raw) {
		if err := unmarshalAuditInfoBinaryInto(raw, a, scratch); err != nil {
			return errors.Wrap(err, "failed to unmarshal audit info")
		}
	} else {
		if err := unmarshalAuditInfoCanonicalInto(raw, a, scratch); err != nil {
			return errors.Wrap(err, "failed to unmarshal audit info")
		}
	}
	if a.Version != AuditInfoVersionV1 {
		return errors.Errorf("unsupported audit info version [%d]", a.Version)
	}
	if err := ValidateProfileID(a.ProfileID); err != nil {
		return err
	}
	if err := ephem.ValidateAlgID(a.EphemAlgID); err != nil {
		return err
	}
	epkLen, err := ephem.PubKeyLen(a.EphemAlgID)
	if err != nil {
		return err
	}
	if len(a.EPK) != epkLen {
		return errors.Errorf("invalid ephemeral public key length [%d], expected [%d]", len(a.EPK), epkLen)
	}
	if len(a.NymEID) != maxNymLen || len(a.NymRH) != maxNymLen {
		return errors.New("invalid nym length")
	}
	if len(a.OpeningEID) != anoncreds.MaxLenOpening() || len(a.OpeningRH) != anoncreds.MaxLenOpening() {
		return errors.New("invalid opening length")
	}
	if len(a.Pres) == 0 || len(a.Pres) > anoncreds.MaxLenPres() {
		return errors.Errorf("invalid presentation length [%d]", len(a.Pres))
	}

	return nil
}

// DeserializeAuditInfo parses an audit info strictly: the input must be the
// canonical encoding Bytes produces (no unknown, duplicate or case-variant
// members, no trailing data), with valid version, profile/algorithm IDs, and
// exact field lengths. It does not check the audit info against any identity.
func DeserializeAuditInfo(raw []byte) (*AuditInfo, error) {
	a := &AuditInfo{}
	if err := deserializeAuditInfoInto(raw, a, nil); err != nil {
		return nil, err
	}

	return a, nil
}

// auditMatcher matches identities against an audit info under an issuer
// public key.
type auditMatcher struct {
	ai *AuditInfo
	pv *presVerifier
}

var _ driver.Matcher = (*auditMatcher)(nil)

// Match checks that id is the nymEID of the audit info, that the ephemeral
// algorithm is allowed by the verifier policy, that OpeningEID opens id to EID,
// that OpeningRH opens nymRH to RH, and that the presentation binds (id, nymRH)
// and EPK to a credential of the issuer.
func (m *auditMatcher) Match(_ context.Context, id []byte) error {
	if err := checkIdentity(id); err != nil {
		return errors.Wrap(err, "failed to deserialize identity")
	}
	if !bytes.Equal(id, m.ai.NymEID) {
		return errors.New("the audit info is for another identity")
	}
	if !m.pv.isAlgAllowed(m.ai.EphemAlgID) {
		return errors.Errorf("ephemeral algorithm [0x%02x] is not allowed by verifier policy", m.ai.EphemAlgID)
	}
	if !anoncreds.OpeningVerify(id, hashAttr(IdxEID, m.ai.EID), m.ai.OpeningEID) {
		return errors.New("enrollment id does not match the identity")
	}
	if !anoncreds.OpeningVerify(m.ai.NymRH, hashAttr(IdxRH, m.ai.RH), m.ai.OpeningRH) {
		return errors.New("revocation handle does not match the identity")
	}
	if err := m.pv.verifyPres(m.ai.ProfileID, m.ai.EphemAlgID, id, m.ai.NymRH, m.ai.EPK, m.ai.Pres); err != nil {
		return errors.Wrap(err, "the identity is not bound to a credential of the issuer")
	}

	return nil
}
