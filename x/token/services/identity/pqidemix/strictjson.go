/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"hash"
	"slices"
	"strconv"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// strictUnmarshal decodes raw into v and rejects what encoding/json accepts
// silently: unknown members, members whose name differs from the field name
// only by case, duplicate members, invalid UTF-8 and any data (including
// closing delimiters) after the top-level value.
func strictUnmarshal(raw []byte, v any) error {
	// encoding/json/v2 matches member names case-sensitively and rejects
	// duplicate names and trailing data by default
	return jsonv2.Unmarshal(raw, v, jsonv2.RejectUnknownMembers(true))
}

// canonicalUnmarshal is strictUnmarshal, plus the check that raw is exactly
// the encoding json.Marshal produces for the decoded value. It is meant for
// machine-produced encodings, so that every value has a single encoding.
func canonicalUnmarshal(raw []byte, v any) error {
	if err := strictUnmarshal(raw, v); err != nil {
		return err
	}
	again, err := json.Marshal(v)
	if err != nil {
		return errors.Wrap(err, "failed to re-encode")
	}
	if !bytes.Equal(again, raw) {
		return errors.New("non-canonical encoding")
	}

	return nil
}

// consumeJSONPrefix checks that raw[off:] starts with prefix and advances off.
func consumeJSONPrefix(raw []byte, off int, prefix string) (int, bool) {
	if off+len(prefix) > len(raw) {
		return 0, false
	}
	for i := range len(prefix) {
		if raw[off+i] != prefix[i] {
			return 0, false
		}
	}

	return off + len(prefix), true
}

// parseJSONUint8 parses a canonical non-negative decimal integer in [0, 255].
func parseJSONUint8(raw []byte, off int) (uint8, int, bool) {
	if off >= len(raw) {
		return 0, 0, false
	}
	c := raw[off]
	if c < '0' || c > '9' {
		return 0, 0, false
	}
	if c == '0' {
		// Canonical JSON forbids leading zeros.
		if off+1 < len(raw) && raw[off+1] >= '0' && raw[off+1] <= '9' {
			return 0, 0, false
		}

		return 0, off + 1, true
	}
	v := int(c - '0')
	off++
	for off < len(raw) && raw[off] >= '0' && raw[off] <= '9' {
		v = v*10 + int(raw[off]-'0')
		if v > 255 {
			return 0, 0, false
		}
		off++
	}

	return uint8(v), off, true
}

// parseJSONSimpleString parses a quoted JSON string containing only printable
// ASCII characters that encoding/json.Marshal emits verbatim (no escapes, no
// HTML-escaped <, >, &). Returns ok=false if escaping or non-ASCII is present
// so callers can fall back to canonicalUnmarshal.
func parseJSONSimpleString(raw []byte, off int) (string, int, bool) {
	if off >= len(raw) || raw[off] != '"' {
		return "", 0, false
	}
	off++
	start := off
	for off < len(raw) {
		b := raw[off]
		if b == '"' {
			return string(raw[start:off]), off + 1, true
		}
		// Reject control chars, escapes, non-ASCII, and HTML-escaped chars (<, >, &).
		if b < 0x20 || b >= 0x7f || b == '\\' || b == '<' || b == '>' || b == '&' {
			return "", 0, false
		}
		off++
	}

	return "", 0, false
}

// scanJSONBase64 scans a quoted canonical standard base64 string (no escapes,
// no newlines) and returns the inner base64 slice and next offset.
func scanJSONBase64(raw []byte, off int) ([]byte, int, bool) {
	if off >= len(raw) || raw[off] != '"' {
		return nil, 0, false
	}
	off++
	rel := bytes.IndexByte(raw[off:], '"')
	if rel < 0 {
		return nil, 0, false
	}
	b64 := raw[off : off+rel]
	// Canonical StdEncoding base64 length is always a multiple of 4.
	if len(b64)&3 != 0 {
		return nil, 0, false
	}
	// Go's base64.StdEncoding.Strict().Decode still silently ignores \r and \n,
	// so reject them (and JSON escapes) explicitly before returning.
	if bytes.IndexByte(b64, '\n') >= 0 || bytes.IndexByte(b64, '\r') >= 0 || bytes.IndexByte(b64, '\\') >= 0 {
		return nil, 0, false
	}

	return b64, off + rel + 1, true
}

var strictBase64 = base64.StdEncoding.Strict()

func decodeStrictBase64Into(dst, src []byte) ([]byte, bool) {
	if len(src) == 0 {
		return nil, false
	}
	n, err := strictBase64.Decode(dst, src)
	if err != nil {
		return nil, false
	}

	return dst[:n], true
}

// unmarshalSignerInfoCanonical parses a canonical SignerInfo JSON object
// without jsonv2 reflection or a full json.Marshal re-encode round-trip.
// Falls back to canonicalUnmarshal on any unexpected syntax so error and
// canonicality semantics match canonicalUnmarshal bit-for-bit.
func unmarshalSignerInfoCanonical(raw []byte, info *SignerInfo) error {
	off, ok := consumeJSONPrefix(raw, 0, `{"version":`)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	ver, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"profile_id":`)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	profID, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"ephem_alg_id":`)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	algID, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"enc_esk":`)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	encESKB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"epk":`)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	epkB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"nym_rh":`)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	nymRHB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"pres":`)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	presB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	if off != len(raw)-1 || raw[off] != '}' {
		return canonicalUnmarshal(raw, info)
	}

	nEncESK := strictBase64.DecodedLen(len(encESKB64))
	nEPK := strictBase64.DecodedLen(len(epkB64))
	nNymRH := strictBase64.DecodedLen(len(nymRHB64))
	nPres := strictBase64.DecodedLen(len(presB64))
	buf := make([]byte, nEncESK+nEPK+nNymRH+nPres)

	pos := 0
	encESK, ok := decodeStrictBase64Into(buf[pos:pos+nEncESK], encESKB64)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	pos += nEncESK
	epk, ok := decodeStrictBase64Into(buf[pos:pos+nEPK], epkB64)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	pos += nEPK
	nymRH, ok := decodeStrictBase64Into(buf[pos:pos+nNymRH], nymRHB64)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}
	pos += nNymRH
	pres, ok := decodeStrictBase64Into(buf[pos:pos+nPres], presB64)
	if !ok {
		return canonicalUnmarshal(raw, info)
	}

	info.Version = int(ver)
	info.ProfileID = profID
	info.EphemAlgID = algID
	info.EncESK = encESK
	info.EPK = epk
	info.NymRH = nymRH
	info.Pres = pres

	return nil
}

// strictBase64ExactDecodedLen returns the exact decoded byte length of a
// canonical base64 slice (len%4 == 0, at most two trailing '=' padding bytes).
func strictBase64ExactDecodedLen(b64 []byte) (int, bool) {
	if len(b64) == 0 || len(b64)%4 != 0 {
		return 0, false
	}
	pad := 0
	if b64[len(b64)-1] == '=' {
		pad++
		if b64[len(b64)-2] == '=' {
			pad++
		}
	}

	return (len(b64)/4)*3 - pad, true
}

// streamStrictBase64IntoHash decodes b64 in small stack chunks directly into h
// without heap allocation. Every non-final chunk must decode to full 3-byte
// groups (rejecting any interior '=' padding), and the total decoded length
// must equal expectedLen.
func streamStrictBase64IntoHash(h hash.Hash, b64 []byte, expectedLen int) bool {
	const chunkB64 = 4096 // multiple of 4; decodes to 3072 bytes on stack
	var dst [3072]byte
	total := 0
	for off := 0; off < len(b64); off += chunkB64 {
		end := min(off+chunkB64, len(b64))
		chunk := b64[off:end]
		n, err := strictBase64.Decode(dst[:], chunk)
		if err != nil {
			return false
		}
		if end < len(b64) && n != (len(chunk)/4)*3 {
			// Interior '=' padding in a non-final chunk is non-canonical.
			return false
		}
		h.Write(dst[:n])
		total += n
	}

	return total == expectedLen
}

// unmarshalSignerInfoStreamingPres parses a canonical SignerInfo JSON object,
// decoding only the small fixed-size fields (enc_esk, epk, nym_rh ~2.4 KB,
// fitting in per-P mcache) while returning the raw base64 slice presB64 and
// its exact decoded length presLen. Returns ok=false on any non-canonical
// syntax so the caller can fall back to unmarshalSignerInfoCanonical.
func unmarshalSignerInfoStreamingPres(raw []byte, info *SignerInfo) (presB64 []byte, presLen int, ok bool) {
	off, ok := consumeJSONPrefix(raw, 0, `{"version":`)
	if !ok {
		return nil, 0, false
	}
	ver, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return nil, 0, false
	}
	off, ok = consumeJSONPrefix(raw, off, `,"profile_id":`)
	if !ok {
		return nil, 0, false
	}
	profID, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return nil, 0, false
	}
	off, ok = consumeJSONPrefix(raw, off, `,"ephem_alg_id":`)
	if !ok {
		return nil, 0, false
	}
	algID, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return nil, 0, false
	}
	off, ok = consumeJSONPrefix(raw, off, `,"enc_esk":`)
	if !ok {
		return nil, 0, false
	}
	encESKB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return nil, 0, false
	}
	off, ok = consumeJSONPrefix(raw, off, `,"epk":`)
	if !ok {
		return nil, 0, false
	}
	epkB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return nil, 0, false
	}
	off, ok = consumeJSONPrefix(raw, off, `,"nym_rh":`)
	if !ok {
		return nil, 0, false
	}
	nymRHB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return nil, 0, false
	}
	off, ok = consumeJSONPrefix(raw, off, `,"pres":`)
	if !ok {
		return nil, 0, false
	}
	presB64, off, ok = scanJSONBase64(raw, off)
	if !ok {
		return nil, 0, false
	}
	if off != len(raw)-1 || raw[off] != '}' {
		return nil, 0, false
	}
	presLen, ok = strictBase64ExactDecodedLen(presB64)
	if !ok {
		return nil, 0, false
	}

	nEncESK := strictBase64.DecodedLen(len(encESKB64))
	nEPK := strictBase64.DecodedLen(len(epkB64))
	nNymRH := strictBase64.DecodedLen(len(nymRHB64))
	buf := make([]byte, nEncESK+nEPK+nNymRH)

	pos := 0
	encESK, ok := decodeStrictBase64Into(buf[pos:pos+nEncESK], encESKB64)
	if !ok {
		return nil, 0, false
	}
	pos += nEncESK
	epk, ok := decodeStrictBase64Into(buf[pos:pos+nEPK], epkB64)
	if !ok {
		return nil, 0, false
	}
	pos += nEPK
	nymRH, ok := decodeStrictBase64Into(buf[pos:pos+nNymRH], nymRHB64)
	if !ok {
		return nil, 0, false
	}

	info.Version = int(ver)
	info.ProfileID = profID
	info.EphemAlgID = algID
	info.EncESK = encESK
	info.EPK = epk
	info.NymRH = nymRH
	info.Pres = nil

	return presB64, presLen, true
}

// unmarshalAuditInfoCanonicalInto parses a canonical AuditInfo JSON object
// without jsonv2 reflection or a full json.Marshal re-encode round-trip. When
// scratch is large enough, base64 byte fields are decoded into scratch to avoid
// a ~50 KB heap allocation on ephemeral callers such as Deserializer.MatchIdentity.
// Falls back to canonicalUnmarshal on any unexpected syntax or escaped strings.
func unmarshalAuditInfoCanonicalInto(raw []byte, a *AuditInfo, scratch []byte) error {
	off, ok := consumeJSONPrefix(raw, 0, `{"version":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	ver, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"profile_id":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	profID, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"ephem_alg_id":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	algID, off, ok := parseJSONUint8(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"eid":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	eid, off, ok := parseJSONSimpleString(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"rh":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	rh, off, ok := parseJSONSimpleString(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"nym_eid":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	nymEIDB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"nym_rh":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	nymRHB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"opening_eid":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	openEIDB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"opening_rh":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	openRHB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"epk":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	epkB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	off, ok = consumeJSONPrefix(raw, off, `,"pres":`)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	presB64, off, ok := scanJSONBase64(raw, off)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	if off != len(raw)-1 || raw[off] != '}' {
		return canonicalUnmarshal(raw, a)
	}

	nNymEID := strictBase64.DecodedLen(len(nymEIDB64))
	nNymRH := strictBase64.DecodedLen(len(nymRHB64))
	nOpenEID := strictBase64.DecodedLen(len(openEIDB64))
	nOpenRH := strictBase64.DecodedLen(len(openRHB64))
	nEPK := strictBase64.DecodedLen(len(epkB64))
	nPres := strictBase64.DecodedLen(len(presB64))
	total := nNymEID + nNymRH + nOpenEID + nOpenRH + nEPK + nPres
	var buf []byte
	if len(scratch) >= total {
		buf = scratch[:total]
	} else {
		buf = make([]byte, total)
	}

	pos := 0
	nymEID, ok := decodeStrictBase64Into(buf[pos:pos+nNymEID], nymEIDB64)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	pos += nNymEID
	nymRH, ok := decodeStrictBase64Into(buf[pos:pos+nNymRH], nymRHB64)
	if !ok {
		return canonicalUnmarshal(raw, a)
	}
	pos += nNymRH
	openEID, ok := decodeStrictBase64Into(buf[pos:pos+nOpenEID], openEIDB64)
	if !ok {
		clear(buf[pos : pos+nOpenEID])

		return canonicalUnmarshal(raw, a)
	}
	pos += nOpenEID
	openRH, ok := decodeStrictBase64Into(buf[pos:pos+nOpenRH], openRHB64)
	if !ok {
		clear(openEID)
		clear(buf[pos : pos+nOpenRH])

		return canonicalUnmarshal(raw, a)
	}
	pos += nOpenRH
	epk, ok := decodeStrictBase64Into(buf[pos:pos+nEPK], epkB64)
	if !ok {
		clear(openEID)
		clear(openRH)

		return canonicalUnmarshal(raw, a)
	}
	pos += nEPK
	pres, ok := decodeStrictBase64Into(buf[pos:pos+nPres], presB64)
	if !ok {
		clear(openEID)
		clear(openRH)

		return canonicalUnmarshal(raw, a)
	}

	a.Version = int(ver)
	a.ProfileID = profID
	a.EphemAlgID = algID
	a.EID = eid
	a.RH = rh
	a.NymEID = nymEID
	a.NymRH = nymRH
	a.OpeningEID = openEID
	a.OpeningRH = openRH
	a.EPK = epk
	a.Pres = pres

	return nil
}

func isSimpleJSONString(s string) bool {
	for i := range len(s) {
		b := s[i]
		if b < 0x20 || b >= 0x7f || b == '"' || b == '\\' || b == '<' || b == '>' || b == '&' {
			return false
		}
	}

	return true
}

func appendJSONBase64(dst, src []byte) []byte {
	encLen := base64.StdEncoding.EncodedLen(len(src))
	dst = slices.Grow(dst, encLen+2)
	dst = append(dst, '"')
	start := len(dst)
	dst = dst[:start+encLen]
	base64.StdEncoding.Encode(dst[start:], src)

	return append(dst, '"')
}

// marshalSignerInfoCanonical encodes info into the exact byte sequence produced
// by encoding/json.Marshal in a single pre-sized allocation. Falls back to
// json.Marshal if any byte slice is nil (which json.Marshal encodes as null).
func marshalSignerInfoCanonical(info *SignerInfo) ([]byte, error) {
	if info == nil || info.EncESK == nil || info.EPK == nil || info.NymRH == nil || info.Pres == nil {
		return json.Marshal(info)
	}
	est := 96 +
		base64.StdEncoding.EncodedLen(len(info.EncESK)) +
		base64.StdEncoding.EncodedLen(len(info.EPK)) +
		base64.StdEncoding.EncodedLen(len(info.NymRH)) +
		base64.StdEncoding.EncodedLen(len(info.Pres))
	dst := make([]byte, 0, est)
	dst = append(dst, `{"version":`...)
	dst = strconv.AppendInt(dst, int64(info.Version), 10)
	dst = append(dst, `,"profile_id":`...)
	dst = strconv.AppendUint(dst, uint64(info.ProfileID), 10)
	dst = append(dst, `,"ephem_alg_id":`...)
	dst = strconv.AppendUint(dst, uint64(info.EphemAlgID), 10)
	dst = append(dst, `,"enc_esk":`...)
	dst = appendJSONBase64(dst, info.EncESK)
	dst = append(dst, `,"epk":`...)
	dst = appendJSONBase64(dst, info.EPK)
	dst = append(dst, `,"nym_rh":`...)
	dst = appendJSONBase64(dst, info.NymRH)
	dst = append(dst, `,"pres":`...)
	dst = appendJSONBase64(dst, info.Pres)
	dst = append(dst, '}')

	return dst, nil
}

// marshalAuditInfoCanonical encodes a into the exact byte sequence produced by
// encoding/json.Marshal in a single pre-sized allocation. Falls back to
// json.Marshal if EID/RH need JSON escaping or any byte slice is nil.
func marshalAuditInfoCanonical(a *AuditInfo) ([]byte, error) {
	if a == nil || !isSimpleJSONString(a.EID) || !isSimpleJSONString(a.RH) ||
		a.NymEID == nil || a.NymRH == nil || a.OpeningEID == nil || a.OpeningRH == nil || a.EPK == nil || a.Pres == nil {
		return json.Marshal(a)
	}
	est := 160 + len(a.EID) + len(a.RH) +
		base64.StdEncoding.EncodedLen(len(a.NymEID)) +
		base64.StdEncoding.EncodedLen(len(a.NymRH)) +
		base64.StdEncoding.EncodedLen(len(a.OpeningEID)) +
		base64.StdEncoding.EncodedLen(len(a.OpeningRH)) +
		base64.StdEncoding.EncodedLen(len(a.EPK)) +
		base64.StdEncoding.EncodedLen(len(a.Pres))
	dst := make([]byte, 0, est)
	dst = append(dst, `{"version":`...)
	dst = strconv.AppendInt(dst, int64(a.Version), 10)
	dst = append(dst, `,"profile_id":`...)
	dst = strconv.AppendUint(dst, uint64(a.ProfileID), 10)
	dst = append(dst, `,"ephem_alg_id":`...)
	dst = strconv.AppendUint(dst, uint64(a.EphemAlgID), 10)
	dst = append(dst, `,"eid":"`...)
	dst = append(dst, a.EID...)
	dst = append(dst, `","rh":"`...)
	dst = append(dst, a.RH...)
	dst = append(dst, `","nym_eid":`...)
	dst = appendJSONBase64(dst, a.NymEID)
	dst = append(dst, `,"nym_rh":`...)
	dst = appendJSONBase64(dst, a.NymRH)
	dst = append(dst, `,"opening_eid":`...)
	dst = appendJSONBase64(dst, a.OpeningEID)
	dst = append(dst, `,"opening_rh":`...)
	dst = appendJSONBase64(dst, a.OpeningRH)
	dst = append(dst, `,"epk":`...)
	dst = appendJSONBase64(dst, a.EPK)
	dst = append(dst, `,"pres":`...)
	dst = appendJSONBase64(dst, a.Pres)
	dst = append(dst, '}')

	return dst, nil
}

func sameBackingSlice(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}

	return &a[0] == &b[0]
}

// marshalIdentityInfosCanonical encodes both AuditInfo and SignerInfo in
// canonical JSON while base64-encoding the shared EPK, NymRH, and Pres fields
// only once (avoiding ~41 KiB of duplicate base64 work on Identity()).
func marshalIdentityInfosCanonical(a *AuditInfo, info *SignerInfo) ([]byte, []byte, error) {
	if a == nil || info == nil || !isSimpleJSONString(a.EID) || !isSimpleJSONString(a.RH) ||
		a.NymEID == nil || a.NymRH == nil || a.OpeningEID == nil || a.OpeningRH == nil || a.EPK == nil || a.Pres == nil ||
		info.EncESK == nil || info.EPK == nil || info.NymRH == nil || info.Pres == nil ||
		!sameBackingSlice(a.EPK, info.EPK) || !sameBackingSlice(a.NymRH, info.NymRH) || !sameBackingSlice(a.Pres, info.Pres) {
		aiRaw, err := a.Bytes()
		if err != nil {
			return nil, nil, err
		}
		siRaw, err := marshalSignerInfoCanonical(info)
		if err != nil {
			return nil, nil, err
		}

		return aiRaw, siRaw, nil
	}

	nymRHEncLen := base64.StdEncoding.EncodedLen(len(a.NymRH))
	epkEncLen := base64.StdEncoding.EncodedLen(len(a.EPK))
	presEncLen := base64.StdEncoding.EncodedLen(len(a.Pres))

	aiEst := 160 + len(a.EID) + len(a.RH) +
		base64.StdEncoding.EncodedLen(len(a.NymEID)) +
		nymRHEncLen +
		base64.StdEncoding.EncodedLen(len(a.OpeningEID)) +
		base64.StdEncoding.EncodedLen(len(a.OpeningRH)) +
		epkEncLen + presEncLen
	aiDst := make([]byte, 0, aiEst)
	aiDst = append(aiDst, `{"version":`...)
	aiDst = strconv.AppendInt(aiDst, int64(a.Version), 10)
	aiDst = append(aiDst, `,"profile_id":`...)
	aiDst = strconv.AppendUint(aiDst, uint64(a.ProfileID), 10)
	aiDst = append(aiDst, `,"ephem_alg_id":`...)
	aiDst = strconv.AppendUint(aiDst, uint64(a.EphemAlgID), 10)
	aiDst = append(aiDst, `,"eid":"`...)
	aiDst = append(aiDst, a.EID...)
	aiDst = append(aiDst, `","rh":"`...)
	aiDst = append(aiDst, a.RH...)
	aiDst = append(aiDst, `","nym_eid":`...)
	aiDst = appendJSONBase64(aiDst, a.NymEID)
	aiDst = append(aiDst, `,"nym_rh":`...)
	nymRHStart := len(aiDst)
	aiDst = appendJSONBase64(aiDst, a.NymRH)
	nymRHQuoted := aiDst[nymRHStart:]
	aiDst = append(aiDst, `,"opening_eid":`...)
	aiDst = appendJSONBase64(aiDst, a.OpeningEID)
	aiDst = append(aiDst, `,"opening_rh":`...)
	aiDst = appendJSONBase64(aiDst, a.OpeningRH)
	aiDst = append(aiDst, `,"epk":`...)
	epkStart := len(aiDst)
	aiDst = appendJSONBase64(aiDst, a.EPK)
	epkQuoted := aiDst[epkStart:]
	aiDst = append(aiDst, `,"pres":`...)
	presStart := len(aiDst)
	aiDst = appendJSONBase64(aiDst, a.Pres)
	presQuoted := aiDst[presStart:]
	aiDst = append(aiDst, '}')

	siEst := 96 + base64.StdEncoding.EncodedLen(len(info.EncESK)) + epkEncLen + nymRHEncLen + presEncLen
	siDst := make([]byte, 0, siEst)
	siDst = append(siDst, `{"version":`...)
	siDst = strconv.AppendInt(siDst, int64(info.Version), 10)
	siDst = append(siDst, `,"profile_id":`...)
	siDst = strconv.AppendUint(siDst, uint64(info.ProfileID), 10)
	siDst = append(siDst, `,"ephem_alg_id":`...)
	siDst = strconv.AppendUint(siDst, uint64(info.EphemAlgID), 10)
	siDst = append(siDst, `,"enc_esk":`...)
	siDst = appendJSONBase64(siDst, info.EncESK)
	siDst = append(siDst, `,"epk":`...)
	siDst = append(siDst, epkQuoted...)
	siDst = append(siDst, `,"nym_rh":`...)
	siDst = append(siDst, nymRHQuoted...)
	siDst = append(siDst, `,"pres":`...)
	siDst = append(siDst, presQuoted...)
	siDst = append(siDst, '}')

	return aiDst, siDst, nil
}
