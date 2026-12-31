/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"crypto/sha256"
	"sync"
	"sync/atomic"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// maxEphemWireLen bounds the combined EPK + EphemSig byte size across
	// supported ephemeral algorithms (ML-DSA-65 is 1952 + 3309 = 5261 B).
	maxEphemWireLen = 8192
)

// maxNymLen is the length of an encoded nym, and of an identity.
var maxNymLen = anoncreds.MaxLenNym()

// maxSignatureLen bounds the size of a signature before parsing it.
var maxSignatureLen = anoncreds.MaxLenPres() + maxNymLen + maxEphemWireLen + 128

// checkIdentity checks that raw has the length of a nym. The nym itself is
// decoded, canonically, by every proof verification that uses it.
func checkIdentity(raw []byte) error {
	if len(raw) != maxNymLen {
		return errors.Errorf("invalid identity length [%d]", len(raw))
	}

	return nil
}

// Signature is a signature under a pseudonym nymEID: the protocol profile and
// ephemeral algorithm IDs, the ephemeral public key EPK, the revocation-handle
// commitment NymRH, a P2 presentation proving that (nymEID, NymRH) commit to
// the (eid, rh) attributes of an issuer credential bound to EPK via ctx_P2,
// and an ephemeral signature over the message under EPK.
type Signature struct {
	ProfileID  int
	EphemAlgID int
	EPK        []byte
	NymRH      []byte
	Pres       []byte
	EphemSig   []byte
}

func validateSignatureFields(sig *Signature) error {
	if sig.ProfileID < 0 || sig.ProfileID > 0xff {
		return errors.Errorf("invalid profile id [%d]", sig.ProfileID)
	}
	if err := ValidateProfileID(uint8(sig.ProfileID)); err != nil {
		return err
	}
	if sig.EphemAlgID < 0 || sig.EphemAlgID > 0xff {
		return errors.Errorf("invalid ephemeral algorithm id [%d]", sig.EphemAlgID)
	}
	algID := uint8(sig.EphemAlgID)
	if err := ephem.ValidateAlgID(algID); err != nil {
		return err
	}
	epkLen, err := ephem.PubKeyLen(algID)
	if err != nil {
		return err
	}
	if len(sig.EPK) != epkLen {
		return errors.Errorf("invalid ephemeral public key length [%d], expected [%d]", len(sig.EPK), epkLen)
	}
	sigLen, err := ephem.SigLen(algID)
	if err != nil {
		return err
	}
	if len(sig.EphemSig) != sigLen {
		return errors.Errorf("invalid ephemeral signature length [%d], expected [%d]", len(sig.EphemSig), sigLen)
	}
	if len(sig.NymRH) != maxNymLen {
		return errors.New("invalid nym length in signature")
	}
	if len(sig.Pres) == 0 || len(sig.Pres) > anoncreds.MaxLenPres() {
		return errors.New("invalid presentation length in signature")
	}

	return nil
}

func derLenSize(n int) int {
	switch {
	case n < 0x80:
		return 1
	case n < 0x100:
		return 2
	case n < 0x10000:
		return 3
	default:
		return 4
	}
}

func appendDERLen(dst []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(dst, byte(n)) //nolint:gosec // n in [0, 0x7f]
	case n < 0x100:
		return append(dst, 0x81, byte(n))
	case n < 0x10000:
		return append(dst, 0x82, byte(n>>8), byte(n)) //nolint:gosec // n in [0x100, 0xffff]
	default:
		return append(dst, 0x83, byte(n>>16), byte(n>>8), byte(n)) //nolint:gosec // bounded by maxSignatureLen < 2^24
	}
}

func derSmallIntSize(v int) int {
	if v < 0x80 {
		return 3 // tag 0x02, len 0x01, val
	}

	return 4 // tag 0x02, len 0x02, 0x00, val
}

func appendDERSmallInt(dst []byte, v int) []byte {
	if v < 0x80 {
		return append(dst, 0x02, 0x01, byte(v)) //nolint:gosec // v in [0, 0x7f]
	}

	return append(dst, 0x02, 0x02, 0x00, byte(v)) //nolint:gosec // v in [0x80, 0xff]
}

func appendDEROctetString(dst, b []byte) []byte {
	dst = append(dst, 0x04)
	dst = appendDERLen(dst, len(b))

	return append(dst, b...)
}

// readDERLen reads a strict canonical DER length starting at raw[off].
func readDERLen(raw []byte, off int) (length, nextOff int, ok bool) {
	if off >= len(raw) {
		return 0, 0, false
	}
	b := raw[off]
	off++
	if b < 0x80 {
		return int(b), off, true
	}
	nbytes := int(b & 0x7f)
	if nbytes == 0 || nbytes > 3 || off+nbytes > len(raw) {
		return 0, 0, false
	}
	// Canonical DER forbids leading zero length bytes and long form for < 128.
	if raw[off] == 0 {
		return 0, 0, false
	}
	var l int
	for range nbytes {
		l = (l << 8) | int(raw[off])
		off++
	}
	if l < 0x80 {
		return 0, 0, false
	}

	return l, off, true
}

// readDERSmallInt reads a strict canonical DER INTEGER in [0, 255].
func readDERSmallInt(raw []byte, off int) (val, nextOff int, ok bool) {
	if off+2 > len(raw) || raw[off] != 0x02 {
		return 0, 0, false
	}
	l := int(raw[off+1])
	off += 2
	if l == 1 && off+1 <= len(raw) {
		b := raw[off]
		if b&0x80 != 0 {
			return 0, 0, false
		}

		return int(b), off + 1, true
	}
	if l == 2 && off+2 <= len(raw) {
		if raw[off] != 0x00 || raw[off+1]&0x80 == 0 {
			return 0, 0, false
		}

		return int(raw[off+1]), off + 2, true
	}

	return 0, 0, false
}

// readDEROctetString reads a strict canonical DER OCTET STRING zero-copy.
func readDEROctetString(raw []byte, off int) (val []byte, nextOff int, ok bool) {
	if off >= len(raw) || raw[off] != 0x04 {
		return nil, 0, false
	}
	l, off, ok := readDERLen(raw, off+1)
	if !ok || off+l > len(raw) {
		return nil, 0, false
	}

	return raw[off : off+l], off + l, true
}

// allocSignatureBuffer allocates a single canonical ASN.1 DER buffer for a
// Signature, writes the immutable prefix up to (and including) the EphemSig
// OCTET STRING tag and length header, and returns the full buffer along with
// the byte offset where the caller writes the fixed-size ephemeral signature.
func allocSignatureBuffer(profileID, algID uint8, epk, nymRH, pres []byte) ([]byte, int, error) {
	if err := ValidateProfileID(profileID); err != nil {
		return nil, 0, err
	}
	if err := ephem.ValidateAlgID(algID); err != nil {
		return nil, 0, err
	}
	epkLen, err := ephem.PubKeyLen(algID)
	if err != nil {
		return nil, 0, err
	}
	if len(epk) != epkLen {
		return nil, 0, errors.Errorf("invalid ephemeral public key length [%d], expected [%d]", len(epk), epkLen)
	}
	sigLen, err := ephem.SigLen(algID)
	if err != nil {
		return nil, 0, err
	}
	if len(nymRH) != maxNymLen {
		return nil, 0, errors.New("invalid nym length in signature")
	}
	if len(pres) == 0 || len(pres) > anoncreds.MaxLenPres() {
		return nil, 0, errors.New("invalid presentation length in signature")
	}

	bodyLen := derSmallIntSize(int(profileID)) +
		derSmallIntSize(int(algID)) +
		1 + derLenSize(len(epk)) + len(epk) +
		1 + derLenSize(len(nymRH)) + len(nymRH) +
		1 + derLenSize(len(pres)) + len(pres) +
		1 + derLenSize(sigLen) + sigLen

	totalLen := 1 + derLenSize(bodyLen) + bodyLen
	prefixLen := totalLen - sigLen
	buf := make([]byte, 0, totalLen)
	buf = append(buf, 0x30)
	buf = appendDERLen(buf, bodyLen)
	buf = appendDERSmallInt(buf, int(profileID))
	buf = appendDERSmallInt(buf, int(algID))
	buf = appendDEROctetString(buf, epk)
	buf = appendDEROctetString(buf, nymRH)
	buf = appendDEROctetString(buf, pres)
	buf = append(buf, 0x04)
	buf = appendDERLen(buf, sigLen)
	buf = buf[:totalLen]

	return buf, prefixLen, nil
}

// allocSignatureBufferFromB64 allocates a single canonical ASN.1 DER buffer for
// a Signature, decodes presB64 directly into the Pres OCTET STRING payload, and
// returns the full buffer along with the offset where the caller writes EphemSig.
func allocSignatureBufferFromB64(profileID, algID uint8, epk, nymRH, presB64 []byte, presLen int) ([]byte, int, error) {
	if err := ValidateProfileID(profileID); err != nil {
		return nil, 0, err
	}
	if err := ephem.ValidateAlgID(algID); err != nil {
		return nil, 0, err
	}
	epkLen, err := ephem.PubKeyLen(algID)
	if err != nil {
		return nil, 0, err
	}
	if len(epk) != epkLen {
		return nil, 0, errors.Errorf("invalid ephemeral public key length [%d], expected [%d]", len(epk), epkLen)
	}
	sigLen, err := ephem.SigLen(algID)
	if err != nil {
		return nil, 0, err
	}
	if len(nymRH) != maxNymLen {
		return nil, 0, errors.New("invalid nym length in signature")
	}
	if presLen <= 0 || presLen > anoncreds.MaxLenPres() {
		return nil, 0, errors.New("invalid presentation length in signature")
	}

	bodyLen := derSmallIntSize(int(profileID)) +
		derSmallIntSize(int(algID)) +
		1 + derLenSize(len(epk)) + len(epk) +
		1 + derLenSize(len(nymRH)) + len(nymRH) +
		1 + derLenSize(presLen) + presLen +
		1 + derLenSize(sigLen) + sigLen

	totalLen := 1 + derLenSize(bodyLen) + bodyLen
	buf := make([]byte, 0, totalLen)
	buf = append(buf, 0x30)
	buf = appendDERLen(buf, bodyLen)
	buf = appendDERSmallInt(buf, int(profileID))
	buf = appendDERSmallInt(buf, int(algID))
	buf = appendDEROctetString(buf, epk)
	buf = appendDEROctetString(buf, nymRH)
	buf = append(buf, 0x04)
	buf = appendDERLen(buf, presLen)

	presOff := len(buf)
	maxDec := strictBase64.DecodedLen(len(presB64))
	if presOff+maxDec > totalLen {
		return nil, 0, errors.New("invalid base64 presentation length in signature")
	}
	n, err := strictBase64.Decode(buf[presOff:presOff+maxDec], presB64)
	if err != nil || n != presLen {
		return nil, 0, errors.New("failed to decode presentation in signature")
	}
	buf = buf[:presOff+presLen]
	buf = append(buf, 0x04)
	buf = appendDERLen(buf, sigLen)
	sigOff := len(buf)
	buf = buf[:totalLen]

	return buf, sigOff, nil
}

// unmarshalSignatureInto parses a signature strictly into sig (zero-copy).
func unmarshalSignatureInto(raw []byte, sig *Signature) error {
	if len(raw) == 0 || len(raw) > maxSignatureLen {
		return errors.Errorf("invalid signature length [%d]", len(raw))
	}
	if raw[0] != 0x30 {
		return errors.New("non-canonical signature encoding")
	}
	seqLen, off, ok := readDERLen(raw, 1)
	if !ok || off+seqLen != len(raw) {
		return errors.New("non-canonical signature encoding")
	}

	sig.ProfileID, off, ok = readDERSmallInt(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.EphemAlgID, off, ok = readDERSmallInt(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.EPK, off, ok = readDEROctetString(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.NymRH, off, ok = readDEROctetString(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.Pres, off, ok = readDEROctetString(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.EphemSig, off, ok = readDEROctetString(raw, off)
	if !ok || off != len(raw) {
		return errors.New("non-canonical signature encoding")
	}
	if err := validateSignatureFields(sig); err != nil {
		return err
	}

	return nil
}

// presVerifier verifies presentations and signatures under an issuer public
// key. It is safe for concurrent use: a single shared read-only verifier and
// *anoncreds.StmtCache for (idxRev=nil, idxCom=idxCom) are protected by an
// active-borrower refcount so Close releases them only once all in-flight
// verifications have returned.
//
// No pseudonym, presentation, or ephemeral public-key cache is kept here:
// under Panurus's unlinkable model each pseudonym is used once and each
// signature is expected to be verified once.
const presVerifierClosedFlag int64 = 1 << 62

type presVerifier struct {
	ipk         []byte
	ipkHash     [32]byte
	allowedAlgs map[uint8]struct{}

	// Lock-free refcount: bit 62 is presVerifierClosedFlag; lower bits hold
	// the active borrower count. cleanupOnce releases stmtCache/verifier once
	// closed and active reaches 0.
	state       atomic.Int64
	cleanupOnce sync.Once
	stmtCache   *anoncreds.StmtCache
	verifier    *anoncreds.Verifier
}

func newPresVerifier(ipk []byte, allowedAlgs []uint8) (*presVerifier, error) {
	algs := make(map[uint8]struct{})
	if len(allowedAlgs) == 0 {
		algs[ephem.AlgMLDSA65] = struct{}{}
	} else {
		for _, id := range allowedAlgs {
			if err := ephem.ValidateAlgID(id); err != nil {
				return nil, err
			}
			algs[id] = struct{}{}
		}
	}
	// fail early if the public key is not usable
	v, err := anoncreds.NewVerifier(ipk)
	if err != nil {
		return nil, errors.Wrap(err, "invalid issuer public key")
	}
	sc, err := anoncreds.NewStmtCache(ipk, nil, idxCom)
	if err != nil {
		v.Clear()

		return nil, errors.Wrap(err, "failed to build statement cache")
	}

	return &presVerifier{
		ipk:         append([]byte(nil), ipk...),
		ipkHash:     sha256.Sum256(ipk),
		allowedAlgs: algs,
		stmtCache:   sc,
		verifier:    v,
	}, nil
}

func (p *presVerifier) isAlgAllowed(algID uint8) bool {
	_, ok := p.allowedAlgs[algID]

	return ok
}

func (p *presVerifier) isClosed() bool {
	return p.state.Load()&presVerifierClosedFlag != 0
}

func (p *presVerifier) cleanup() {
	p.cleanupOnce.Do(func() {
		if p.verifier != nil {
			p.verifier.Clear()
			p.verifier = nil
		}
		if p.stmtCache != nil {
			p.stmtCache.Clear()
			p.stmtCache = nil
		}
	})
}

// Close releases the shared verifier and statement cache once all active
// borrowers have exited. It is idempotent.
func (p *presVerifier) Close() {
	prev := p.state.Or(presVerifierClosedFlag)
	if prev&^presVerifierClosedFlag == 0 {
		p.cleanup()
	}
}

func (p *presVerifier) acquire() (*anoncreds.Verifier, *anoncreds.StmtCache, error) {
	for {
		s := p.state.Load()
		if s&presVerifierClosedFlag != 0 {
			return nil, nil, errors.New("verifier closed")
		}
		if p.state.CompareAndSwap(s, s+1) {
			return p.verifier, p.stmtCache, nil
		}
	}
}

func (p *presVerifier) release() {
	if p.state.Add(-1) == presVerifierClosedFlag {
		p.cleanup()
	}
}

// verifyPres checks that pres proves that nymEID and nymRH commit to the
// attributes (eid, rh) of a credential issued by the issuer, bound to epk
// through ctxP2.
func (p *presVerifier) verifyPres(profileID, ephemAlgID uint8, nymEID, nymRH, epk, pres []byte) error {
	if !p.isAlgAllowed(ephemAlgID) {
		return errors.Errorf("ephemeral algorithm [0x%02x] is not allowed by verifier policy", ephemAlgID)
	}
	if p.isClosed() {
		return errors.New("verifier closed")
	}
	var ctxBuf [3072]byte
	ctx := ctxP2HashedInto(ctxBuf[:0], profileID, ephemAlgID, p.ipkHash, nymEID, nymRH, epk)
	v, sc, err := p.acquire()
	if err != nil {
		return err
	}
	defer p.release()

	nyms := [][]byte{nymEID, nymRH}
	if err := v.PresVerCached(sc, zeroAttributes(), nil, nyms, idxCom, pres, ctx); err != nil {
		return errors.Wrap(err, "invalid presentation")
	}

	return nil
}

// verify checks sigma as a signature of msg under the identity nymEID.
// Strict parsing and ephemeral signature verification run first, before
// touching the P2 verifier.
func (p *presVerifier) verify(nymEID, msg, sigma []byte) error {
	if p.isClosed() {
		return errors.New("verifier closed")
	}
	var sig Signature
	if err := unmarshalSignatureInto(sigma, &sig); err != nil {
		return err
	}
	if sig.ProfileID < 0 || sig.ProfileID > 0xff || sig.EphemAlgID < 0 || sig.EphemAlgID > 0xff {
		return errors.New("invalid profile or algorithm identifier in signature")
	}
	profileID := uint8(sig.ProfileID)
	algID := uint8(sig.EphemAlgID)
	if !p.isAlgAllowed(algID) {
		return errors.Errorf("ephemeral algorithm [0x%02x] is not allowed by verifier policy", algID)
	}
	var cSigBuf [ctxSigLen]byte
	cSig := ctxSigHashedInto(&cSigBuf, profileID, algID, p.ipkHash, nymEID, sig.NymRH)
	if err := ephem.Verify(algID, sig.EPK, cSig, msg, sig.EphemSig); err != nil {
		return errors.Wrap(err, "invalid ephemeral signature")
	}

	return p.verifyPres(profileID, algID, nymEID, sig.NymRH, sig.EPK, sig.Pres)
}

// Verifier verifies signatures under a pseudonym.
type Verifier struct {
	nymEID []byte
	pv     *presVerifier
}

var _ driver.Verifier = (*Verifier)(nil)

// Verify checks that sigma is a valid signature of message.
func (v *Verifier) Verify(message, sigma []byte) error {
	return v.pv.verify(v.nymEID, message, sigma)
}
