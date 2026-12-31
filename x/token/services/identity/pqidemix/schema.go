/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
)

// Attribute layout of a credential. All attributes are 32 bytes.
//
//	0: usk  random user secret, hidden at issuance
//	1: OU   SHA-256 of the organizational unit
//	2: EID  SHA-256 of the enrollment id
//	3: RH   SHA-256 of the revocation handle
//	4: role SHA-256 of the role
const (
	IdxUSK  uint32 = 0
	IdxOU   uint32 = 1
	IdxEID  uint32 = 2
	IdxRH   uint32 = 3
	IdxRole uint32 = 4
)

var (
	// idxCom are the attributes committed to by an identity: (nymEID, nymRH).
	// Verifiers MUST use exactly these, they never take them from an identity.
	idxCom = []uint32{IdxEID, IdxRH}
)

const (
	attrDomain  = "panurus/pqidemix/attr/v1"
	idCtxDomain = "panurus/pqidemix/id/v1"
	sigDomain   = "panurus/pqidemix/sig/v1"
	skiDomain   = "panurus/pqidemix/ski/v1"
	// signerInfoKeyDomain separates the key that encrypts the signer infos at rest.
	signerInfoKeyDomain = "panurus/pqidemix/signerinfo/v1"
	// signerInfoADDomain separates the additional data of the encrypted ephemeral seed in a signer info.
	signerInfoADDomain = "panurus/pqidemix/signerinfo/ad/v1"
)

// signerInfoKeyLen is the length of the AES-256-GCM key of the signer infos.
const signerInfoKeyLen = 32

// HashAttr maps a string value of the attribute idx to its 32-byte encoding.
func HashAttr(idx uint32, v string) []byte {
	return hashAttr(idx, v)
}

// hashAttr maps a string value of the attribute idx to its 32 byte encoding.
func hashAttr(idx uint32, v string) []byte {
	h := sha256.New()
	h.Write([]byte(attrDomain))
	h.Write([]byte{byte(idx & 0xff)})
	h.Write([]byte(v))

	return h.Sum(nil)
}

// attributes returns the five attributes of a credential.
func attributes(usk []byte, ou, eid, rh, role string) [][]byte {
	return [][]byte{
		usk,
		hashAttr(IdxOU, ou),
		hashAttr(IdxEID, eid),
		hashAttr(IdxRH, rh),
		hashAttr(IdxRole, role),
	}
}

// readOnlyZeroAttrs is an immutable zero-filled attribute matrix for
// presentations that hide all attributes. Callers must never mutate it.
var readOnlyZeroAttrs = func() [][]byte {
	out := make([][]byte, anoncreds.NAttrs)
	for i := range out {
		out[i] = make([]byte, anoncreds.AttrLen)
	}

	return out
}()

// zeroAttributes returns attributes where nothing is revealed (a presentation
// of an identity hides all attributes).
func zeroAttributes() [][]byte {
	return readOnlyZeroAttrs
}

// appendLenPrefixed appends uint32 big-endian len(b) followed by b.
func appendLenPrefixed(dst, b []byte) []byte {
	var lenBuf [4]byte
	n := len(b)
	if n < 0 || n > 0xffffffff {
		panic("pqidemix: field length exceeds uint32")
	}
	binary.BigEndian.PutUint32(lenBuf[:], uint32(n))
	dst = append(dst, lenBuf[:]...)

	return append(dst, b...)
}

// ctxP2HashedInto builds the canonical Fiat-Shamir context for P2 presentations
// into dst (reusing dst if cap(dst) is sufficient):
//
//	"panurus/pqidemix/id/v1" || byte(profileID) || byte(ephemAlgID) || SHA-256(ipk) ||
//	len32(nymEID) || nymEID || len32(nymRH) || nymRH || len32(epk) || epk
func ctxP2HashedInto(dst []byte, profileID, ephemAlgID uint8, ipkHash [32]byte, nymEID, nymRH, epk []byte) []byte {
	total := len(idCtxDomain) + 2 + len(ipkHash) + 4 + len(nymEID) + 4 + len(nymRH) + 4 + len(epk)
	var ctx []byte
	if cap(dst) >= total {
		ctx = dst[:0]
	} else {
		ctx = make([]byte, 0, total)
	}
	ctx = append(ctx, idCtxDomain...)
	ctx = append(ctx, profileID, ephemAlgID)
	ctx = append(ctx, ipkHash[:]...)
	ctx = appendLenPrefixed(ctx, nymEID)
	ctx = appendLenPrefixed(ctx, nymRH)
	ctx = appendLenPrefixed(ctx, epk)

	return ctx
}

// ctxSigLen is the exact byte length of the FIPS 204 ML-DSA signature context.
const ctxSigLen = len(sigDomain) + 2 + sha256.Size + sha256.Size

// ctxSigHashedInto builds the 89-byte FIPS 204 ML-DSA signature context (<= 255 B):
//
//	"panurus/pqidemix/sig/v1" || byte(profileID) || byte(ephemAlgID) ||
//	SHA-256(ipk) || SHA-256(nymEID || nymRH)
func ctxSigHashedInto(dst *[ctxSigLen]byte, profileID, ephemAlgID uint8, ipkHash [32]byte, nymEID, nymRH []byte) []byte {
	var nymHash [32]byte
	const nymPairStackLen = 768
	if len(nymEID)+len(nymRH) <= nymPairStackLen {
		var nymBuf [nymPairStackLen]byte
		n := copy(nymBuf[:], nymEID)
		n += copy(nymBuf[n:], nymRH)
		nymHash = sha256.Sum256(nymBuf[:n])
	} else {
		nh := sha256.New()
		nh.Write(nymEID)
		nh.Write(nymRH)
		nh.Sum(nymHash[:0])
	}

	off := copy(dst[:], sigDomain)
	dst[off] = profileID
	dst[off+1] = ephemAlgID
	off += 2
	off += copy(dst[off:], ipkHash[:])
	off += copy(dst[off:], nymHash[:])

	return dst[:off]
}

// signerInfoAD computes the canonical length-prefixed additional data for the
// AES-256-GCM encrypted ephemeral seed in SignerInfo:
//
//	SHA-256("panurus/pqidemix/signerinfo/ad/v1" || len32(nymEID) || nymEID ||
//	byte(profileID) || byte(ephemAlgID) || len32(epk) || epk ||
//	len32(nymRH) || nymRH || len32(pres) || pres)
func signerInfoADInto(dst *[32]byte, nymEID []byte, profileID, ephemAlgID uint8, epk, nymRH, pres []byte) []byte {
	h := sha256.New()
	var dom [len(signerInfoADDomain)]byte
	copy(dom[:], signerInfoADDomain)
	h.Write(dom[:])
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(nymEID))) //nolint:gosec // bounded by maxNymLen
	h.Write(lb[:])
	h.Write(nymEID)
	var ids [2]byte
	ids[0] = profileID
	ids[1] = ephemAlgID
	h.Write(ids[:])
	binary.BigEndian.PutUint32(lb[:], uint32(len(epk))) //nolint:gosec // bounded by maxEphemWireLen
	h.Write(lb[:])
	h.Write(epk)
	binary.BigEndian.PutUint32(lb[:], uint32(len(nymRH))) //nolint:gosec // bounded by maxNymLen
	h.Write(lb[:])
	h.Write(nymRH)
	binary.BigEndian.PutUint32(lb[:], uint32(len(pres))) //nolint:gosec // bounded by MaxLenPres
	h.Write(lb[:])
	h.Write(pres)

	return h.Sum(dst[:0])
}

// signerInfoADStreamingInto computes the same additional data as
// signerInfoADInto, streaming presB64 directly through a stack decode buffer
// into SHA-256 without heap-allocating the decoded presentation.
func signerInfoADStreamingInto(dst *[32]byte, nymEID []byte, profileID, ephemAlgID uint8, epk, nymRH, presB64 []byte, presLen int) ([]byte, bool) {
	h := sha256.New()
	var dom [len(signerInfoADDomain)]byte
	copy(dom[:], signerInfoADDomain)
	h.Write(dom[:])
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(nymEID))) //nolint:gosec // bounded by maxNymLen
	h.Write(lb[:])
	h.Write(nymEID)
	var ids [2]byte
	ids[0] = profileID
	ids[1] = ephemAlgID
	h.Write(ids[:])
	binary.BigEndian.PutUint32(lb[:], uint32(len(epk))) //nolint:gosec // bounded by maxEphemWireLen
	h.Write(lb[:])
	h.Write(epk)
	binary.BigEndian.PutUint32(lb[:], uint32(len(nymRH))) //nolint:gosec // bounded by maxNymLen
	h.Write(lb[:])
	h.Write(nymRH)
	binary.BigEndian.PutUint32(lb[:], uint32(presLen)) //nolint:gosec // bounded by MaxLenPres
	h.Write(lb[:])
	if !streamStrictBase64IntoHash(h, presB64, presLen) {
		return nil, false
	}

	return h.Sum(dst[:0]), true
}

// secretKeyIdentifier is the identifier of the wallet secret in the keystore.
func secretKeyIdentifier(ipk, usk []byte) []byte {
	h := sha256.New()
	h.Write([]byte(skiDomain))
	h.Write(ipk)
	h.Write(usk)

	return h.Sum(nil)
}

// signerInfoKey derives the key that encrypts the signer infos of a wallet at
// rest from the wallet secret (usk and the user state), bound to the issuer.
func signerInfoKey(ipk, secret []byte) ([]byte, error) {
	salt := sha256.Sum256(ipk)

	return hkdf.Key(sha256.New, secret, salt[:], signerInfoKeyDomain, signerInfoKeyLen)
}
