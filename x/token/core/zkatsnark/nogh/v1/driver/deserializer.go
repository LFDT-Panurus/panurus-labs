/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"context"
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"math/bits"
	"sync"

	idemixcrypto "github.com/IBM/idemix/bccsp/schemes/dlog/crypto"
	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"google.golang.org/protobuf/proto"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/internal/fastsha256"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus/token/core/common"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/LFDT-Panurus/panurus/token/services/identity/boolpolicy"
	"github.com/LFDT-Panurus/panurus/token/services/identity/deserializer"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemix"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym"
	"github.com/LFDT-Panurus/panurus/token/services/identity/idemixnym/nym"
	"github.com/LFDT-Panurus/panurus/token/services/identity/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/identity/multisig"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509"
	x509crypto "github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	htlc2 "github.com/LFDT-Panurus/panurus/token/services/interop/htlc"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
)

// Deserializer deserializes verifiers associated with issuers, owners, and auditors.
type Deserializer struct {
	*common.Deserializer
}

// NewDeserializer returns a new zkatsnark deserializer.
func NewDeserializer(ppp *pp.PublicParams) (*Deserializer, error) {
	if ppp == nil {
		return nil, errors.New("failed to get deserializer: nil public parameters")
	}

	des := deserializer.NewTypedVerifierDeserializerMultiplex()

	for i, idemixIssuerPublicKey := range ppp.IdemixIssuerPublicKeys {
		if idemixIssuerPublicKey == nil {
			return nil, errors.Errorf("nil idemix issuer public key at index [%d]", i)
		}
		idemixDes, err := idemix.NewDeserializer(idemixIssuerPublicKey.PublicKey, idemixIssuerPublicKey.Curve)
		if err != nil {
			return nil, errors.Wrapf(err, "failed getting idemix deserializer for curve [%d]", idemixIssuerPublicKey.Curve)
		}
		des.AddTypedVerifierDeserializer(idemix.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixDes, idemixDes))

		idemixNymDes := &dedupNymDeserializer{
			Deserializer: idemixnym.NewDeserializer(idemixDes),
			backend:      idemixDes,
			bn254IPK:     decodeBN254NymIssuerKey(idemixIssuerPublicKey.PublicKey, idemixIssuerPublicKey.Curve),
		}
		des.AddTypedVerifierDeserializer(idemixnym.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(idemixNymDes, idemixNymDes))
	}

	if len(ppp.PQIdemixIssuerPublicKeys) != 0 {
		issuers := newPQIdemixIssuers()
		for i, key := range ppp.PQIdemixIssuerPublicKeys {
			if key == nil {
				return nil, errors.Errorf("nil pqidemix issuer public key at index [%d]", i)
			}
			pqidemixDes, err := pqidemix.NewDeserializer(key.PublicKey)
			if err != nil {
				return nil, errors.Wrapf(err, "failed getting pqidemix deserializer for issuer public key at index [%d]", i)
			}
			issuers.deserializers = append(issuers.deserializers, pqidemixDes)
		}
		des.AddTypedVerifierDeserializer(pqidemix.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(issuers, issuers))
	}

	x509Des := newCachedX509Deserializer()
	des.AddTypedVerifierDeserializer(x509.IdentityType, deserializer.NewTypedIdentityVerifierDeserializer(x509Des, &x509.AuditMatcherDeserializer{}))
	des.AddTypedVerifierDeserializer(htlc2.ScriptType, htlc.NewTypedIdentityDeserializer(des))
	des.AddTypedVerifierDeserializer(multisig.Multisig, multisig.NewTypedIdentityDeserializer(des, des))
	des.AddTypedVerifierDeserializer(boolpolicy.Policy, boolpolicy.NewTypedIdentityDeserializer(des, des))

	return &Deserializer{Deserializer: common.NewDeserializer(des, des, des, des, des)}, nil
}

// PublicParamsDeserializer deserializes zkatsnark public parameters.
type PublicParamsDeserializer struct{}

// DeserializePublicParams deserializes the passed bytes into zkatsnark public parameters.
func (p *PublicParamsDeserializer) DeserializePublicParams(raw []byte, name driver.TokenDriverName, version driver.TokenDriverVersion) (*pp.PublicParams, error) {
	return pp.DeserializePublicParams(raw)
}

// EIDRHDeserializer returns enrollment ID and revocation handle behind the owners of token.
type EIDRHDeserializer = deserializer.EIDRHDeserializer

// NewEIDRHDeserializer returns a new zkatsnark EIDRHDeserializer.
func NewEIDRHDeserializer() *EIDRHDeserializer {
	d := deserializer.NewEIDRHDeserializer()
	d.AddDeserializer(idemix.IdentityType, &idemix.AuditInfoDeserializer{})
	d.AddDeserializer(idemixnym.IdentityType, &idemixnym.AuditInfoDeserializer{})
	d.AddDeserializer(pqidemix.IdentityType, &pqidemix.AuditInfoDeserializer{})
	d.AddDeserializer(x509.IdentityType, &x509.AuditInfoDeserializer{})
	d.AddDeserializer(htlc2.ScriptType, htlc.NewAuditDeserializer(d))
	d.AddDeserializer(multisig.Multisig, &multisig.AuditInfoDeserializer{})
	d.AddDeserializer(boolpolicy.Policy, boolpolicy.NewAuditInfoDeserializer(d))

	return d
}

// PublicParametersDeserializer contains the logic to deserialize public parameters
type PublicParametersDeserializer struct{}

// PublicParametersFromBytes unmarshals the passed bytes into zkatsnark public parameters.
func (d PublicParametersDeserializer) PublicParametersFromBytes(params []byte) (driver.PublicParameters, error) {
	ppp, err := pp.DeserializePublicParams(params)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to unmarshal public parameters")
	}

	return ppp, nil
}

// bn254NymIssuerKey holds pre-decoded BN254 issuer bases for zero-allocation
// Idemix NymSignature verification.
type bn254NymIssuerKey struct {
	hSk   bn254.G1Affine
	hRand bn254.G1Affine
	hash  [32]byte
}

func decodeBN254NymIssuerKey(rawIPK []byte, curveID mathlib.CurveID) *bn254NymIssuerKey {
	if curveID != mathlib.BN254 || len(rawIPK) == 0 {
		return nil
	}
	var protoIPK idemixcrypto.IssuerPublicKey
	if err := proto.Unmarshal(rawIPK, &protoIPK); err != nil {
		return nil
	}
	if protoIPK.HSk == nil || protoIPK.HRand == nil ||
		len(protoIPK.HSk.X) != 32 || len(protoIPK.HSk.Y) != 32 ||
		len(protoIPK.HRand.X) != 32 || len(protoIPK.HRand.Y) != 32 ||
		len(protoIPK.Hash) != 32 {
		return nil
	}
	var k bn254NymIssuerKey
	if k.hSk.X.SetBytesCanonical(protoIPK.HSk.X) != nil ||
		k.hSk.Y.SetBytesCanonical(protoIPK.HSk.Y) != nil ||
		k.hRand.X.SetBytesCanonical(protoIPK.HRand.X) != nil ||
		k.hRand.Y.SetBytesCanonical(protoIPK.HRand.Y) != nil {
		return nil
	}
	if !k.hSk.IsOnCurve() || !k.hRand.IsOnCurve() {
		return nil
	}
	copy(k.hash[:], protoIPK.Hash)

	return &k
}

// dedupNymDeserializer wraps idemixnym.Deserializer so returned verifiers
// support ephemeral intra-transaction deduplication of deterministic
// DeserializeAgainstNymEID / id.Validate() credential proofs when multiple
// inputs in the same transfer share identical (NymEID, sig.Creator), and
// zero-allocation streaming SHA-256 NymSignature verification on BN254.
type dedupNymDeserializer struct {
	*idemixnym.Deserializer
	backend  *idemix.Deserializer
	bn254IPK *bn254NymIssuerKey
}

func (d *dedupNymDeserializer) DeserializeVerifier(_ context.Context, id driver.Identity) (driver.Verifier, error) {
	return &dedupNymVerifier{
		nymEID:   id,
		backend:  d.backend,
		bn254IPK: d.bn254IPK,
	}, nil
}

type dedupNymVerifier struct {
	nymEID   []byte
	backend  *idemix.Deserializer
	bn254IPK *bn254NymIssuerKey
}

func (v *dedupNymVerifier) Verify(message, sigma []byte) error {
	return v.VerifyWithNymCache(message, sigma, nil)
}

// VerifyWithNymCache verifies an idemixnym signature, reusing a previously
// validated identity from cache (scoped to a single transaction) when
// (NymEID, sig.Creator) matches byte-for-byte. Every signature is still
// individually verified via the underlying pseudonym verifier.
func (v *dedupNymVerifier) VerifyWithNymCache(message, sigma []byte, cache map[string]driver.Verifier) error {
	return v.VerifyWithNymCacheAndBatch(message, sigma, cache, nil)
}

// NewNymBatch returns a transaction-scoped 2-way SHA-256 batcher for BN254
// NymSignature verification. Callers must call Flush before accepting the
// transaction.
func (v *dedupNymVerifier) NewNymBatch() any {
	return &nymSigBatch{}
}

// VerifyWithNymCacheAndBatch is like VerifyWithNymCache, optionally batching
// pairs of BN254 NymSignature SHA-256 challenges over the same message via
// 2-way interleaved SHA-NI.
func (v *dedupNymVerifier) VerifyWithNymCacheAndBatch(message, sigma []byte, cache map[string]driver.Verifier, batchAny any) error {
	sig := &nym.Signature{}
	if _, err := asn1.Unmarshal(sigma, sig); err != nil {
		return errors.Wrapf(
			err,
			"failed to verify idemix-plus signature [len=%d][%s]",
			len(sigma),
			utils.Hashable(sigma),
		)
	}

	var key string
	var verifier driver.Verifier
	if cache != nil {
		// Unambiguous length-prefixed key: len(nymEID) || nymEID || sig.Creator.
		buf := make([]byte, 0, 8+len(v.nymEID)+len(sig.Creator))
		buf = binary.AppendUvarint(buf, uint64(len(v.nymEID)))
		buf = append(buf, v.nymEID...)
		buf = append(buf, sig.Creator...)
		key = string(buf)
		verifier = cache[key]
	}

	if verifier == nil {
		id, err := v.backend.DeserializeAgainstNymEID(sig.Creator, v.nymEID)
		if err != nil {
			return errors.Wrapf(err, "failed to get idemix deserializer")
		}

		verifier = id.Identity
		if v.bn254IPK != nil && id.NymPublicKey != nil {
			if rawNym, nErr := id.NymPublicKey.Bytes(); nErr == nil && len(rawNym) == 64 {
				var nymAff bn254.G1Affine
				if nymAff.X.SetBytesCanonical(rawNym[:32]) == nil &&
					nymAff.Y.SetBytesCanonical(rawNym[32:64]) == nil &&
					nymAff.IsOnCurve() {
					verifier = &fastBN254NymVerifier{
						ipk:    v.bn254IPK,
						nym:    nymAff,
						nymRaw: nymAff.RawBytes(),
					}
				}
			}
		}
		if cache != nil {
			cache[key] = verifier
		}
	}

	if batch, ok := batchAny.(*nymSigBatch); ok && batch != nil {
		if fv, isFast := verifier.(*fastBN254NymVerifier); isFast {
			return fv.verifyBatched(message, sig.Signature, batch)
		}
	}

	return verifier.Verify(message, sig.Signature)
}

type nymSigBatch struct {
	hasPending bool
	header     [4 + 64 + 64 + 32]byte
	proofC     fr.Element
	nonce      [fr.Bytes]byte
	msg        []byte
}

func (b *nymSigBatch) Flush() error {
	if !b.hasPending {
		return nil
	}
	b.hasPending = false
	d := fastsha256.Sum256Two(b.header[:], b.msg)
	b.msg = nil

	return checkNymChallenge(d, b.nonce[:], &b.proofC)
}

func checkNymChallenge(d1 [32]byte, nonce []byte, expectedProofC *fr.Element) error {
	var c fr.Element
	c.SetBytes(d1[:])

	var buf2 [64]byte
	cBytes := c.Bytes()
	copy(buf2[0:32], cBytes[:])
	copy(buf2[32:64], nonce)
	d2 := fastsha256.Sum256(buf2[:])
	var proofC2 fr.Element
	proofC2.SetBytes(d2[:])

	if !proofC2.Equal(expectedProofC) {
		return errors.New("pseudonym signature invalid: zero-knowledge proof is invalid")
	}

	return nil
}

// fastBN254NymVerifier verifies Idemix BN254 pseudonym signatures identically
// to idemix.NymSignature.VerDecoded, but hashes "sign" || t || nym || ipk.Hash || msg
// in streaming fashion without allocating a len(msg) buffer or math/big limbs.
type fastBN254NymVerifier struct {
	ipk    *bn254NymIssuerKey
	nym    bn254.G1Affine
	nymRaw [64]byte
}

func frToStackBig(dst *big.Int, words *[4]big.Word, e *fr.Element) {
	if bits.UintSize == 64 {
		b := e.Bits()
		words[0] = big.Word(b[0])
		words[1] = big.Word(b[1])
		words[2] = big.Word(b[2])
		words[3] = big.Word(b[3])
		dst.SetBits(words[:])

		return
	}
	e.BigInt(dst)
}

func (v *fastBN254NymVerifier) prepareHeader(rawSig []byte, header *[4 + 64 + 64 + 32]byte, proofC *fr.Element, nonce *[fr.Bytes]byte) error {
	var sig idemixcrypto.NymSignature
	if err := proto.Unmarshal(rawSig, &sig); err != nil {
		return errors.Wrap(err, "error unmarshalling signature")
	}

	var proofSSk, proofSRNym, nonceElem fr.Element
	if len(sig.ProofC) != fr.Bytes || proofC.SetBytesCanonical(sig.ProofC) != nil ||
		len(sig.ProofSSk) != fr.Bytes || proofSSk.SetBytesCanonical(sig.ProofSSk) != nil ||
		len(sig.ProofSRNym) != fr.Bytes || proofSRNym.SetBytesCanonical(sig.ProofSRNym) != nil ||
		len(sig.Nonce) != fr.Bytes || nonceElem.SetBytesCanonical(sig.Nonce) != nil {
		return errors.New("pseudonym signature invalid: zero-knowledge proof is invalid")
	}
	copy(nonce[:], sig.Nonce)

	var sSkBig, sRNymBig, cBig big.Int
	var sSkW, sRNymW, cW [4]big.Word
	frToStackBig(&sSkBig, &sSkW, &proofSSk)
	frToStackBig(&sRNymBig, &sRNymW, &proofSRNym)
	frToStackBig(&cBig, &cW, proofC)

	var tJac, nymJac bn254.G1Jac
	tJac.JointScalarMultiplication(&v.ipk.hSk, &v.ipk.hRand, &sSkBig, &sRNymBig)
	nymJac.FromAffine(&v.nym)
	nymJac.ScalarMultiplication(&nymJac, &cBig)
	tJac.SubAssign(&nymJac)
	var tAff bn254.G1Affine
	tAff.FromJacobian(&tJac)

	copy(header[0:4], "sign")
	tRaw := tAff.RawBytes()
	copy(header[4:68], tRaw[:])
	copy(header[68:132], v.nymRaw[:])
	copy(header[132:164], v.ipk.hash[:])

	return nil
}

func (v *fastBN254NymVerifier) Verify(message, rawSig []byte) error {
	var header [4 + 64 + 64 + 32]byte
	var proofC fr.Element
	var nonce [fr.Bytes]byte
	if err := v.prepareHeader(rawSig, &header, &proofC, &nonce); err != nil {
		return err
	}
	d1 := fastsha256.Sum256Two(header[:], message)

	return checkNymChallenge(d1, nonce[:], &proofC)
}

func (v *fastBN254NymVerifier) verifyBatched(message, rawSig []byte, batch *nymSigBatch) error {
	var header [4 + 64 + 64 + 32]byte
	var proofC fr.Element
	var nonce [fr.Bytes]byte
	if err := v.prepareHeader(rawSig, &header, &proofC, &nonce); err != nil {
		return err
	}
	if !batch.hasPending {
		batch.header = header
		batch.proofC = proofC
		batch.nonce = nonce
		batch.msg = message
		batch.hasPending = true

		return nil
	}
	sameMsg := len(batch.msg) == len(message) && (len(message) == 0 || &batch.msg[0] == &message[0])
	if sameMsg {
		batch.hasPending = false
		batch.msg = nil
		dA, dB := fastsha256.Sum256TwoPair(batch.header[:], header[:], message)
		if err := checkNymChallenge(dA, batch.nonce[:], &batch.proofC); err != nil {
			return err
		}

		return checkNymChallenge(dB, nonce[:], &proofC)
	}
	if err := batch.Flush(); err != nil {
		return err
	}
	d1 := fastsha256.Sum256Two(header[:], message)

	return checkNymChallenge(d1, nonce[:], &proofC)
}

const maxCachedX509Verifiers = 1024

// fastECDSAVerifier verifies low-S ECDSA-SHA256 signatures using fastsha256
// (pure-SSE SHA-NI with entry VZEROUPPER on amd64).
type fastECDSAVerifier struct {
	pk *ecdsa.PublicKey
}

func (v *fastECDSAVerifier) Verify(message, sigma []byte) error {
	var signature x509crypto.ECDSASignature
	if _, err := asn1.Unmarshal(sigma, &signature); err != nil {
		return err
	}
	digest := fastsha256.Sum256(message)
	lowS, err := x509crypto.IsLowS(v.pk, signature.S)
	if err != nil {
		return err
	}
	if !lowS {
		return errors.New("signature is not in lowS")
	}
	if !ecdsa.Verify(v.pk, digest[:], signature.R, signature.S) {
		return errors.New("signature not valid")
	}

	return nil
}

// cachedX509Deserializer caches parsed immutable X.509 verifiers keyed by raw
// certificate bytes to avoid repeated PEM + ASN.1 X.509 parsing on every
// verification.
type cachedX509Deserializer struct {
	inner   x509.IdentityDeserializer
	mu      sync.RWMutex
	entries map[string]driver.Verifier
}

func newCachedX509Deserializer() *cachedX509Deserializer {
	return &cachedX509Deserializer{
		entries: make(map[string]driver.Verifier, 16),
	}
}

func (c *cachedX509Deserializer) DeserializeVerifier(ctx context.Context, id driver.Identity) (driver.Verifier, error) {
	key := string(id)
	c.mu.RLock()
	v, ok := c.entries[key]
	c.mu.RUnlock()
	if ok {
		return v, nil
	}
	var err error
	if genericKey, kErr := x509crypto.PemDecodeKey(id); kErr == nil {
		if pk, isECDSA := genericKey.(*ecdsa.PublicKey); isECDSA {
			v = &fastECDSAVerifier{pk: pk}
		}
	}
	if v == nil {
		v, err = c.inner.DeserializeVerifier(ctx, id)
		if err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	if len(c.entries) >= maxCachedX509Verifiers {
		clear(c.entries)
	}
	c.entries[key] = v
	c.mu.Unlock()

	return v, nil
}
