/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
	tdriver "github.com/LFDT-Panurus/panurus/token/driver"
	idriver "github.com/LFDT-Panurus/panurus/token/services/identity/driver"
	"github.com/LFDT-Panurus/panurus/token/services/logging"
	"github.com/LFDT-Panurus/panurus/token/services/utils"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

var logger = logging.MustGetLogger()

const (
	// IdentityType is not reserved in core Panurus (token/driver) and may collide with a future core type.
	IdentityType tdriver.IdentityType = 8
	// IdentityTypeString is the string identifier of the pqidemix identity type.
	IdentityTypeString tdriver.IdentityTypeString = "pqidemix"

	keystorePrefix = "pqidemix.sk."
)

// IdentityStoreService gives access to the signer info of the identities this
// key manager generated.
type IdentityStoreService interface {
	// GetSignerInfo returns the signer info bound to the given identity.
	GetSignerInfo(ctx context.Context, id []byte) ([]byte, error)
}

// SignerInfoVersionV1 is the only supported version of SignerInfo.
const SignerInfoVersionV1 = 1

// SignerInfo is what is needed to sign under a pseudonym, besides the wallet
// secret. It is kept by the identity store, which is not a secret store.
//
// EncESK is nonce || AES-256-GCM(ephemeral seed), encrypted under siKey
// (derived from the wallet secret via HKDF) with canonical length-prefixed
// additional data binding (nymEID, profile_id, ephem_alg_id, epk, nym_rh, pres).
type SignerInfo struct {
	Version    int    `json:"version"`
	ProfileID  uint8  `json:"profile_id"`
	EphemAlgID uint8  `json:"ephem_alg_id"`
	EncESK     []byte `json:"enc_esk"`
	EPK        []byte `json:"epk"`
	NymRH      []byte `json:"nym_rh"`
	Pres       []byte `json:"pres"`
}

const (
	// gcmNonceLen is the length of the AES-GCM nonce prefixed to an encrypted secret.
	gcmNonceLen = 12
	// gcmTagLen is the length of the AES-GCM authentication tag.
	gcmTagLen = 16
	// maxSignerInfoLen bounds the size of a signer info before parsing it.
	maxSignerInfoLen = 1 << 17
)

// decodeSignerInfo parses a signer info strictly: the input must be the
// canonical encoding json.Marshal produces, with valid version, profile/algorithm
// IDs, and exact per-algorithm field lengths.
func decodeSignerInfo(raw []byte) (*SignerInfo, error) {
	if len(raw) == 0 || len(raw) > maxSignerInfoLen {
		return nil, errors.Errorf("invalid signer info length [%d]", len(raw))
	}
	info := &SignerInfo{}
	if err := unmarshalSignerInfoCanonical(raw, info); err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal the signer info")
	}
	if info.Version != SignerInfoVersionV1 {
		return nil, errors.Errorf("unsupported signer info version [%d]", info.Version)
	}
	if err := ValidateProfileID(info.ProfileID); err != nil {
		return nil, err
	}
	if err := ephem.ValidateAlgID(info.EphemAlgID); err != nil {
		return nil, err
	}
	seedLen, err := ephem.SeedLen(info.EphemAlgID)
	if err != nil {
		return nil, err
	}
	if len(info.EncESK) != gcmNonceLen+seedLen+gcmTagLen {
		return nil, errors.New("invalid encrypted ephemeral seed in the signer info")
	}
	epkLen, err := ephem.PubKeyLen(info.EphemAlgID)
	if err != nil {
		return nil, err
	}
	if len(info.EPK) != epkLen {
		return nil, errors.New("invalid ephemeral public key in the signer info")
	}
	if len(info.NymRH) != maxNymLen {
		return nil, errors.New("invalid nymRH in the signer info")
	}
	if len(info.Pres) == 0 || len(info.Pres) > anoncreds.MaxLenPres() {
		return nil, errors.New("invalid presentation in the signer info")
	}

	return info, nil
}

// signerInfoAEAD returns the AEAD that protects ephemeral seeds at rest.
func signerInfoAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create the signer info cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create the signer info cipher")
	}

	return aead, nil
}

// sealSecret encrypts plaintext under key with the additional data ad.
func sealSecret(key, ad, plaintext []byte) ([]byte, error) {
	aead, err := signerInfoAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcmNonceLen, gcmNonceLen+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.Wrap(err, "failed to sample the nonce")
	}

	return aead.Seal(nonce, nonce, plaintext, ad), nil
}

// openSecret decrypts ciphertext sealed by sealSecret.
func openSecret(key, ad, enc []byte) ([]byte, error) {
	aead, err := signerInfoAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(enc) < gcmNonceLen {
		return nil, errors.New("invalid encrypted secret")
	}
	plain, err := aead.Open(nil, enc[:gcmNonceLen], enc[gcmNonceLen:], ad)
	if err != nil {
		return nil, errors.New("failed to decrypt the ephemeral seed: it is not of this wallet, or not of this identity")
	}

	return plain, nil
}

// KeyManager generates and recognizes post-quantum anonymous identities.
type KeyManager struct {
	*Deserializer

	conf *Config

	// remote is set at construction and never changes: the wallet secret is not available
	remote bool
	// attrs are public/hashed attributes (attrs[IdxUSK] aliases usk, wiped on Close under secretMu)
	attrs [][]byte

	// secretMu synchronizes readers of usk and siKey (Identity, DeserializeSigner)
	// against Close(), which wipes usk and siKey only after all readers exit.
	secretMu     sync.RWMutex
	secretClosed bool
	usk          []byte
	siKey        []byte

	// user generates the presentations, nil for a remote key manager. It is
	// safe for concurrent presentations; limiter bounds how many run at once.
	user    *anoncreds.User
	limiter *ProverLimiter
	// done is closed by Close, releasing calls waiting for the limiter.
	done chan struct{}

	// mu serializes Close; closed allows lock-free isClosed checks.
	mu     sync.Mutex
	closed atomic.Bool

	identityStore IdentityStoreService
}

// KeyManagerOption configures a key manager.
type KeyManagerOption func(*keyManagerOptions)

type keyManagerOptions struct {
	limiter *ProverLimiter
	desOpts []DeserializerOption
}

// WithProverLimiter makes the key manager share limiter with other key
// managers, bounding the presentations generated at the same time by all of
// them. By default each key manager has its own limiter of DefaultProverLimit.
func WithProverLimiter(limiter *ProverLimiter) KeyManagerOption {
	return func(o *keyManagerOptions) { o.limiter = limiter }
}

// WithDeserializerOptions passes additional DeserializerOption values to the
// KeyManager's embedded Deserializer.
func WithDeserializerOptions(opts ...DeserializerOption) KeyManagerOption {
	return func(o *keyManagerOptions) { o.desOpts = append(o.desOpts, opts...) }
}

// NewKeyManager creates a key manager from the configuration. The wallet secret
// is taken from the configuration (and then stored in the keystore), or loaded
// from the keystore through the SKI of the configuration. A configuration
// without signer yields a remote key manager that can only verify.
func NewKeyManager(conf *Config, keystore idriver.Keystore, identityStore IdentityStoreService, opts ...KeyManagerOption) (*KeyManager, error) {
	options := keyManagerOptions{}
	for _, opt := range opts {
		opt(&options)
	}
	if conf == nil {
		return nil, errors.New("no pqidemix config provided")
	}
	if err := conf.validate(nil); err != nil {
		return nil, err
	}
	desOpts := append([]DeserializerOption{WithAllowedEphemAlgs(conf.EphemAlgID)}, options.desOpts...)
	des, err := NewDeserializer(conf.IPK, desOpts...)
	if err != nil {
		return nil, err
	}
	sanitized := *conf
	sanitized.IPK = bytes.Clone(conf.IPK)
	if conf.Signer != nil {
		sc := *conf.Signer
		sc.Cred = bytes.Clone(conf.Signer.Cred)
		sc.Sk = nil
		sc.Ski = bytes.Clone(conf.Signer.Ski)
		sanitized.Signer = &sc
	}

	km := &KeyManager{
		Deserializer:  des,
		conf:          &sanitized,
		identityStore: identityStore,
		remote:        true,
		done:          make(chan struct{}),
	}
	ok := false
	defer func() {
		if !ok {
			des.Close()
			clear(km.usk)
			clear(km.siKey)
		}
	}()
	if conf.Signer == nil {
		logger.Debugf("pqidemix config [%s] has no signer, it will be considered remote", conf.Name)
		ok = true

		return km, nil
	}

	secret := conf.Signer.Sk
	fromConf := len(secret) != 0
	switch {
	case fromConf:
		// stored only once validated, below
	case len(conf.Signer.Ski) != 0 && keystore != nil:
		if err := keystore.Get(keystorePrefix+hex.EncodeToString(conf.Signer.Ski), &secret); err != nil {
			return nil, errors.Wrapf(err, "failed to retrieve the wallet secret with ski [%s]", hex.EncodeToString(conf.Signer.Ski))
		}
		defer clear(secret)
	default:
		logger.Debugf("pqidemix config [%s] has no secret, it will be considered remote", conf.Name)
		ok = true

		return km, nil
	}
	if len(secret) != anoncreds.AttrLen+anoncreds.MaxLenUserState() {
		return nil, errors.New("invalid wallet secret")
	}
	if len(conf.Signer.Cred) == 0 {
		return nil, errors.New("no credential found")
	}

	km.usk = append([]byte(nil), secret[:anoncreds.AttrLen]...)
	km.attrs = attributes(km.usk, conf.Signer.OU, conf.Signer.EnrollmentID, conf.Signer.RevocationHandle, conf.Signer.Role)
	if km.siKey, err = signerInfoKey(conf.IPK, secret); err != nil {
		return nil, errors.Wrap(err, "failed to derive the signer info key")
	}
	user, err := anoncreds.NewUser(conf.IPK)
	if err != nil {
		return nil, err
	}
	if err := user.Import(secret[anoncreds.AttrLen:], km.attrs); err != nil {
		user.Clear()

		return nil, errors.Wrap(err, "failed to import the user state")
	}
	if err := user.CredVerify(conf.Signer.Cred); err != nil {
		user.Clear()

		return nil, errors.Wrap(err, "credential is not cryptographically valid")
	}
	if fromConf {
		ski := secretKeyIdentifier(conf.IPK, secret[:anoncreds.AttrLen])
		if keystore != nil {
			if err := keystore.Put(keystorePrefix+hex.EncodeToString(ski), secret); err != nil {
				user.Clear()

				return nil, errors.Wrap(err, "failed to store the wallet secret")
			}
		}
		conf.Signer.Ski = ski
		km.conf.Signer.Ski = bytes.Clone(ski)
	}
	km.user = user
	km.limiter = options.limiter
	if km.limiter == nil {
		km.limiter = NewProverLimiter(0)
	}
	km.remote = false
	ok = true

	return km, nil
}

// Close releases the prover/verifier state and wipes secret key material (usk
// and siKey) held by the key manager. It is idempotent and safe to call
// concurrently with all other methods; afterwards Identity, DeserializeSigner,
// and verifications fail. Signers already returned keep working.
func (k *KeyManager) Close() {
	k.mu.Lock()
	first := !k.closed.Swap(true)
	k.mu.Unlock()
	if first && k.done != nil {
		close(k.done)
	}
	// waits for presentations in progress
	k.user.Clear()
	k.pv.Close()
	// waits for any in-flight secret readers before wiping usk and siKey
	k.secretMu.Lock()
	k.secretClosed = true
	clear(k.usk)
	clear(k.siKey)
	k.secretMu.Unlock()
}

// isClosed reports whether Close was called.
func (k *KeyManager) isClosed() bool {
	return k.closed.Load()
}

func (k *KeyManager) sealESK(ad, seed []byte) ([]byte, error) {
	k.secretMu.RLock()
	defer k.secretMu.RUnlock()
	if k.secretClosed {
		return nil, errClosed
	}

	return sealSecret(k.siKey, ad, seed)
}

func (k *KeyManager) openESK(ad, enc []byte) ([]byte, error) {
	k.secretMu.RLock()
	defer k.secretMu.RUnlock()
	if k.secretClosed {
		return nil, errClosed
	}

	return openSecret(k.siKey, ad, enc)
}

// Config returns a deep clone of the configuration, without secret material.
func (k *KeyManager) Config() *Config { return k.conf.clone() }

// IsRemote returns true if the wallet secret is not available locally. It does
// not change over the lifetime of the key manager, Close included.
func (k *KeyManager) IsRemote() bool { return k.remote }

// Anonymous returns true: identities are pseudonymous.
func (k *KeyManager) Anonymous() bool { return true }

// IdentityType returns the type of the identities.
func (k *KeyManager) IdentityType() idriver.IdentityType { return IdentityType }

// EnrollmentID returns the enrollment id of the wallet.
func (k *KeyManager) EnrollmentID() string {
	if k.conf.Signer == nil {
		return ""
	}

	return k.conf.Signer.EnrollmentID
}

// String returns a string representation of the key manager.
func (k *KeyManager) String() string {
	return fmt.Sprintf("PQIdemix KeyManager [%s]", utils.Hashable(k.conf.IPK).String())
}

// Identity generates a fresh pseudonym, the commitment nymEID to the
// enrollment id, bound to a fresh ephemeral ML-DSA signing keypair via P2.
//
// If auditInfo is passed (Option 1 Alice key recovery / pseudonym reuse), it
// must have the same EnrollmentID and ProfileID as this wallet: nymEID is
// reconstructed from auditInfo's OpeningEID. If auditInfo also has the same
// RevocationHandle, nymRH is reused; otherwise (key recovery under a new
// credential with RH') a fresh nymRH is sampled for the wallet's current RH.
func (k *KeyManager) Identity(ctx context.Context, auditInfo []byte) (*idriver.IdentityDescriptor, error) {
	if k.IsRemote() {
		return nil, errors.New("remote key manager cannot generate identities")
	}
	if k.isClosed() {
		return nil, errClosed
	}
	eid, rh := k.conf.Signer.EnrollmentID, k.conf.Signer.RevocationHandle
	profileID, algID := k.conf.ProfileID, k.conf.EphemAlgID

	comEID, comRH, err := k.eidRHCommitments(auditInfo)
	if err != nil {
		return nil, err
	}
	defer comEID.Clear()
	defer comRH.Clear()

	seed, epk, es, err := ephem.KeyGenWithSigner(algID)
	if err != nil {
		return nil, errors.Wrap(err, "failed to generate ephemeral keypair")
	}
	defer clear(seed)
	signerOwned := false
	defer func() {
		if !signerOwned {
			es.Close()
		}
	}()

	id := comEID.Nym
	p2Ctx := ctxP2(profileID, algID, k.conf.IPK, id, comRH.Nym, epk)
	// the wallet user is read-only: presentations run concurrently, bounded by the limiter
	pres, err := k.present(ctx, []*anoncreds.Commitment{comEID, comRH}, p2Ctx)
	if err != nil {
		return nil, errors.Wrap(err, "failed to generate the presentation")
	}

	openingEID, err := comEID.Opening()
	if err != nil {
		return nil, errors.Wrap(err, "failed to export the opening of nymEID")
	}
	openingRH, err := comRH.Opening()
	if err != nil {
		return nil, errors.Wrap(err, "failed to export the opening of nymRH")
	}
	ai := &AuditInfo{
		Version:    AuditInfoVersionV1,
		ProfileID:  profileID,
		EphemAlgID: algID,
		EID:        eid,
		RH:         rh,
		NymEID:     id,
		NymRH:      comRH.Nym,
		OpeningEID: openingEID,
		OpeningRH:  openingRH,
		EPK:        epk,
		Pres:       pres,
	}
	aiRaw, err := ai.Bytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize the audit info")
	}

	ad := signerInfoAD(id, profileID, algID, epk, comRH.Nym, pres)
	encESK, err := k.sealESK(ad, seed)
	if err != nil {
		return nil, err
	}
	signerInfoRaw, err := json.Marshal(&SignerInfo{
		Version:    SignerInfoVersionV1,
		ProfileID:  profileID,
		EphemAlgID: algID,
		EncESK:     encESK,
		EPK:        epk,
		NymRH:      comRH.Nym,
		Pres:       pres,
	})
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize the signer info")
	}

	signer := newSignerWithEphem(profileID, algID, k.conf.IPK, id, bytes.Clone(comRH.Nym), epk, pres, es)
	signerOwned = true
	logger.DebugfContext(ctx, "new pqidemix identity generated with [%s:%s]", eid, utils.Hashable(rh))

	return &idriver.IdentityDescriptor{
		Identity:   bytes.Clone(id),
		AuditInfo:  aiRaw,
		Signer:     signer,
		SignerInfo: signerInfoRaw,
		Verifier:   &Verifier{nymEID: bytes.Clone(id), pv: k.pv},
	}, nil
}

// eidRHCommitments returns the commitments to the enrollment id and the
// revocation handle of the wallet: fresh ones, or (under Option 1 Alice key
// recovery) reconstructed from auditInfo. The caller clears them.
func (k *KeyManager) eidRHCommitments(auditInfo []byte) (*anoncreds.Commitment, *anoncreds.Commitment, error) {
	attrEID, attrRH := k.attrs[IdxEID], k.attrs[IdxRH]
	if len(auditInfo) == 0 {
		comEID, err := anoncreds.Commit(attrEID)
		if err != nil {
			return nil, nil, err
		}
		comRH, err := anoncreds.Commit(attrRH)
		if err != nil {
			comEID.Clear()

			return nil, nil, err
		}

		return comEID, comRH, nil
	}

	ai, err := DeserializeAuditInfo(auditInfo)
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed to deserialize the passed audit info")
	}
	defer func() {
		clear(ai.OpeningEID)
		clear(ai.OpeningRH)
	}()
	if ai.EID != k.conf.Signer.EnrollmentID {
		return nil, nil, errors.New("the passed audit info is for another enrollment id")
	}
	if ai.ProfileID != k.conf.ProfileID {
		return nil, nil, errors.Errorf("the passed audit info profile [0x%02x] does not match wallet profile [0x%02x]", ai.ProfileID, k.conf.ProfileID)
	}
	comEID, err := anoncreds.CommitWithOpening(attrEID, ai.OpeningEID)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(comEID.Nym, ai.NymEID) {
		comEID.Clear()

		return nil, nil, errors.New("the opening of the passed audit info does not open its nymEID")
	}

	var comRH *anoncreds.Commitment
	if ai.RH == k.conf.Signer.RevocationHandle {
		comRH, err = anoncreds.CommitWithOpening(attrRH, ai.OpeningRH)
		if err != nil {
			comEID.Clear()

			return nil, nil, err
		}
		if !bytes.Equal(comRH.Nym, ai.NymRH) {
			comEID.Clear()
			comRH.Clear()

			return nil, nil, errors.New("the opening of the passed audit info does not open its nymRH")
		}
	} else {
		// Option 1 Alice key recovery: new credential has a fresh revocation handle RH'
		comRH, err = anoncreds.Commit(attrRH)
		if err != nil {
			comEID.Clear()

			return nil, nil, err
		}
	}

	return comEID, comRH, nil
}

// present generates the presentation of the commitments coms bound to p2Ctx.
// The limiter slot is given back even if PresGen panics: the limiter may be
// shared with other key managers.
func (k *KeyManager) present(ctx context.Context, coms []*anoncreds.Commitment, p2Ctx []byte) ([]byte, error) {
	if err := k.limiter.acquire(ctx, k.done); err != nil {
		return nil, err
	}
	defer k.limiter.release()
	pres, err := k.user.PresGen(k.conf.Signer.Cred, nil, coms, idxCom, p2Ctx)
	if err != nil && k.isClosed() {
		return nil, errClosed
	}

	return pres, err
}

// DeserializeVerifier returns the verifier of the given pseudonym.
func (k *KeyManager) DeserializeVerifier(ctx context.Context, raw []byte) (tdriver.Verifier, error) {
	return k.Deserializer.DeserializeVerifier(ctx, raw)
}

// DeserializeSigner rebuilds the signer of an identity generated by this key manager.
func (k *KeyManager) DeserializeSigner(ctx context.Context, raw []byte) (tdriver.Signer, error) {
	return k.deserializeSigner(ctx, raw)
}

// DeserializeSignerNoProbe is DeserializeSigner: rebuilding the signer already
// checks that the secrets match the identity, there is no costly probe to skip.
func (k *KeyManager) DeserializeSignerNoProbe(ctx context.Context, raw []byte) (tdriver.Signer, error) {
	return k.deserializeSigner(ctx, raw)
}

// DeserializeSigningIdentity deserializes a signing identity from the given raw bytes.
func (k *KeyManager) DeserializeSigningIdentity(ctx context.Context, raw []byte) (tdriver.SigningIdentity, error) {
	s, err := k.deserializeSigner(ctx, raw)
	if err != nil {
		return nil, err
	}

	return &signingIdentity{Signer: s, id: bytes.Clone(raw)}, nil
}

func (k *KeyManager) deserializeSigner(ctx context.Context, raw []byte) (*Signer, error) {
	if k.IsRemote() {
		return nil, errors.New("no local wallet secret for this key manager")
	}
	if k.isClosed() {
		return nil, errClosed
	}
	if k.identityStore == nil {
		return nil, errors.New("no identity store available")
	}
	if err := checkIdentity(raw); err != nil {
		return nil, err
	}
	infoRaw, err := k.identityStore.GetSignerInfo(ctx, raw)
	if err != nil {
		return nil, errors.Wrap(err, "failed to retrieve the signer info")
	}
	if len(infoRaw) == 0 {
		return nil, errors.Errorf("no signer info found for identity [%s]", tdriver.Identity(raw).UniqueID())
	}
	info, err := decodeSignerInfo(infoRaw)
	if err != nil {
		return nil, err
	}
	ad := signerInfoAD(raw, info.ProfileID, info.EphemAlgID, info.EPK, info.NymRH, info.Pres)
	seed, err := k.openESK(ad, info.EncESK)
	if err != nil {
		return nil, err
	}
	defer clear(seed)

	es, err := ephem.NewSignerChecked(info.EphemAlgID, seed, info.EPK)
	if err != nil {
		return nil, errors.Wrap(err, "decrypted ephemeral seed does not match signer info public key")
	}

	return newSignerWithEphem(info.ProfileID, info.EphemAlgID, k.conf.IPK, raw, info.NymRH, info.EPK, info.Pres, es), nil
}

// Info returns a string that includes the given identity. If auditInfo is
// provided, the identity is verified against it and the enrollment id is added.
func (k *KeyManager) Info(ctx context.Context, raw []byte, auditInfo []byte) (string, error) {
	return k.Deserializer.Info(ctx, raw, auditInfo)
}

// Signer signs under a pseudonym using the ephemeral ML-DSA keypair bound into
// its P2 presentation.
//
// Tradeoff note: Signer caches the expanded ML-DSA private key (~4 KB) in
// ephemSigner so Sign runs in ~0.26 ms instead of ~0.40 ms (re-expanding from
// the 32-byte seed on every call). tdriver.Signer has no Close method.
type Signer struct {
	profileID   uint8
	ephemAlgID  uint8
	epk         []byte
	nymRH       []byte
	pres        []byte
	sigCtx      []byte
	ephemSigner *ephem.Signer
}

var _ tdriver.Signer = (*Signer)(nil)

func newSignerWithEphem(profileID, algID uint8, ipk, nymEID, nymRH, epk, pres []byte, es *ephem.Signer) *Signer {
	return &Signer{
		profileID:   profileID,
		ephemAlgID:  algID,
		epk:         epk,
		nymRH:       nymRH,
		pres:        pres,
		sigCtx:      ctxSig(profileID, algID, ipk, nymEID, nymRH),
		ephemSigner: es,
	}
}

// Sign signs message using the ephemeral ML-DSA keypair bound to this pseudonym.
func (s *Signer) Sign(message []byte) ([]byte, error) {
	if s == nil {
		return nil, ephem.ErrClosed
	}
	ephemSig, err := s.ephemSigner.Sign(s.sigCtx, message)
	if err != nil {
		return nil, errors.Wrap(err, "failed to produce ephemeral signature")
	}

	return marshalSignature(&Signature{
		ProfileID:  int(s.profileID),
		EphemAlgID: int(s.ephemAlgID),
		EPK:        s.epk,
		NymRH:      s.nymRH,
		Pres:       s.pres,
		EphemSig:   ephemSig,
	})
}

// Close wipes the cached expanded ephemeral private key held by Signer.
func (s *Signer) Close() {
	if s != nil {
		s.ephemSigner.Close()
	}
}

type signingIdentity struct {
	*Signer
	id []byte
}

// Serialize returns a copy of the serialized identity.
func (s *signingIdentity) Serialize() ([]byte, error) { return bytes.Clone(s.id), nil }
