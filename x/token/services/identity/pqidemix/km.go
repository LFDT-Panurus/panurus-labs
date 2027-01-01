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
	"fmt"
	"runtime"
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
	IdentityType tdriver.IdentityType = 7
	// IdentityTypeString is the string identifier of the pqidemix identity type.
	IdentityTypeString tdriver.IdentityTypeString = "pqidemix"

	keystorePrefix = "pqidemix.sk."
)

// IdentityStoreService gives access to the signer info of the identities this
// key manager generated.
type IdentityStoreService interface {
	// GetSignerInfo returns the signer info bound to the given identity.
	// The returned slice must not be mutated after return.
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

// validateSignerInfoFields checks version, profile/algorithm IDs, and exact
// per-algorithm field lengths (with presLen passed explicitly so streaming
// decoders do not need to allocate the decoded presentation).
func validateSignerInfoFields(info *SignerInfo, presLen int) error {
	if info.Version != SignerInfoVersionV1 {
		return errors.Errorf("unsupported signer info version [%d]", info.Version)
	}
	if err := ValidateProfileID(info.ProfileID); err != nil {
		return err
	}
	if err := ephem.ValidateAlgID(info.EphemAlgID); err != nil {
		return err
	}
	seedLen, err := ephem.SeedLen(info.EphemAlgID)
	if err != nil {
		return err
	}
	if len(info.EncESK) != gcmNonceLen+seedLen+gcmTagLen {
		return errors.New("invalid encrypted ephemeral seed in the signer info")
	}
	epkLen, err := ephem.PubKeyLen(info.EphemAlgID)
	if err != nil {
		return err
	}
	if len(info.EPK) != epkLen {
		return errors.New("invalid ephemeral public key in the signer info")
	}
	if len(info.NymRH) != maxNymLen {
		return errors.New("invalid nymRH in the signer info")
	}
	if presLen <= 0 || presLen > anoncreds.MaxLenPres() {
		return errors.New("invalid presentation in the signer info")
	}

	return nil
}

// decodeSignerInfoInto parses a signer info strictly into info.
func decodeSignerInfoInto(raw []byte, info *SignerInfo) error {
	if len(raw) == 0 || len(raw) > maxSignerInfoLen {
		return errors.Errorf("invalid signer info length [%d]", len(raw))
	}
	if err := unmarshalSignerInfoCanonical(raw, info); err != nil {
		return errors.Wrap(err, "failed to unmarshal the signer info")
	}

	return validateSignerInfoFields(info, len(info.Pres))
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

// openSecretInto decrypts ciphertext sealed by sealSecret directly into dst
// (which must have exact length len(enc)-gcmNonceLen-gcmTagLen) so the
// plaintext secret never escapes to the heap.
func openSecretInto(dst, key, ad, enc []byte) error {
	if len(enc) != gcmNonceLen+len(dst)+gcmTagLen {
		return errors.New("invalid encrypted secret")
	}
	aead, err := signerInfoAEAD(key)
	if err != nil {
		return err
	}
	out, err := aead.Open(dst[:0], enc[:gcmNonceLen], enc[gcmNonceLen:], ad)
	if err != nil || len(out) != len(dst) {
		return errors.New("failed to decrypt the ephemeral seed: it is not of this wallet, or not of this identity")
	}

	return nil
}

const secretLockShards = 64

// secretShard is padded to 128 bytes (two 64-byte cache lines) to prevent
// false sharing under Intel Xeon L2 spatial prefetching across 2 sockets.
type secretShard struct {
	mu     sync.RWMutex
	closed bool
	_      [128 - 25]byte
}

// KeyManager generates and recognizes post-quantum anonymous identities.
type KeyManager struct {
	*Deserializer

	conf *Config

	// remote is set at construction and never changes: the wallet secret is not available
	remote bool
	// attrs are public/hashed attributes (attrs[IdxUSK] aliases usk, wiped on Close under secretShards)
	attrs [][]byte

	// secretShards synchronizes concurrent readers of siKey (Identity,
	// DeserializeSigner, Signer.Sign) against Close() without bouncing a single
	// RWMutex cache line across sockets. Held via pointer to isolate it from
	// KeyManager's read-mostly fields.
	secretShards *[secretLockShards]secretShard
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
		secretShards:  new([secretLockShards]secretShard),
		identityStore: identityStore,
		remote:        true,
		done:          make(chan struct{}),
	}
	ok := false
	defer func() {
		if !ok {
			des.Close()
			wipeBytes(km.usk)
			wipeBytes(km.siKey)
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
		defer wipeBytes(secret)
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
// verifications, and Sign calls on outstanding Signers fail.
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
	// waits for all in-flight secret readers across all shards before wiping
	// usk and siKey (locked in strictly ascending shard order: deadlock-free).
	for i := range k.secretShards {
		k.secretShards[i].mu.Lock()
		k.secretShards[i].closed = true
	}
	wipeBytes(k.usk)
	wipeBytes(k.siKey)
	for i := range k.secretShards {
		k.secretShards[i].mu.Unlock()
	}
}

// isClosed reports whether Close was called.
func (k *KeyManager) isClosed() bool {
	return k.closed.Load()
}

func (k *KeyManager) secretShardFor(ad []byte) *secretShard {
	var idx uint8
	if len(ad) > 0 {
		idx = ad[0] & (secretLockShards - 1)
	}

	return &k.secretShards[idx]
}

func (k *KeyManager) sealESK(ad, seed []byte) ([]byte, error) {
	var keyBuf [signerInfoKeyLen]byte
	defer func() {
		wipeBytes(keyBuf[:])
		runtime.KeepAlive(&keyBuf)
	}()
	shard := k.secretShardFor(ad)
	shard.mu.RLock()
	if shard.closed {
		shard.mu.RUnlock()

		return nil, errClosed
	}
	copy(keyBuf[:], k.siKey)
	shard.mu.RUnlock()

	return sealSecret(keyBuf[:], ad, seed)
}

func (k *KeyManager) openESKInto(dst *[32]byte, ad, enc []byte) error {
	var keyBuf [signerInfoKeyLen]byte
	defer func() {
		wipeBytes(keyBuf[:])
		runtime.KeepAlive(&keyBuf)
	}()
	shard := k.secretShardFor(ad)
	shard.mu.RLock()
	if shard.closed {
		shard.mu.RUnlock()

		return errClosed
	}
	copy(keyBuf[:], k.siKey)
	shard.mu.RUnlock()

	return openSecretInto(dst[:], keyBuf[:], ad, enc)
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

	seed, epk, err := ephem.KeyGen(algID)
	if err != nil {
		return nil, errors.Wrap(err, "failed to generate ephemeral keypair")
	}
	defer wipeBytes(seed)

	id := comEID.Nym
	var p2CtxBuf [3072]byte
	p2Ctx := ctxP2HashedInto(p2CtxBuf[:0], profileID, algID, k.pv.ipkHash, id, comRH.Nym, epk)
	// the wallet user is read-only: presentations run concurrently, bounded by the limiter
	pres, err := k.present(ctx, []*anoncreds.Commitment{comEID, comRH}, p2Ctx)
	if err != nil {
		return nil, errors.Wrap(err, "failed to generate the presentation")
	}

	openingEID, err := comEID.Opening()
	if err != nil {
		return nil, errors.Wrap(err, "failed to export the opening of nymEID")
	}
	defer wipeBytes(openingEID)
	openingRH, err := comRH.Opening()
	if err != nil {
		return nil, errors.Wrap(err, "failed to export the opening of nymRH")
	}
	defer wipeBytes(openingRH)
	var adBuf [32]byte
	ad := signerInfoADInto(&adBuf, id, profileID, algID, epk, comRH.Nym, pres)
	encESK, err := k.sealESK(ad, seed)
	if err != nil {
		return nil, err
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
	si := &SignerInfo{
		Version:    SignerInfoVersionV1,
		ProfileID:  profileID,
		EphemAlgID: algID,
		EncESK:     encESK,
		EPK:        epk,
		NymRH:      comRH.Nym,
		Pres:       pres,
	}
	aiRaw, err := ai.Bytes()
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize the audit info")
	}
	signerInfoRaw, err := marshalSignerInfoCanonical(si)
	if err != nil {
		return nil, errors.Wrap(err, "failed to serialize the signer info")
	}

	var sigCtxBuf [ctxSigLen]byte
	ctxSigHashedInto(&sigCtxBuf, profileID, algID, k.pv.ipkHash, id, comRH.Nym)
	signer := &Signer{
		km:         k,
		profileID:  profileID,
		ephemAlgID: algID,
		encESK:     encESK,
		ad:         adBuf,
		epk:        epk,
		nymRH:      bytes.Clone(comRH.Nym),
		pres:       pres,
		sigCtx:     sigCtxBuf,
	}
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
		wipeBytes(ai.OpeningEID)
		wipeBytes(ai.OpeningRH)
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
	if len(infoRaw) > maxSignerInfoLen {
		return nil, errors.Errorf("invalid signer info length [%d]", len(infoRaw))
	}

	var info SignerInfo
	var ad [32]byte
	var presB64 []byte
	var presLen int

	// Fast streaming path: avoids heap-allocating the ~40 KiB decoded
	// presentation (>32 KB Go large-object class) during DeserializeSigner.
	if b64, pLen, ok := unmarshalSignerInfoStreamingPres(infoRaw, &info); ok {
		if err := validateSignerInfoFields(&info, pLen); err != nil {
			return nil, err
		}
		if _, streamOK := signerInfoADStreamingInto(&ad, raw, info.ProfileID, info.EphemAlgID, info.EPK, info.NymRH, b64, pLen); streamOK {
			presB64 = b64
			presLen = pLen
		} else {
			if err := decodeSignerInfoInto(infoRaw, &info); err != nil {
				return nil, err
			}
			signerInfoADInto(&ad, raw, info.ProfileID, info.EphemAlgID, info.EPK, info.NymRH, info.Pres)
		}
	} else {
		if err := decodeSignerInfoInto(infoRaw, &info); err != nil {
			return nil, err
		}
		signerInfoADInto(&ad, raw, info.ProfileID, info.EphemAlgID, info.EPK, info.NymRH, info.Pres)
	}

	// Verify wallet ownership via AES-GCM authentication before returning a
	// Signer (required by Panurus's TypedSignerDeserializerMultiplex fallback)
	// and wipe the stack-local decrypted seed immediately.
	var seed [32]byte
	defer func() {
		wipeBytes(seed[:])
		runtime.KeepAlive(&seed)
	}()
	if err := k.openESKInto(&seed, ad[:], info.EncESK); err != nil {
		return nil, err
	}

	var sigCtx [ctxSigLen]byte
	ctxSigHashedInto(&sigCtx, info.ProfileID, info.EphemAlgID, k.pv.ipkHash, raw, info.NymRH)

	return &Signer{
		km:         k,
		profileID:  info.ProfileID,
		ephemAlgID: info.EphemAlgID,
		encESK:     info.EncESK,
		ad:         ad,
		epk:        info.EPK,
		nymRH:      info.NymRH,
		pres:       info.Pres,
		presB64:    presB64,
		presLen:    presLen,
		sigCtx:     sigCtx,
	}, nil
}

// Info returns a string that includes the given identity. If auditInfo is
// provided, the identity is verified against it and the enrollment id is added.
func (k *KeyManager) Info(ctx context.Context, raw []byte, auditInfo []byte) (string, error) {
	return k.Deserializer.Info(ctx, raw, auditInfo)
}

// Signer signs under a pseudonym using the ephemeral ML-DSA keypair bound into
// its P2 presentation. It holds only public metadata and the AES-GCM ciphertext
// EncESK (never a plaintext seed or expanded private key); each Sign decrypts
// the seed, expands and verifies the keypair, signs, and wipes all secret
// material before returning.
type Signer struct {
	km         *KeyManager
	profileID  uint8
	ephemAlgID uint8
	encESK     []byte
	ad         [32]byte
	epk        []byte
	nymRH      []byte
	pres       []byte
	presB64    []byte
	presLen    int
	sigCtx     [ctxSigLen]byte
}

var _ tdriver.Signer = (*Signer)(nil)

// Sign signs message using the ephemeral ML-DSA keypair bound to this pseudonym.
func (s *Signer) Sign(message []byte) ([]byte, error) {
	if s == nil || s.km == nil {
		return nil, ephem.ErrClosed
	}
	var seed [32]byte
	defer func() {
		wipeBytes(seed[:])
		runtime.KeepAlive(&seed)
	}()
	if err := s.km.openESKInto(&seed, s.ad[:], s.encESK); err != nil {
		return nil, err
	}

	var raw []byte
	var sigOff int
	var err error
	if len(s.presB64) > 0 {
		raw, sigOff, err = allocSignatureBufferFromB64(s.profileID, s.ephemAlgID, s.epk, s.nymRH, s.presB64, s.presLen)
	} else {
		raw, sigOff, err = allocSignatureBuffer(s.profileID, s.ephemAlgID, s.epk, s.nymRH, s.pres)
	}
	if err != nil {
		return nil, err
	}
	if err := ephem.SignCheckedTo(s.ephemAlgID, seed[:], s.epk, s.sigCtx[:], message, raw[sigOff:]); err != nil {
		return nil, errors.Wrap(err, "failed to produce ephemeral signature")
	}

	return raw, nil
}

// Close is a no-op because Signer holds no plaintext private key material.
func (s *Signer) Close() {}

type signingIdentity struct {
	*Signer
	id []byte
}

// Serialize returns a copy of the serialized identity.
func (s *signingIdentity) Serialize() ([]byte, error) { return bytes.Clone(s.id), nil }
