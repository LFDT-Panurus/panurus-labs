/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package ca implements the standalone offline Falcon-512 Certificate Authority
// for pqidemix: issuer key generation, blind credential issuance, and reading
// and writing the on-disk issuer keys and signer configurations consumed by
// x/token/services/identity/pqidemix.
package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca/cissuer"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// ProtocolVersionV1 is the only supported configuration version.
	ProtocolVersionV1 = 1

	// Profile128 identifies the Falcon-512 + hardened Ajtai (k=3, rho_cols=11)
	// + DELTA=1.0036 parameter profile.
	Profile128 uint8 = 0x01

	// AlgMLDSA65 identifies FIPS 204 ML-DSA-65 (NIST Level 3, recommended default).
	AlgMLDSA65 uint8 = 0x01
	// AlgMLDSA44 identifies FIPS 204 ML-DSA-44 (NIST Level 2, optional).
	AlgMLDSA44 uint8 = 0x02

	// ExtraPathElement is the subdirectory holding issuer keys (dir/msp).
	ExtraPathElement = "msp"

	// ConfigDirUser is the subdirectory containing signer configurations.
	ConfigDirUser = "user"
	// ConfigFileSigner is the verify-only (remote) signer configuration filename.
	ConfigFileSigner = "SignerConfig"
	// ConfigFileSignerFull is the full signer configuration filename (with secrets).
	ConfigFileSignerFull = "SignerConfigFull"
	// ConfigFileIssuerPublicKey is the issuer public key filename.
	ConfigFileIssuerPublicKey = "IssuerPublicKey"
	// ConfigFileIssuerSecretKey is the issuer secret key filename.
	ConfigFileIssuerSecretKey = "IssuerSecretKey"

	// Attribute layout matching x/token/services/identity/pqidemix/schema.go.
	idxUSK  uint32 = 0
	idxOU   uint32 = 1
	idxEID  uint32 = 2
	idxRH   uint32 = 3
	idxRole uint32 = 4

	attrDomain     = "panurus/pqidemix/attr/v1"
	maxConfigSize  = 1 << 20
	maxUSKAttempts = 128
	filePerm       = 0o600
	dirPerm        = 0o700
)

var idxIssuance = []uint32{idxOU, idxEID, idxRH, idxRole}

// Config is the on-disk configuration of a pqidemix key manager.
// Its JSON tags match x/token/services/identity/pqidemix.Config exactly.
type Config struct {
	Version    int           `json:"version"`
	ProfileID  uint8         `json:"profile_id"`
	EphemAlgID uint8         `json:"ephem_alg_id"`
	Name       string        `json:"name"`
	IPK        []byte        `json:"ipk"`
	Signer     *SignerConfig `json:"signer,omitempty"`
}

// SignerConfig holds the credential and the secrets of a wallet.
// Its JSON tags match x/token/services/identity/pqidemix.SignerConfig exactly.
type SignerConfig struct {
	ProfileID  uint8 `json:"profile_id"`
	EphemAlgID uint8 `json:"ephem_alg_id"`
	// Cred is the credential issued by the issuer.
	Cred []byte `json:"cred,omitempty"`
	// Sk is usk (32 bytes) followed by the exported state of the user.
	Sk               []byte `json:"sk,omitempty"`
	OU               string `json:"ou"`
	Role             string `json:"role"`
	EnrollmentID     string `json:"enrollment_id"`
	RevocationHandle string `json:"revocation_handle"`
	// Ski identifies the secret in the keystore.
	Ski []byte `json:"ski,omitempty"`
}

// NewIssuerKey generates a fresh Falcon-512 issuer keypair (isk, ipk).
func NewIssuerKey() (isk, ipk []byte) {
	ipk, isk = cissuer.IssuerKeygen()

	return isk, ipk
}

// IssueSignerConfig issues a credential under (isk, ipk) using the default
// Profile128 and AlgMLDSA65 parameters.
func IssueSignerConfig(isk, ipk []byte, ou, role, eid, rh string) (*SignerConfig, error) {
	return IssueSignerConfigWithAlg(isk, ipk, Profile128, AlgMLDSA65, ou, role, eid, rh)
}

// IssueSignerConfigWithAlg issues a credential under (isk, ipk) for the given
// profileID, ephemAlgID, and identity attributes (ou, role, eid, rh).
func IssueSignerConfigWithAlg(isk, ipk []byte, profileID, ephemAlgID uint8, ou, role, eid, rh string) (*SignerConfig, error) {
	if err := validateProfileID(profileID); err != nil {
		return nil, err
	}
	if err := validateAlgID(ephemAlgID); err != nil {
		return nil, err
	}
	issuer, err := cissuer.NewIssuer(ipk, isk)
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize issuer")
	}
	defer issuer.Clear()

	user, err := cissuer.NewUser(ipk)
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize user")
	}
	defer user.Clear()

	usk, attrs, err := sampleAttributes(ou, eid, rh, role)
	if err != nil {
		return nil, err
	}
	defer wipe(usk)

	mask, err := user.MaskAttrs(attrs, idxIssuance)
	if err != nil {
		return nil, errors.Wrap(err, "failed to mask attributes")
	}
	attrsRev := attributesRevealedToIssuer(attrs)
	cred, err := issuer.Issue(attrsRev, idxIssuance, mask)
	if err != nil {
		return nil, errors.Wrap(err, "failed to issue credential")
	}
	if err := user.CredVerify(cred); err != nil {
		return nil, errors.Wrap(err, "issued credential failed verification")
	}
	state, err := user.Export()
	if err != nil {
		return nil, errors.Wrap(err, "failed to export user state")
	}
	defer wipe(state)

	sk := make([]byte, len(usk)+len(state))
	copy(sk, usk)
	copy(sk[len(usk):], state)

	return &SignerConfig{
		ProfileID:        profileID,
		EphemAlgID:       ephemAlgID,
		Cred:             cred,
		Sk:               sk,
		OU:               ou,
		Role:             role,
		EnrollmentID:     eid,
		RevocationHandle: rh,
	}, nil
}

// WriteIssuerKeys writes the issuer key pair to dir/msp. If sk is empty, only
// the issuer public key is written.
func WriteIssuerKeys(dir string, sk, pk []byte) error {
	if err := writeFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerPublicKey), pk); err != nil {
		return err
	}
	if len(sk) == 0 {
		return nil
	}

	return writeFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerSecretKey), sk)
}

// ReadIssuerKeys reads the issuer key pair from dir/msp.
func ReadIssuerKeys(dir string) (sk, pk []byte, err error) {
	pk, err = readFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerPublicKey))
	if err != nil {
		return nil, nil, err
	}
	sk, err = readFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerSecretKey))
	if err != nil {
		return nil, nil, err
	}

	return sk, pk, nil
}

// WriteSignerConfig writes the signer configuration to dir/user/SignerConfigFull
// (when full is true) or dir/user/SignerConfig (when full is false).
func WriteSignerConfig(dir string, signer *SignerConfig, full bool) error {
	name := ConfigFileSigner
	if full {
		name = ConfigFileSignerFull
	}
	// Cred is the public credential, the secret is Sk: writing both is the point of this function
	raw, err := json.Marshal(signer) //nolint:gosec // G117: see above
	if err != nil {
		return errors.Wrap(err, "failed to marshal signer config")
	}
	defer wipe(raw)

	return writeFile(filepath.Join(dir, ConfigDirUser, name), raw)
}

// NewConfig loads the issuer public key from dir/msp and the signer
// configuration from dir/user (or dir/msp/user), preferring SignerConfigFull
// over SignerConfig.
func NewConfig(dir string) (*Config, error) {
	ipk, err := readFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerPublicKey))
	if err != nil {
		return nil, errors.Wrap(err, "failed to read issuer public key")
	}
	for _, d := range []string{dir, filepath.Join(dir, ExtraPathElement)} {
		info, err := os.Stat(filepath.Join(d, ConfigDirUser))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}

			return nil, errors.Wrapf(err, "failed reading pqidemix configuration from [%s]", dir)
		}
		if !info.IsDir() {
			return nil, errors.Errorf("failed reading pqidemix configuration from [%s]: [%s] is not a directory", dir, filepath.Join(d, ConfigDirUser))
		}

		return loadConfig(ipk, d)
	}

	return nil, errors.Errorf("failed reading pqidemix configuration from [%s]: no [%s] directory in it or in [%s]", dir, ConfigDirUser, ExtraPathElement)
}

// Marshal serializes the configuration to JSON.
func (c *Config) Marshal() ([]byte, error) {
	return json.Marshal(c)
}

func loadConfig(ipk []byte, dir string) (*Config, error) {
	if len(ipk) != cissuer.PubKeyLen {
		return nil, errors.Errorf("invalid issuer public key length [%d], expected [%d]", len(ipk), cissuer.PubKeyLen)
	}
	path := filepath.Join(dir, ConfigDirUser, ConfigFileSigner)
	full := filepath.Join(dir, ConfigDirUser, ConfigFileSignerFull)
	switch _, err := os.Stat(full); {
	case err == nil:
		path = full
	case !os.IsNotExist(err):
		return nil, errors.Wrapf(err, "failed to stat [%s]", full)
	}
	conf := &Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: AlgMLDSA65,
		IPK:        ipk,
	}
	raw, err := readFileLimited(path, maxConfigSize)
	if err != nil {
		if os.IsNotExist(errors.Cause(err)) {
			return conf, nil
		}

		return nil, err
	}
	defer wipe(raw)
	signer := &SignerConfig{}
	if err := jsonv2.Unmarshal(raw, signer, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, errors.Wrapf(err, "failed to unmarshal signer config at [%s]", path)
	}
	if err := validateProfileID(signer.ProfileID); err != nil {
		wipe(signer.Sk)

		return nil, err
	}
	if err := validateAlgID(signer.EphemAlgID); err != nil {
		wipe(signer.Sk)

		return nil, err
	}
	if len(signer.Sk) != 0 && len(signer.Sk) <= cissuer.AttrLen {
		wipe(signer.Sk)

		return nil, errors.New("invalid secret")
	}
	conf.ProfileID = signer.ProfileID
	conf.EphemAlgID = signer.EphemAlgID
	conf.Signer = signer

	return conf, nil
}

func validateProfileID(profileID uint8) error {
	switch profileID {
	case Profile128:
		return nil
	default:
		return errors.Errorf("unsupported profile id [0x%02x]", profileID)
	}
}

func validateAlgID(algID uint8) error {
	switch algID {
	case AlgMLDSA65, AlgMLDSA44:
		return nil
	default:
		return errors.Errorf("unsupported ephemeral algorithm id [0x%02x]", algID)
	}
}

func hashAttr(idx uint32, v string) []byte {
	h := sha256.New()
	h.Write([]byte(attrDomain))
	h.Write([]byte{byte(idx & 0xff)})
	h.Write([]byte(v))

	return h.Sum(nil)
}

func sampleAttributes(ou, eid, rh, role string) ([]byte, [][]byte, error) {
	ouHash := hashAttr(idxOU, ou)
	eidHash := hashAttr(idxEID, eid)
	rhHash := hashAttr(idxRH, rh)
	roleHash := hashAttr(idxRole, role)

	usk := make([]byte, cissuer.AttrLen)
	for range maxUSKAttempts {
		if _, err := rand.Read(usk); err != nil {
			wipe(usk)

			return nil, nil, errors.Wrap(err, "failed to sample user secret")
		}
		attrs := [][]byte{usk, ouHash, eidHash, rhHash, roleHash}
		ok, err := cissuer.AttrsOK(attrs)
		if err != nil {
			wipe(usk)

			return nil, nil, err
		}
		if ok {
			return usk, attrs, nil
		}
	}
	wipe(usk)

	return nil, nil, errors.New("failed to sample user secret within norm bound")
}

func attributesRevealedToIssuer(attrs [][]byte) [][]byte {
	out := make([][]byte, cissuer.NAttrs)
	for i := range out {
		out[i] = make([]byte, cissuer.AttrLen)
	}
	for _, i := range idxIssuance {
		copy(out[i], attrs[i])
	}

	return out
}

func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func readFile(path string) ([]byte, error) {
	return readFileLimited(path, maxConfigSize)
}

func readFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to read [%s]", path)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.Wrapf(err, "failed to read [%s]", path)
	}
	if int64(len(raw)) > limit {
		return nil, errors.Errorf("file at [%s] is too large", path)
	}

	return raw, nil
}

func writeFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return errors.Wrapf(err, "failed to create [%s]", dir)
	}
	tmp, err := os.CreateTemp(dir, ".pqidemix-tmp-*")
	if err != nil {
		return errors.Wrapf(err, "failed to create temp file in [%s]", dir)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()

		return errors.Wrapf(err, "failed to set permissions on [%s]", tmpPath)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()

		return errors.Wrapf(err, "failed to write [%s]", tmpPath)
	}
	if err := tmp.Close(); err != nil {
		return errors.Wrapf(err, "failed to close [%s]", tmpPath)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return errors.Wrapf(err, "failed to rename [%s] to [%s]", tmpPath, path)
	}
	success = true

	return nil
}
