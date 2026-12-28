/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// ProtocolVersionV1 is the only supported configuration version.
	ProtocolVersionV1 = 1

	// Profile128 identifies the Falcon-512 + hardened Ajtai (k=3, rho_cols=11)
	// + DELTA=1.0036 parameter profile.
	Profile128 uint8 = 0x01

	// ExtraPathElement is tried when the configuration is not found in the given directory.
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

	secretLen     = anoncreds.AttrLen
	maxConfigSize = 1 << 20
	filePerm      = 0o600
	dirPerm       = 0o700
)

// ValidateProfileID reports whether profileID is a supported pqidemix profile.
func ValidateProfileID(profileID uint8) error {
	switch profileID {
	case Profile128:
		return nil
	default:
		return errors.Errorf("unsupported profile id [0x%02x]", profileID)
	}
}

// PubKeyLen returns the expected issuer public key byte length for profileID.
func PubKeyLen(profileID uint8) (int, error) {
	switch profileID {
	case Profile128:
		return anoncreds.PubKeyLen, nil
	default:
		return 0, errors.Errorf("unsupported profile id [0x%02x]", profileID)
	}
}

// Config is the configuration of a pqidemix key manager.
type Config struct {
	Version    int           `json:"version"`
	ProfileID  uint8         `json:"profile_id"`
	EphemAlgID uint8         `json:"ephem_alg_id"`
	Name       string        `json:"name"`
	IPK        []byte        `json:"ipk"`
	Signer     *SignerConfig `json:"signer,omitempty"`
}

func (c *Config) clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	cp.IPK = bytes.Clone(c.IPK)
	if c.Signer != nil {
		sc := *c.Signer
		sc.Cred = bytes.Clone(c.Signer.Cred)
		sc.Sk = bytes.Clone(c.Signer.Sk)
		sc.Ski = bytes.Clone(c.Signer.Ski)
		cp.Signer = &sc
	}

	return &cp
}

// SignerConfig holds the credential and the secrets of a wallet.
type SignerConfig struct {
	ProfileID  uint8 `json:"profile_id"`
	EphemAlgID uint8 `json:"ephem_alg_id"`
	// Cred is the credential issued by the issuer.
	Cred []byte `json:"cred,omitempty"`
	// Sk is usk (32 bytes) followed by the exported state of the user. It is
	// moved to the keystore and cleared from the stored configuration.
	Sk               []byte `json:"sk,omitempty"`
	OU               string `json:"ou"`
	Role             string `json:"role"`
	EnrollmentID     string `json:"enrollment_id"`
	RevocationHandle string `json:"revocation_handle"`
	// Ski identifies the secret in the keystore.
	Ski []byte `json:"ski,omitempty"`
}

// NewConfigFromRaw parses a marshalled configuration and checks it against the issuer public key.
func NewConfigFromRaw(ipk []byte, raw []byte) (*Config, error) {
	if len(raw) == 0 || len(raw) > maxConfigSize {
		return nil, errors.New("invalid configuration size")
	}
	conf := &Config{}
	// the raw configuration is machine-written (Marshal), but may come from
	// configuration files: strict, not canonical
	if err := strictUnmarshal(raw, conf); err != nil {
		if conf.Signer != nil {
			wipeBytes(conf.Signer.Sk)
		}

		return nil, errors.Wrap(err, "failed to unmarshal configuration")
	}
	if err := conf.validate(ipk); err != nil {
		if conf.Signer != nil {
			wipeBytes(conf.Signer.Sk)
		}

		return nil, err
	}

	return conf, nil
}

// NewConfigWithIPK loads the signer configuration of the wallet in dir and
// combines it with the passed issuer public key. If ignoreVerifyOnlyWallet is
// set, SignerConfigFull is preferred to SignerConfig.
//
// The wallet is in dir/user, or in dir/msp/user if dir has no user directory.
// It is an error if neither exists, and if a signer configuration exists but
// cannot be read or decoded. A user directory without signer configuration is
// a verify-only (remote) wallet.
func NewConfigWithIPK(ipk []byte, dir string, ignoreVerifyOnlyWallet bool) (*Config, error) {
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
		conf, err := newConfigWithIPK(ipk, d, ignoreVerifyOnlyWallet)
		if err != nil {
			return nil, errors.Wrapf(err, "failed reading pqidemix configuration from [%s]", dir)
		}

		return conf, nil
	}

	return nil, errors.Errorf("failed reading pqidemix configuration from [%s]: no [%s] directory in it or in [%s]", dir, ConfigDirUser, ExtraPathElement)
}

// NewConfig loads the configuration (issuer public key included) from dir.
func NewConfig(dir string) (*Config, error) {
	ipk, err := readFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerPublicKey))
	if err != nil {
		return nil, errors.Wrap(err, "failed to read issuer public key")
	}

	return NewConfigWithIPK(ipk, dir, true)
}

// newConfigWithIPK loads the signer configuration from dir/user. A missing
// signer configuration is a remote wallet, any other failure is an error.
func newConfigWithIPK(ipk []byte, dir string, ignoreVerifyOnlyWallet bool) (*Config, error) {
	path := filepath.Join(dir, ConfigDirUser, ConfigFileSigner)
	if ignoreVerifyOnlyWallet {
		full := filepath.Join(dir, ConfigDirUser, ConfigFileSignerFull)
		switch _, err := os.Stat(full); {
		case err == nil:
			path = full
		case !os.IsNotExist(err):
			return nil, errors.Wrapf(err, "failed to stat [%s]", full)
		}
	}
	conf := &Config{
		Version:    ProtocolVersionV1,
		ProfileID:  Profile128,
		EphemAlgID: ephem.AlgMLDSA65,
		IPK:        ipk,
	}
	raw, err := readFileLimited(path, maxConfigSize)
	if err != nil {
		if !os.IsNotExist(errors.Cause(err)) {
			return nil, err
		}
		// no signer: verify-only (remote) wallet
		if err := conf.validate(ipk); err != nil {
			return nil, err
		}

		return conf, nil
	}
	defer wipeBytes(raw)
	signer := &SignerConfig{}
	if err := strictUnmarshal(raw, signer); err != nil {
		wipeBytes(signer.Sk)

		return nil, errors.Wrapf(err, "failed to unmarshal signer config at [%s]", path)
	}
	conf.ProfileID = signer.ProfileID
	conf.EphemAlgID = signer.EphemAlgID
	conf.Signer = signer
	if err := conf.validate(ipk); err != nil {
		wipeBytes(signer.Sk)

		return nil, err
	}

	return conf, nil
}

func (c *Config) validate(ipk []byte) error {
	if c.Version != ProtocolVersionV1 {
		return errors.Errorf("unsupported protocol version [%d]", c.Version)
	}
	if err := ValidateProfileID(c.ProfileID); err != nil {
		return err
	}
	if err := ephem.ValidateAlgID(c.EphemAlgID); err != nil {
		return err
	}
	pkLen, err := PubKeyLen(c.ProfileID)
	if err != nil {
		return err
	}
	if len(c.IPK) != pkLen {
		return errors.Errorf("invalid issuer public key length [%d], expected [%d]", len(c.IPK), pkLen)
	}
	if len(ipk) != 0 && !bytes.Equal(ipk, c.IPK) {
		return errors.New("issuer public key does not match the configuration")
	}
	if c.Signer != nil {
		if c.Signer.ProfileID != c.ProfileID {
			return errors.Errorf("signer profile id [0x%02x] does not match config profile id [0x%02x]", c.Signer.ProfileID, c.ProfileID)
		}
		if c.Signer.EphemAlgID != c.EphemAlgID {
			return errors.Errorf("signer ephemeral algorithm id [0x%02x] does not match config algorithm id [0x%02x]", c.Signer.EphemAlgID, c.EphemAlgID)
		}
		if len(c.Signer.Sk) != 0 && len(c.Signer.Sk) <= secretLen {
			return errors.New("invalid secret")
		}
	}

	return nil
}

// Marshal serializes the configuration.
func (c *Config) Marshal() ([]byte, error) {
	return json.Marshal(c)
}

// WriteSignerConfig writes the signer configuration (with secrets) to dir/user.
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
	defer wipeBytes(raw)

	return writeFile(filepath.Join(dir, ConfigDirUser, name), raw)
}

// WriteIssuerKeys writes the issuer key pair to dir/msp after validating key
// lengths and public key structure. If sk is empty, only the issuer public key
// is written.
func WriteIssuerKeys(dir string, sk, pk []byte) error {
	if len(pk) != anoncreds.PubKeyLen || !anoncreds.PubKeyOK(pk) {
		return errors.Errorf("invalid issuer public key (len %d, expected %d)", len(pk), anoncreds.PubKeyLen)
	}
	if len(sk) != 0 && len(sk) != anoncreds.PrivKeyLen {
		return errors.Errorf("invalid issuer secret key length [%d], expected [%d]", len(sk), anoncreds.PrivKeyLen)
	}
	if err := writeFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerPublicKey), pk); err != nil {
		return err
	}
	if len(sk) == 0 {
		return nil
	}

	return writeFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerSecretKey), sk)
}

// ReadIssuerKeys reads and validates the issuer key pair from dir/msp.
func ReadIssuerKeys(dir string) (sk, pk []byte, err error) {
	pk, err = readFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerPublicKey))
	if err != nil {
		return nil, nil, err
	}
	if len(pk) != anoncreds.PubKeyLen || !anoncreds.PubKeyOK(pk) {
		return nil, nil, errors.Errorf("invalid issuer public key at [%s] (len %d, expected %d)", dir, len(pk), anoncreds.PubKeyLen)
	}
	sk, err = readFile(filepath.Join(dir, ExtraPathElement, ConfigFileIssuerSecretKey))
	if err != nil {
		return nil, nil, err
	}
	if len(sk) != anoncreds.PrivKeyLen {
		wipeBytes(sk)

		return nil, nil, errors.Errorf("invalid issuer secret key length [%d] at [%s], expected [%d]", len(sk), dir, anoncreds.PrivKeyLen)
	}

	return sk, pk, nil
}

func wipeBytes(b []byte) {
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
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()

		return errors.Wrapf(err, "failed to sync [%s]", tmpPath)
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
