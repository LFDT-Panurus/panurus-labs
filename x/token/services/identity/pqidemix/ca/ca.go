/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package ca implements the pure-Go offline Falcon-512 Certificate Authority
// for pqidemix: issuer key generation, blind credential issuance, and reading
// and writing the on-disk issuer keys and signer configurations consumed by
// x/token/services/identity/pqidemix.
package ca

import (
	"crypto/rand"
	"runtime"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
)

const (
	// ProtocolVersionV1 is the only supported configuration version.
	ProtocolVersionV1 = pqidemix.ProtocolVersionV1

	// Profile128 identifies the Falcon-512 + hardened Ajtai (k=3, rho_cols=11)
	// + DELTA=1.0036 parameter profile.
	Profile128 = pqidemix.Profile128

	// AlgMLDSA65 identifies FIPS 204 ML-DSA-65 (NIST Level 3, recommended default).
	AlgMLDSA65 = ephem.AlgMLDSA65
	// AlgMLDSA44 identifies FIPS 204 ML-DSA-44 (NIST Level 2, optional).
	AlgMLDSA44 = ephem.AlgMLDSA44

	// ExtraPathElement is the subdirectory holding issuer keys (dir/msp).
	ExtraPathElement = pqidemix.ExtraPathElement

	// ConfigDirUser is the subdirectory containing signer configurations.
	ConfigDirUser = pqidemix.ConfigDirUser
	// ConfigFileSigner is the verify-only (remote) signer configuration filename.
	ConfigFileSigner = pqidemix.ConfigFileSigner
	// ConfigFileSignerFull is the full signer configuration filename (with secrets).
	ConfigFileSignerFull = pqidemix.ConfigFileSignerFull
	// ConfigFileIssuerPublicKey is the issuer public key filename.
	ConfigFileIssuerPublicKey = pqidemix.ConfigFileIssuerPublicKey
	// ConfigFileIssuerSecretKey is the issuer secret key filename.
	ConfigFileIssuerSecretKey = pqidemix.ConfigFileIssuerSecretKey

	maxUSKAttempts = 128
)

var idxIssuance = []uint32{pqidemix.IdxOU, pqidemix.IdxEID, pqidemix.IdxRH, pqidemix.IdxRole}

// Config is the on-disk configuration of a pqidemix key manager.
type Config = pqidemix.Config

// SignerConfig holds the credential and the secrets of a wallet.
type SignerConfig = pqidemix.SignerConfig

// NewIssuerKey generates a fresh Falcon-512 issuer keypair (isk, ipk) in pure Go.
func NewIssuerKey() (isk, ipk []byte, err error) {
	ipk, isk, err = anoncreds.IssuerKeygen()
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed to generate issuer keypair")
	}

	return isk, ipk, nil
}

// IssueSignerConfig issues a credential under (isk, ipk) using the default
// Profile128 and AlgMLDSA65 parameters.
func IssueSignerConfig(isk, ipk []byte, ou, role, eid, rh string) (*SignerConfig, error) {
	return IssueSignerConfigWithAlg(isk, ipk, Profile128, AlgMLDSA65, ou, role, eid, rh)
}

// IssueSignerConfigWithAlg issues a credential under (isk, ipk) for the given
// profileID, ephemAlgID, and identity attributes (ou, role, eid, rh).
func IssueSignerConfigWithAlg(isk, ipk []byte, profileID, ephemAlgID uint8, ou, role, eid, rh string) (*SignerConfig, error) {
	if err := pqidemix.ValidateProfileID(profileID); err != nil {
		return nil, err
	}
	if err := ephem.ValidateAlgID(ephemAlgID); err != nil {
		return nil, err
	}
	issuer, err := anoncreds.NewIssuer(ipk, isk)
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize issuer")
	}
	defer issuer.Clear()

	user, err := anoncreds.NewUser(ipk)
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
	return pqidemix.WriteIssuerKeys(dir, sk, pk)
}

// ReadIssuerKeys reads the issuer key pair from dir/msp.
func ReadIssuerKeys(dir string) (sk, pk []byte, err error) {
	return pqidemix.ReadIssuerKeys(dir)
}

// WriteSignerConfig writes the signer configuration to dir/user/SignerConfigFull
// (when full is true) or dir/user/SignerConfig (when full is false).
func WriteSignerConfig(dir string, signer *SignerConfig, full bool) error {
	return pqidemix.WriteSignerConfig(dir, signer, full)
}

// NewConfig loads the issuer public key from dir/msp and the signer
// configuration from dir/user (or dir/msp/user), preferring SignerConfigFull
// over SignerConfig.
func NewConfig(dir string) (*Config, error) {
	return pqidemix.NewConfig(dir)
}

func sampleAttributes(ou, eid, rh, role string) ([]byte, [][]byte, error) {
	ouHash := pqidemix.HashAttr(pqidemix.IdxOU, ou)
	eidHash := pqidemix.HashAttr(pqidemix.IdxEID, eid)
	rhHash := pqidemix.HashAttr(pqidemix.IdxRH, rh)
	roleHash := pqidemix.HashAttr(pqidemix.IdxRole, role)

	usk := make([]byte, anoncreds.AttrLen)
	for range maxUSKAttempts {
		if _, err := rand.Read(usk); err != nil {
			wipe(usk)

			return nil, nil, errors.Wrap(err, "failed to sample user secret")
		}
		attrs := [][]byte{usk, ouHash, eidHash, rhHash, roleHash}
		ok, err := anoncreds.AttrsOK(attrs)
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
	out := make([][]byte, anoncreds.NAttrs)
	for i := range out {
		out[i] = make([]byte, anoncreds.AttrLen)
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
