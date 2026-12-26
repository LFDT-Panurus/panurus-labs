/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package pp defines the public parameters for the zkatsnark token driver.
//
// PublicParams is the single shared artifact between the prover (client)
// and the validator (eventually, the network layer). Every field that
// affects cryptographic validity, the curve, the proof system, circuit
// keys, and the value range lives here. None of it is configurable via
// per-node config files: doing so would let different participants silently
// disagree about what a valid proof looks like, which breaks consensus.
// Distribution of this struct (serialized) is a network-layer concern
// outside this package's scope.
package pp

import (
	"crypto/sha256"
	"fmt"
	"math"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/proto"

	snarkpp "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/protos-go/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus/token/core"
	pp3 "github.com/LFDT-Panurus/panurus/token/core/common/encoding/pp"
	"github.com/LFDT-Panurus/panurus/token/driver"
	protosv1 "github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1"
	pp2 "github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1/pp"
)

// Compile-time assertion: PublicParams must implement driver.PublicParameters.
// If any interface method is missing or has the wrong signature, this line
// fails to compile. This assertion must never be removed, it is the only
// thing that mechanically guarantees this struct stays a valid
// driver.PublicParameters as the interface or this struct evolves.
var _ driver.PublicParameters = (*PublicParams)(nil)

// IdemixIssuerPublicKey contains the public key and curve of an Idemix issuer.
// This is used for pseudonymous owner identities in the wallet service.
type IdemixIssuerPublicKey struct {
	PublicKey []byte
	Curve     mathlib.CurveID
}

// PQIdemixIssuerPublicKey contains the public key of a post-quantum pqidemix issuer.
// This is used for pseudonymous owner identities in the wallet service.
type PQIdemixIssuerPublicKey struct {
	PublicKey []byte
}

// PublicParams holds every parameter shared between the prover and the
// validator for the zkatsnark driver.
type PublicParams struct {
	// ── driver.PublicParameters interface-backing fields ──────────────────

	// Label identifies this driver, e.g. "zkatsnark". Backs TokenDriverName().
	Label string

	// SchemeVersion versions this specific parameter set. Backs
	// TokenDriverVersion().
	SchemeVersion driver.TokenDriverVersion

	GraphHidingEnabled bool

	// CertifierID identifies the certification driver used in Phase 2.
	// Empty string means no certification is active (Phase 1). Backs
	// CertificationDriver().
	CertifierID string

	// AuditorIdentities lists identities authorized to audit transactions
	// under these parameters. Backs Auditors().
	AuditorIdentities []driver.Identity

	// IssuerIdentities lists identities authorized to issue tokens under
	// these parameters. Backs Issuers().
	IssuerIdentities []driver.Identity

	// PrecisionValue is the decimal precision used for token values —
	// distinct from MaxBits, which bounds the field-level bit-width of the
	// value witness inside circuits. Precision is a display/accounting
	// concept; MaxBits is a circuit-soundness concept. Backs Precision().
	PrecisionValue uint64

	// ── Proof system and curve ─────────────────────────────────────────────

	// ProofSystem selects the ZK proof system: "plonk", "plonkfri" or
	// "hyperplonk" (plonkfri and hyperplonk are transparent, need no SRS, and
	// support only BN254).
	ProofSystem string

	// Curve is the outer pairing curve. BLS12-381 or BN254.
	Curve ecc.ID

	// CommitmentScheme selects the commitment scheme used for note, value, and
	// type commitments: "poseidon2" (default), "mimc", "sha256",
	// "sha256-compact", "sha3", "keccak256", or "pedersen".
	CommitmentScheme string

	// UseLookups enables LogUp lookup tables (api.Commit / BSB22) for supported
	// in-circuit hash functions such as SHA-256. Supported by "plonk",
	// "hyperplonk", "hyperplonk-johnson", and "hyperplonk-capacity"; rejected by "plonkfri".
	// Defaults to false for backwards compatibility.
	UseLookups bool

	// NativeLookups enables protocol-level native LogUp-GKR lookup tables for
	// supported in-circuit hash functions such as SHA-256. Supported only by
	// "hyperplonk", "hyperplonk-johnson", and "hyperplonk-capacity"; mutually exclusive with UseLookups.
	// Defaults to false (zero overhead when disabled).
	NativeLookups bool

	// WHIRLogInvRate overrides the WHIR inverse rate log2(1/ρ) on "hyperplonk",
	// "hyperplonk-johnson", and "hyperplonk-capacity". Zero selects the default (3, ρ = 1/8).
	// Supported non-zero values: 1 (ρ = 1/2), 2 (ρ = 1/4), 3 (ρ = 1/8).
	// Must be 0 for "plonk" and "plonkfri".
	WHIRLogInvRate int

	// ── Circuit keys ────────────────────────────────────────────────────────
	// Populated once, offline, by setup.SetupAll. Proving keys are
	// distributed to clients (out-of-band or via the TMS); verification
	// keys are small and distributed via the network channel configuration.

	PKMigration []byte
	VKMigration []byte

	// PlonkSRS holds the serialized canonical universal KZG SRS when
	// ProofSystem == "plonk". Both provers and verifiers use it to compile and
	// index variable-arity BalanceCircuits on demand without a per-circuit
	// trusted setup ceremony. Empty for "plonkfri".
	PlonkSRS []byte

	// ── Value range ─────────────────────────────────────────────────────────

	// MaxBits bounds the token value field inside OutputCircuit's range
	// check: 1 <= Value < 2^MaxBits. This is a compile-time circuit
	// parameter — changing it produces a different circuit requiring a
	// fresh setup and new keys. Defaults to 64.
	MaxBits int

	// ── Idemix identity keys ──────────────────────────────────────────────

	// IdemixIssuerPublicKeys lists the Idemix issuer public keys used for
	// pseudonymous owner identities. Wallets prefer keys earlier in the
	// slice.
	IdemixIssuerPublicKeys []*IdemixIssuerPublicKey

	// PQIdemixIssuerPublicKeys lists the pqidemix (post-quantum) issuer public keys
	// used for pseudonymous owner identities. Optional. Wallets prefer keys
	// earlier in the slice.
	PQIdemixIssuerPublicKeys []*PQIdemixIssuerPublicKey

	// ── Driver-specific extras ─────────────────────────────────────────────

	// ExtraParams carries any additional parameters not covered by the
	// interface's named accessors. Backs Extras().
	ExtraParams driver.Extras

	// ── ZKAT-DLOG upgrade ──────────────────────────────────────────────────

	// LegacyDLogPublicParams holds, verbatim, the serialized ZKAT-DLOG
	// (zkatdlognogh v1) public parameters whose outputs can be upgraded to
	// zkatsnark by burn-and-re-issue. Empty when ZKAT-DLOG upgrades are not
	// supported. It is governed and hash-pinned together with the rest of
	// these parameters: the Pedersen generators baked into VKMigration, the
	// ZKAT-DLOG token formats, and the hash bound into upgrade proofs are
	// all derived from it (see LegacyDLog).
	LegacyDLogPublicParams []byte
}

// ── driver.PublicParameters interface implementation ────────────────────────

// TokenDriverName returns the driver label.
func (pp *PublicParams) TokenDriverName() driver.TokenDriverName {
	return driver.TokenDriverName(pp.Label)
}

// TokenDriverVersion returns the scheme version.
func (pp *PublicParams) TokenDriverVersion() driver.TokenDriverVersion {
	return pp.SchemeVersion
}

// TokenDataHiding always returns true: this driver hides token values and
// types by construction (commitments + value commitments). This is not a
// configurable property of a given parameter set.
func (pp *PublicParams) TokenDataHiding() bool {
	return true
}

// GraphHiding reports whether graph hiding is enabled.
func (pp *PublicParams) GraphHiding() bool {
	return pp.GraphHidingEnabled
}

// MaxTokenValue returns 2^MaxBits - 1, the largest value the OutputCircuit
// range check permits. Validate caps MaxBits at params.MaxAllowedBits (64), so
// for valid parameters MaxBits >= 64 means the full uint64 range. Falls back to
// that range if MaxBits is unset or degenerate, rather than panicking, callers
// should still treat an unset MaxBits as invalid via Validate().
func (pp *PublicParams) MaxTokenValue() uint64 {
	if pp.MaxBits <= 0 || pp.MaxBits >= 64 {
		return ^uint64(0)
	}

	return (uint64(1) << uint(pp.MaxBits)) - 1
}

// CertificationDriver returns the certifier ID.
func (pp *PublicParams) CertificationDriver() string {
	return pp.CertifierID
}

// Auditors returns the auditor identities.
func (pp *PublicParams) Auditors() []driver.Identity {
	return pp.AuditorIdentities
}

// Issuers returns the issuer identities. An empty list means an open issuer policy.
func (pp *PublicParams) Issuers() []driver.Identity {
	return pp.IssuerIdentities
}

// Precision returns the token quantity precision in bits.
func (pp *PublicParams) Precision() uint64 {
	return pp.PrecisionValue
}

// Extras returns the extra parameters.
func (pp *PublicParams) Extras() driver.Extras {
	return pp.ExtraParams
}

// AddIssuer appends an issuer identity to the public parameters.
func (pp *PublicParams) AddIssuer(id driver.Identity) {
	pp.IssuerIdentities = append(pp.IssuerIdentities, id)
}

// AddAuditor appends an auditor identity to the public parameters.
func (pp *PublicParams) AddAuditor(id driver.Identity) {
	pp.AuditorIdentities = append(pp.AuditorIdentities, id)
}

// SetIssuers sets the issuers to the passed identities.
func (pp *PublicParams) SetIssuers(ids []driver.Identity) {
	pp.IssuerIdentities = ids
}

// SetAuditors sets the auditors to the passed identities.
// It always returns a nil error; the signature matches the shared setter contract.
func (pp *PublicParams) SetAuditors(ids []driver.Identity) error {
	pp.AuditorIdentities = ids

	return nil
}

// String returns a summary of the public parameters.
func (pp *PublicParams) String() string {
	return fmt.Sprintf(
		"zkatsnark public params [label=%s version=%d proofSystem=%s curve=%s "+
			"commitmentScheme=%s useLookups=%v nativeLookups=%v whirLogInvRate=%d maxBits=%d graphHiding=%v certifier=%q auditors=%d issuers=%d]",
		pp.Label, pp.SchemeVersion, pp.ProofSystem, pp.Curve,
		pp.CommitmentScheme, pp.UseLookups, pp.NativeLookups, pp.WHIRLogInvRate, pp.MaxBits, pp.GraphHidingEnabled, pp.CertifierID,
		len(pp.AuditorIdentities), len(pp.IssuerIdentities),
	)
}

// Serialize converts PublicParams into its byte representation using protobuf.
func (pp *PublicParams) Serialize() ([]byte, error) {
	auditors := make([]*protosv1.Identity, len(pp.AuditorIdentities))
	for i, id := range pp.AuditorIdentities {
		auditors[i] = &protosv1.Identity{Raw: id}
	}

	issuers := make([]*protosv1.Identity, len(pp.IssuerIdentities))
	for i, id := range pp.IssuerIdentities {
		issuers[i] = &protosv1.Identity{Raw: id}
	}

	idemixKeys := make([]*snarkpp.IdemixIssuerPublicKey, len(pp.IdemixIssuerPublicKeys))
	for i, key := range pp.IdemixIssuerPublicKeys {
		if key != nil {
			idemixKeys[i] = &snarkpp.IdemixIssuerPublicKey{
				PublicKey: key.PublicKey,
				CurveId:   uint64(key.Curve), // #nosec G115
			}
		}
	}

	pqidemixKeys := make([]*snarkpp.PQIdemixIssuerPublicKey, len(pp.PQIdemixIssuerPublicKeys))
	for i, key := range pp.PQIdemixIssuerPublicKeys {
		if key != nil {
			pqidemixKeys[i] = &snarkpp.PQIdemixIssuerPublicKey{PublicKey: key.PublicKey}
		}
	}

	// Omit the default commitment scheme on the wire so parameters using
	// poseidon2 remain byte-for-byte compatible with prior serializations.
	scheme := pp.CommitmentScheme
	if scheme == params.DefaultCommitmentScheme {
		scheme = ""
	}

	// Omit the default WHIRLogInvRate on the wire for HyperPlonk proof
	// systems (3 for BN254, 2 for Goldilocks) so WHIRLogInvRate=0 and the
	// explicit default serialize identically and produce the same Hash().
	// Non-HyperPlonk proof systems preserve any non-zero value so
	// DeserializePublicParams rejects invalid parameters.
	whirLogInvRate := pp.WHIRLogInvRate
	if defRate := defaultWHIRLogInvRate(pp.ProofSystem); defRate != 0 && whirLogInvRate == defRate {
		whirLogInvRate = 0
	}

	raw, err := proto.Marshal(&snarkpp.PublicParameters{
		Label:                    pp.Label,
		SchemeVersion:            uint32(pp.SchemeVersion), // #nosec G115
		GraphHidingEnabled:       pp.GraphHidingEnabled,
		CertifierId:              pp.CertifierID,
		AuditorIdentities:        auditors,
		IssuerIdentities:         issuers,
		PrecisionValue:           pp.PrecisionValue,
		ProofSystem:              pp.ProofSystem,
		Curve:                    uint64(pp.Curve), // #nosec G115
		CommitmentScheme:         scheme,
		UseLookups:               pp.UseLookups,
		NativeLookups:            pp.NativeLookups,
		WhirLogInvRate:           uint32(whirLogInvRate), // #nosec G115 -- validated in [0, 3]
		PkMigration:              pp.PKMigration,
		VkMigration:              pp.VKMigration,
		PlonkSrs:                 pp.PlonkSRS,
		MaxBits:                  uint32(pp.MaxBits), // #nosec G115
		IdemixIssuerPublicKeys:   idemixKeys,
		ExtraParams:              pp.ExtraParams,
		LegacyDlogPublicParams:   pp.LegacyDLogPublicParams,
		PqidemixIssuerPublicKeys: pqidemixKeys,
	})
	if err != nil {
		return nil, errors.Wrap(err, "pp: serialize failed")
	}

	return pp3.Marshal(&pp2.PublicParameters{
		Identifier: string(core.DriverIdentifier(pp.TokenDriverName(), pp.TokenDriverVersion())),
		Raw:        raw,
	})
}

// DeserializePublicParams reconstructs a PublicParams from bytes produced
// by Serialize, and validates the result before returning it. A caller
// never receives a PublicParams that failed Validate() from this function.
func DeserializePublicParams(raw []byte) (*PublicParams, error) {
	container, err := pp3.Unmarshal(raw)
	if err != nil {
		return nil, errors.Wrap(err, "pp: deserialize failed")
	}

	pb := &snarkpp.PublicParameters{}
	if err := proto.Unmarshal(container.Raw, pb); err != nil {
		return nil, errors.Wrap(err, "pp: deserialize failed")
	}

	auditors := make([]driver.Identity, len(pb.AuditorIdentities))
	for i, id := range pb.AuditorIdentities {
		if id != nil {
			auditors[i] = id.Raw
		}
	}

	issuers := make([]driver.Identity, len(pb.IssuerIdentities))
	for i, id := range pb.IssuerIdentities {
		if id != nil {
			issuers[i] = id.Raw
		}
	}

	if pb.Curve > math.MaxUint16 {
		return nil, errors.Errorf("pp: curve id %d out of range", pb.Curve)
	}
	if pb.WhirLogInvRate > 3 {
		return nil, errors.Errorf("pp: WHIRLogInvRate must be 0 (default 3) or in [1, 3], got %d", pb.WhirLogInvRate)
	}
	if defRate := defaultWHIRLogInvRate(pb.ProofSystem); defRate != 0 && int(pb.WhirLogInvRate) == defRate {
		return nil, errors.Errorf("pp: non-canonical wire encoding: default WHIRLogInvRate %d must be omitted (0) on the wire", defRate)
	}

	idemixKeys := make([]*IdemixIssuerPublicKey, len(pb.IdemixIssuerPublicKeys))
	for i, key := range pb.IdemixIssuerPublicKeys {
		if key != nil {
			if key.CurveId >= uint64(len(mathlib.Curves)) {
				return nil, errors.Errorf("pp: idemix issuer public key at index %d has unsupported curve id %d", i, key.CurveId)
			}
			idemixKeys[i] = &IdemixIssuerPublicKey{
				PublicKey: key.PublicKey,
				Curve:     mathlib.CurveID(key.CurveId), // #nosec G115 -- bounds-checked above against len(mathlib.Curves)
			}
		}
	}

	pqidemixKeys := make([]*PQIdemixIssuerPublicKey, len(pb.PqidemixIssuerPublicKeys))
	for i, key := range pb.PqidemixIssuerPublicKeys {
		if key != nil {
			pqidemixKeys[i] = &PQIdemixIssuerPublicKey{PublicKey: key.PublicKey}
		}
	}

	scheme := pb.CommitmentScheme
	if scheme == "" {
		scheme = params.DefaultCommitmentScheme
	}

	p := &PublicParams{
		Label:                    pb.Label,
		SchemeVersion:            driver.TokenDriverVersion(pb.SchemeVersion),
		GraphHidingEnabled:       pb.GraphHidingEnabled,
		CertifierID:              pb.CertifierId,
		AuditorIdentities:        auditors,
		IssuerIdentities:         issuers,
		PrecisionValue:           pb.PrecisionValue,
		ProofSystem:              pb.ProofSystem,
		Curve:                    ecc.ID(pb.Curve), // #nosec G115
		CommitmentScheme:         scheme,
		UseLookups:               pb.UseLookups,
		NativeLookups:            pb.NativeLookups,
		WHIRLogInvRate:           int(pb.WhirLogInvRate), // #nosec G115 -- validated in [0, 3]
		PKMigration:              pb.PkMigration,
		VKMigration:              pb.VkMigration,
		PlonkSRS:                 pb.PlonkSrs,
		MaxBits:                  int(pb.MaxBits), // #nosec G115
		IdemixIssuerPublicKeys:   idemixKeys,
		PQIdemixIssuerPublicKeys: pqidemixKeys,
		ExtraParams:              pb.ExtraParams,
		LegacyDLogPublicParams:   pb.LegacyDlogPublicParams,
	}

	if p.ExtraParams == nil {
		p.ExtraParams = driver.Extras{}
	}

	if err := p.Validate(); err != nil {
		return nil, errors.Wrap(err, "pp: deserialized params failed validation")
	}

	expectedID := string(core.DriverIdentifier(p.TokenDriverName(), p.TokenDriverVersion()))
	if container.Identifier != expectedID {
		return nil, errors.Errorf("pp: unexpected driver identifier %q, want %q", container.Identifier, expectedID)
	}

	return p, nil
}

// ── Validation ────────────────────────────────────────────────────────────────

// Validate checks that PublicParams is internally consistent and usable.
// It does NOT require circuit keys to be populated — a freshly constructed
// PublicParams destined for setup.SetupAll is expected to have empty
// PK*/VK* fields at the point Validate is called. Key presence is checked
// separately, at load time, by setup.LoadProvingKeyBytes / LoadVerifyingKeyBytes.
//
// V/R generators are NOT validated here — they are deterministically
// derived from code (crypto/jubjub, crypto/babyjubjub) and always valid
// by construction (Decision H).
func (pp *PublicParams) Validate() error {
	if pp.Label == "" {
		return errors.New("pp: Label must not be empty")
	}
	if pp.SchemeVersion <= 0 {
		return errors.Errorf("pp: SchemeVersion must be positive, got %d", pp.SchemeVersion)
	}
	switch pp.ProofSystem {
	case "plonk", "plonkfri", "hyperplonk", "hyperplonk-johnson", "hyperplonk-capacity",
		"hyperplonk-goldilocks", "hyperplonk-goldilocks-johnson", "hyperplonk-goldilocks-capacity":
	default:
		return errors.Errorf("pp: unsupported ProofSystem %q", pp.ProofSystem)
	}
	if isGoldilocksHyperPlonk(pp.ProofSystem) {
		if pp.Curve != ecc.UNKNOWN {
			return errors.Errorf("pp: Goldilocks ProofSystem %q requires Curve %s (fail-loud), got %s", pp.ProofSystem, ecc.UNKNOWN, pp.Curve)
		}
		if pp.CommitmentScheme != params.CommitmentPoseidon2 &&
			pp.CommitmentScheme != params.CommitmentSHA256Compact &&
			pp.CommitmentScheme != params.CommitmentSHA256 {
			return errors.Errorf("pp: Goldilocks ProofSystem %q supports CommitmentScheme poseidon2, sha256-compact, or sha256; got %q", pp.ProofSystem, pp.CommitmentScheme)
		}
		if pp.UseLookups {
			return errors.Errorf("pp: UseLookups (BSB22) is not supported by Goldilocks ProofSystem %q", pp.ProofSystem)
		}
		if len(pp.LegacyDLogPublicParams) > 0 || len(pp.PKMigration) > 0 || len(pp.VKMigration) > 0 {
			return errors.Errorf("pp: ZKAT-DLOG migration is not supported by Goldilocks ProofSystem %q", pp.ProofSystem)
		}
	} else {
		if pp.Curve != ecc.BLS12_381 && pp.Curve != ecc.BN254 {
			return errors.Errorf("pp: unsupported Curve %s", pp.Curve)
		}
		if bn254Only(pp.ProofSystem) && pp.Curve != ecc.BN254 {
			return errors.Errorf("pp: ProofSystem %q supports only Curve %s, got %s", pp.ProofSystem, ecc.BN254, pp.Curve)
		}
	}
	switch pp.CommitmentScheme {
	case params.CommitmentPoseidon2, params.CommitmentMiMC, params.CommitmentSHA256, params.CommitmentSHA256Compact, params.CommitmentSHA3, params.CommitmentKeccak256, params.CommitmentPedersen:
	default:
		return errors.Errorf("pp: unsupported CommitmentScheme %q", pp.CommitmentScheme)
	}
	if pp.UseLookups && pp.ProofSystem == "plonkfri" {
		return errors.Errorf("pp: UseLookups is not supported by ProofSystem %q (supported: plonk, hyperplonk, hyperplonk-johnson, hyperplonk-capacity)", pp.ProofSystem)
	}
	if pp.NativeLookups && pp.UseLookups {
		return errors.New("pp: NativeLookups and UseLookups are mutually exclusive")
	}
	if pp.NativeLookups && !isHyperPlonk(pp.ProofSystem) {
		return errors.Errorf("pp: NativeLookups is not supported by ProofSystem %q (supported: hyperplonk, hyperplonk-johnson, hyperplonk-capacity)", pp.ProofSystem)
	}
	if pp.WHIRLogInvRate != 0 {
		if !isHyperPlonk(pp.ProofSystem) {
			return errors.Errorf("pp: WHIRLogInvRate is not supported by ProofSystem %q (supported: hyperplonk, hyperplonk-johnson, hyperplonk-capacity)", pp.ProofSystem)
		}
		if pp.WHIRLogInvRate < 1 || pp.WHIRLogInvRate > 3 {
			return errors.Errorf("pp: WHIRLogInvRate must be 0 (default 3) or in [1, 3], got %d", pp.WHIRLogInvRate)
		}
	}
	if pp.MaxBits <= 0 {
		return errors.Errorf("pp: MaxBits must be positive, got %d", pp.MaxBits)
	}
	if pp.MaxBits > params.MaxAllowedBits {
		return errors.Errorf("pp: MaxBits must be at most %d, got %d", params.MaxAllowedBits, pp.MaxBits)
	}
	if len(pp.IdemixIssuerPublicKeys) == 0 {
		return errors.New("pp: expected at least one idemix issuer public key")
	}
	for i, key := range pp.IdemixIssuerPublicKeys {
		if key == nil {
			return errors.Errorf("pp: idemix issuer public key at index %d is nil", i)
		}
		if len(key.PublicKey) == 0 {
			return errors.Errorf("pp: idemix issuer public key at index %d has empty public key", i)
		}
		if key.Curve < 0 || int(key.Curve) >= len(mathlib.Curves) {
			return errors.Errorf("pp: idemix issuer public key at index %d has unsupported curve %d", i, key.Curve)
		}
	}

	for i, key := range pp.PQIdemixIssuerPublicKeys {
		if key == nil {
			return errors.Errorf("pp: pqidemix issuer public key at index %d is nil", i)
		}
		if len(key.PublicKey) == 0 {
			return errors.Errorf("pp: pqidemix issuer public key at index %d has empty public key", i)
		}
	}

	return pp.validateMigration()
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// Hash computes a deterministic SHA-256 hash of the serialized parameters.
// Intended for consistency checks between parties operating under the same
// PublicParams — e.g. confirming all signers of an action agree on which
// parameter set they are signing under, before that check exists formally
// elsewhere.
func (pp *PublicParams) Hash() ([32]byte, error) {
	raw, err := pp.Serialize()
	if err != nil {
		return [32]byte{}, err
	}

	return sha256.Sum256(raw), nil
}

// DefaultPublicParams returns a correctly initialized Phase 1 PublicParams
// for local development, testing, and as the starting point passed into
// setup.SetupAll. Circuit keys (PK*/VK*) are empty until SetupAll populates
// them, DefaultPublicParams alone is NOT sufficient for proving or
// verifying; it must go through setup first.
//
// V/R generators are NOT stored in PublicParams (Decision H). They are
// looked up from crypto/jubjub or crypto/babyjubjub based on Curve.
func DefaultPublicParams() *PublicParams {
	return &PublicParams{
		Label:              "zkatsnark",
		SchemeVersion:      1,
		ProofSystem:        params.DefaultProofSystem,
		Curve:              params.DefaultCurve,
		CommitmentScheme:   params.DefaultCommitmentScheme,
		MaxBits:            params.DefaultMaxBits,
		GraphHidingEnabled: false,
		CertifierID:        "",
		PrecisionValue:     64,
		IdemixIssuerPublicKeys: []*IdemixIssuerPublicKey{
			{
				PublicKey: []byte("dummy-idemix-pk"),
				Curve:     mathlib.BN254,
			},
		},
	}
}

// defaultWHIRLogInvRate returns the default WHIRLogInvRate for proofSystem
// (3 for BN254 HyperPlonk, 2 for Goldilocks HyperPlonk, 0 for non-HyperPlonk).
func defaultWHIRLogInvRate(proofSystem string) int {
	if isGoldilocksHyperPlonk(proofSystem) {
		return 2
	}
	if isHyperPlonk(proofSystem) {
		return 3
	}

	return 0
}

// isGoldilocksHyperPlonk reports whether proofSystem is an optional Goldilocks
// HyperPlonk + WHIR backend.
func isGoldilocksHyperPlonk(proofSystem string) bool {
	return proofSystem == "hyperplonk-goldilocks" ||
		proofSystem == "hyperplonk-goldilocks-johnson" ||
		proofSystem == "hyperplonk-goldilocks-capacity"
}

// isHyperPlonk reports whether proofSystem is one of the HyperPlonk + WHIR backends
// (either BN254 or optional Goldilocks).
func isHyperPlonk(proofSystem string) bool {
	return proofSystem == "hyperplonk" ||
		proofSystem == "hyperplonk-johnson" ||
		proofSystem == "hyperplonk-capacity" ||
		isGoldilocksHyperPlonk(proofSystem)
}

// bn254Only reports whether the zkatsnark driver supports proofSystem only on
// BN254: the transparent systems plonkfri, hyperplonk, hyperplonk-johnson, and
// hyperplonk-capacity are vendored for that curve only.
func bn254Only(proofSystem string) bool {
	return proofSystem == "plonkfri" ||
		proofSystem == "hyperplonk" ||
		proofSystem == "hyperplonk-johnson" ||
		proofSystem == "hyperplonk-capacity"
}
