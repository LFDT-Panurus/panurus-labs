/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	hpgl "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks"
)

const (
	// SystemHyperPlonkGoldilocks selects optional Goldilocks F_{p^4} WHIR in UniqueDecoding regime.
	SystemHyperPlonkGoldilocks = "hyperplonk-goldilocks"
	// SystemHyperPlonkGoldilocksJohnson selects optional Goldilocks F_{p^4} WHIR in Johnson regime.
	SystemHyperPlonkGoldilocksJohnson = "hyperplonk-goldilocks-johnson"
	// SystemHyperPlonkGoldilocksCapacity selects optional benchmark-only Goldilocks F_{p^4} WHIR in Capacity regime.
	SystemHyperPlonkGoldilocksCapacity = "hyperplonk-goldilocks-capacity"
)

// IsGoldilocksProofSystem reports whether proofSystem is an optional Goldilocks backend.
func IsGoldilocksProofSystem(proofSystem string) bool {
	return proofSystem == SystemHyperPlonkGoldilocks ||
		proofSystem == SystemHyperPlonkGoldilocksJohnson ||
		proofSystem == SystemHyperPlonkGoldilocksCapacity
}

// GoldilocksConstraintSystem wraps a compiled Goldilocks SparseR1CS behind
// constraint.ConstraintSystem so it passes cleanly through ProofSystemBackend
// while failing closed if mistakenly passed to a BN254/BLS12-381 backend.
type GoldilocksConstraintSystem struct {
	constraint.ConstraintSystem // embedded nil for unused pairing-curve methods
	SPR                         *hpgl.SparseR1CS
}

// GetNbConstraints returns the number of Goldilocks SparseR1C gates.
func (g *GoldilocksConstraintSystem) GetNbConstraints() int { return g.SPR.GetNbConstraints() }

// GetNbPublicVariables returns the number of public inputs.
func (g *GoldilocksConstraintSystem) GetNbPublicVariables() int { return g.SPR.GetNbPublicVariables() }

// GetNbSecretVariables returns the number of secret inputs.
func (g *GoldilocksConstraintSystem) GetNbSecretVariables() int { return g.SPR.GetNbSecretVariables() }

// GetNbInternalVariables returns the number of internal wires.
func (g *GoldilocksConstraintSystem) GetNbInternalVariables() int {
	return g.SPR.GetNbInternalVariables()
}

// Field returns the Goldilocks prime modulus.
func (g *GoldilocksConstraintSystem) Field() *big.Int { return g.SPR.Field() }

// FieldBitLen returns 64.
func (g *GoldilocksConstraintSystem) FieldBitLen() int { return g.SPR.FieldBitLen() }

// CompileGoldilocks compiles a frontend.Circuit over Goldilocks using gnark's
// frontend.CompileGeneric[constraint.U64W1] with zero gnark fork.
func CompileGoldilocks(circuit frontend.Circuit, opts ...frontend.CompileOption) (*GoldilocksConstraintSystem, error) {
	spr, err := hpgl.Compile(circuit, opts...)
	if err != nil {
		return nil, err
	}

	return &GoldilocksConstraintSystem{SPR: spr}, nil
}

// NewGoldilocksWitness constructs a witness.Witness directly over Goldilocks
// without calling gnark's witness.New.
func NewGoldilocksWitness(nbPublic, nbSecret int, vec []fr.Element) (*hpgl.VectorWitness, error) {
	return hpgl.NewWitness(nbPublic, nbSecret, vec)
}

type hyperPlonkGoldilocksBackend struct {
	system     string
	regime     hpgl.Regime
	logInvRate int
	curve      ecc.ID
}

func newHyperPlonkGoldilocksBackend(system string, regime hpgl.Regime, logInvRate int, curve ecc.ID) (*hyperPlonkGoldilocksBackend, error) {
	if curve != ecc.UNKNOWN {
		return nil, errors.Errorf("backend: Goldilocks proof system %q requires curve %s (fail-loud), got %s", system, ecc.UNKNOWN, curve)
	}
	if logInvRate != 0 && (logInvRate < hpgl.MinLogInvRate || logInvRate > hpgl.MaxLogInvRate) {
		return nil, errors.Errorf("backend: invalid WHIR logInvRate %d for %q (supported: 0 or %d..%d)",
			logInvRate, system, hpgl.MinLogInvRate, hpgl.MaxLogInvRate)
	}

	return &hyperPlonkGoldilocksBackend{
		system:     system,
		regime:     regime,
		logInvRate: logInvRate,
		curve:      curve,
	}, nil
}

func (b *hyperPlonkGoldilocksBackend) unwrapCS(cs constraint.ConstraintSystem) (*hpgl.SparseR1CS, *nativelookup.Spec, error) {
	rawCS, spec := nativelookup.Unwrap(cs)
	gcs, ok := rawCS.(*GoldilocksConstraintSystem)
	if !ok || gcs == nil || gcs.SPR == nil {
		return nil, nil, errors.Errorf("backend: %q requires *GoldilocksConstraintSystem, got %T", b.system, rawCS)
	}

	return gcs.SPR, spec, nil
}

// Setup transparently preprocesses cs into serialized Goldilocks (pk, vk) bytes.
// Note: pk bytes currently store the VK bytes because SetupWithKeys caches the
// in-memory ProvingKey handle directly (transparent setup has no SRS).
func (b *hyperPlonkGoldilocksBackend) Setup(cs constraint.ConstraintSystem) ([]byte, []byte, error) {
	_, vk, err := b.SetupHandles(cs)
	if err != nil {
		return nil, nil, err
	}
	vkBytes, err := hpgl.MarshalVK(vk.key.(*hpgl.VerifyingKey))
	if err != nil {
		return nil, nil, err
	}

	return vkBytes, vkBytes, nil
}

// SetupHandles transparently preprocesses cs into ready-to-use (ProvingKey, VerifyingKey) handles.
func (b *hyperPlonkGoldilocksBackend) SetupHandles(cs constraint.ConstraintSystem) (*ProvingKey, *VerifyingKey, error) {
	spr, spec, err := b.unwrapCS(cs)
	if err != nil {
		return nil, nil, err
	}
	pk, vk, err := hpgl.SetupWithOptions(spr, hpgl.SetupOptions{
		Regime:     b.regime,
		LogInvRate: b.logInvRate,
		LookupSpec: spec,
	})
	if err != nil {
		return nil, nil, errors.Wrapf(err, "backend: %s setup failed", b.system)
	}

	return &ProvingKey{system: b.system, curve: b.curve, key: pk},
		&VerifyingKey{system: b.system, curve: b.curve, key: vk},
		nil
}

// NewProvingKey is unsupported for raw bytes (use SetupHandles for transparent on-demand caching).
func (b *hyperPlonkGoldilocksBackend) NewProvingKey([]byte) (*ProvingKey, error) {
	return nil, errors.Errorf("backend: %s uses transparent on-demand SetupHandles", b.system)
}

func (b *hyperPlonkGoldilocksBackend) effectiveLogInvRate() int {
	if b.logInvRate == 0 {
		return hpgl.DefaultLogInvRate
	}

	return b.logInvRate
}

// NewVerifyingKey deserializes canonical Goldilocks VK bytes.
func (b *hyperPlonkGoldilocksBackend) NewVerifyingKey(raw []byte) (*VerifyingKey, error) {
	vk, err := hpgl.UnmarshalVK(raw)
	if err != nil {
		return nil, errors.Wrapf(err, "backend: %s VK deserialization failed", b.system)
	}
	if vk.Regime != b.regime {
		return nil, errors.Errorf("backend: %s VK regime mismatch: got %s, want %s", b.system, vk.Regime, b.regime)
	}
	if vk.EffectiveLogInvRate() != b.effectiveLogInvRate() {
		return nil, errors.Errorf("backend: %s VK WHIR logInvRate mismatch: got %d, want %d", b.system, vk.EffectiveLogInvRate(), b.effectiveLogInvRate())
	}

	return &VerifyingKey{system: b.system, curve: b.curve, key: vk}, nil
}

// Prove generates a canonical serialized Goldilocks HyperPlonk + WHIR proof.
func (b *hyperPlonkGoldilocksBackend) Prove(cs constraint.ConstraintSystem, pk *ProvingKey, w witness.Witness) ([]byte, error) {
	if pk == nil || pk.system != b.system || pk.curve != b.curve {
		return nil, errors.Errorf("backend: %s proving key provenance mismatch", b.system)
	}
	if w == nil {
		return nil, errors.Errorf("backend: %s nil witness", b.system)
	}
	spr, spec, err := b.unwrapCS(cs)
	if err != nil {
		return nil, err
	}
	key, ok := pk.key.(*hpgl.ProvingKey)
	if !ok || key == nil || key.Vk == nil {
		return nil, errors.Errorf("backend: %s invalid proving key type %T", b.system, pk.key)
	}
	if key.Vk.Regime != b.regime {
		return nil, errors.Errorf("backend: %s PK regime mismatch: got %s, want %s", b.system, key.Vk.Regime, b.regime)
	}
	if key.Vk.EffectiveLogInvRate() != b.effectiveLogInvRate() {
		return nil, errors.Errorf("backend: %s PK WHIR logInvRate mismatch: got %d, want %d", b.system, key.Vk.EffectiveLogInvRate(), b.effectiveLogInvRate())
	}
	csHasLookups := spec != nil && len(spec.Queries) > 0
	pkHasLookups := key.Vk.LookupTableVars > 0
	if csHasLookups != pkHasLookups {
		return nil, errors.Errorf("backend: %s native lookup mismatch: circuit=%v, pk=%v", b.system, csHasLookups, pkHasLookups)
	}
	vec, ok := w.Vector().(hpgl.Vector)
	if !ok {
		return nil, errors.Errorf("backend: %s expected Goldilocks Vector witness, got %T", b.system, w.Vector())
	}
	proof, err := hpgl.Prove(spr, key, vec, nil)
	if err != nil {
		return nil, errors.Wrapf(err, "backend: %s prove failed", b.system)
	}

	return hpgl.MarshalProof(proof)
}

// Verify checks a canonical serialized Goldilocks HyperPlonk + WHIR proof.
func (b *hyperPlonkGoldilocksBackend) Verify(vk *VerifyingKey, proofBytes []byte, publicWitness witness.Witness) error {
	if vk == nil || vk.system != b.system || vk.curve != b.curve {
		return errors.Errorf("backend: %s verifying key provenance mismatch", b.system)
	}
	if publicWitness == nil {
		return errors.Errorf("backend: %s nil public witness", b.system)
	}
	key, ok := vk.key.(*hpgl.VerifyingKey)
	if !ok || key == nil {
		return errors.Errorf("backend: %s invalid verifying key type %T", b.system, vk.key)
	}
	if key.Regime != b.regime {
		return errors.Errorf("backend: %s VK regime mismatch: got %s, want %s", b.system, key.Regime, b.regime)
	}
	if key.EffectiveLogInvRate() != b.effectiveLogInvRate() {
		return errors.Errorf("backend: %s VK WHIR logInvRate mismatch: got %d, want %d", b.system, key.EffectiveLogInvRate(), b.effectiveLogInvRate())
	}
	pub, ok := publicWitness.Vector().(hpgl.Vector)
	if !ok {
		return errors.Errorf("backend: %s expected Goldilocks Vector public witness, got %T", b.system, publicWitness.Vector())
	}
	proof, err := hpgl.UnmarshalProof(proofBytes)
	if err != nil {
		return errors.Wrapf(err, "backend: %s proof deserialization failed", b.system)
	}

	return hpgl.Verify(proof, key, pub)
}
