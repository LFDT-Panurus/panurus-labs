/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package backend provides the ProofSystemBackend interface and concrete
// implementations for Plonk and PlonkFRI. This is the single abstraction
// layer that setup, prover, and validator all route through instead of
// calling plonk.* directly (Decision A).
//
// Setup speaks bytes, since that is the wire format distributed in
// PublicParams. Prove and Verify speak ready-to-use key handles
// (ProvingKey/VerifyingKey): deserializing a proving or verifying key is not
// cheap, and a backend used on a hot path (one Prove/Verify call per proof)
// must not pay that cost more than once per key. Callers deserialize a key
// once, via NewProvingKey/NewVerifyingKey, and reuse the resulting handle
// across every subsequent Prove/Verify call — see package prepared, which
// builds these handles when public parameters are installed.
package backend

import (
	"bytes"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/test/unsafekzg"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	systemPlonk = "plonk"
)

// ProvingKey is an opaque, already-deserialized proving key produced by
// ProofSystemBackend.NewProvingKey. It is immutable after construction and
// safe for concurrent use by any number of goroutines (gnark's Prove does
// not mutate the underlying key). A ProvingKey is only ever valid for the
// proof system and curve it was deserialized for; passing it to a backend
// for a different system or curve returns an error rather than panicking.
type ProvingKey struct {
	system string
	curve  ecc.ID
	key    any // plonk.ProvingKey or *plonkfri.ProvingKey
}

// VerifyingKey is the verifying-key counterpart of ProvingKey. Same
// immutability, concurrency, and system/curve-provenance guarantees.
type VerifyingKey struct {
	system string
	curve  ecc.ID
	key    any // plonk.VerifyingKey or *plonkfri.VerifyingKey
}

// ProofSystemBackend abstracts over different ZK proof systems (Plonk,
// PlonkFRI). plonk.Proof and plonkfri.Proof are different concrete types with no
// shared gnark-exported interface, so this wraps Setup/Prove/Verify behind a
// single interface selectable at runtime by proof system name.
type ProofSystemBackend interface {
	// Setup runs the trusted setup ceremony for the given constraint system.
	// Returns serialized proving key and verification key bytes, suitable
	// for storing in PublicParams for distribution. Call once, offline.
	Setup(cs constraint.ConstraintSystem) (pk, vk []byte, err error)

	// NewProvingKey deserializes raw into a ready-to-use ProvingKey for this
	// backend's proof system and curve. Call once per key; the result is
	// reusable and concurrency-safe across every subsequent Prove call.
	NewProvingKey(raw []byte) (*ProvingKey, error)

	// NewVerifyingKey deserializes raw into a ready-to-use VerifyingKey.
	// Call once per key; the result is reusable and concurrency-safe across
	// every subsequent Verify call.
	NewVerifyingKey(raw []byte) (*VerifyingKey, error)

	// Prove generates a proof for the given constraint system, already
	// deserialized proving key, and witness. pk must have been produced by
	// this backend's NewProvingKey for a matching proof system and curve.
	Prove(cs constraint.ConstraintSystem, pk *ProvingKey, w witness.Witness) ([]byte, error)

	// Verify checks a proof against an already deserialized verifying key
	// and public witness. vk must have been produced by this backend's
	// NewVerifyingKey for a matching proof system and curve.
	Verify(vk *VerifyingKey, proof []byte, publicWitness witness.Witness) error
}

// ── Plonk backend ──────────────────────────────────────────────────────────────

type plonkBackend struct {
	curve ecc.ID
}

// Setup implements ProofSystemBackend.Setup for Plonk.
// It sizes a KZG SRS for cs with unsafekzg (test-only: the toxic value is
// known), so every circuit gets an SRS of its own size. unsafekzg caches the
// SRS per curve and size, safely for concurrent use.
func (b *plonkBackend) Setup(cs constraint.ConstraintSystem) ([]byte, []byte, error) {
	srs, srsLag, err := unsafekzg.NewSRS(cs)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "plonk backend: SRS generation failed")
	}

	pk, vk, err := plonk.Setup(cs, srs, srsLag)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "plonk backend: setup failed")
	}

	pkBytes, err := serializeWriterTo(pk)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "plonk backend: proving key serialization")
	}

	vkBytes, err := serializeWriterTo(vk)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "plonk backend: verifying key serialization")
	}

	return pkBytes, vkBytes, nil
}

// NewProvingKey implements ProofSystemBackend.NewProvingKey for Plonk.
func (b *plonkBackend) NewProvingKey(raw []byte) (*ProvingKey, error) {
	pk, err := b.deserializeProvingKey(raw)
	if err != nil {
		return nil, err
	}

	return &ProvingKey{system: systemPlonk, curve: b.curve, key: pk}, nil
}

// NewVerifyingKey implements ProofSystemBackend.NewVerifyingKey for Plonk.
func (b *plonkBackend) NewVerifyingKey(raw []byte) (*VerifyingKey, error) {
	vk, err := b.deserializeVerifyingKey(raw)
	if err != nil {
		return nil, err
	}

	return &VerifyingKey{system: systemPlonk, curve: b.curve, key: vk}, nil
}

// Prove implements ProofSystemBackend.Prove for Plonk.
func (b *plonkBackend) Prove(cs constraint.ConstraintSystem, pk *ProvingKey, w witness.Witness) ([]byte, error) {
	key, err := b.provingKey(pk)
	if err != nil {
		return nil, err
	}

	proof, err := plonk.Prove(cs, key, w)
	if err != nil {
		return nil, errors.Wrapf(err, "plonk backend: prove failed")
	}

	return serializeWriterTo(proof)
}

// Verify implements ProofSystemBackend.Verify for Plonk.
func (b *plonkBackend) Verify(vk *VerifyingKey, proofBytes []byte, publicWitness witness.Witness) error {
	if publicWitness == nil {
		return errors.New("plonk backend: public witness is nil")
	}
	key, err := b.verifyingKey(vk)
	if err != nil {
		return err
	}

	proof := plonk.NewProof(b.curve)
	if err := readFromExact(proof, proofBytes); err != nil {
		return errors.Wrapf(err, "plonk backend: proof deserialization")
	}

	return plonk.Verify(proof, key, publicWitness)
}

// DeserializeProvingKey reconstructs a Plonk proving key from bytes,
// returning the raw gnark type rather than the opaque ProvingKey handle.
//
// Deprecated: use NewProvingKey, which returns a typed, system/curve-checked
// handle usable directly with Prove.
func (b *plonkBackend) DeserializeProvingKey(raw []byte) (any, error) {
	return b.deserializeProvingKey(raw)
}

// DeserializeVerifyingKey reconstructs a Plonk verifying key from bytes,
// returning the raw gnark type rather than the opaque VerifyingKey handle.
//
// Deprecated: use NewVerifyingKey, which returns a typed, system/curve-checked
// handle usable directly with Verify.
func (b *plonkBackend) DeserializeVerifyingKey(raw []byte) (any, error) {
	return b.deserializeVerifyingKey(raw)
}

func (b *plonkBackend) deserializeProvingKey(raw []byte) (plonk.ProvingKey, error) {
	pk := plonk.NewProvingKey(b.curve)
	if err := readFromExact(pk, raw); err != nil {
		return nil, errors.Wrapf(err, "plonk backend: proving key deserialization")
	}

	return pk, nil
}

func (b *plonkBackend) deserializeVerifyingKey(raw []byte) (plonk.VerifyingKey, error) {
	vk := plonk.NewVerifyingKey(b.curve)
	if err := readFromExact(vk, raw); err != nil {
		return nil, errors.Wrapf(err, "plonk backend: verifying key deserialization")
	}

	return vk, nil
}

// provingKey validates that pk was produced for Plonk and this backend's
// curve, and returns the underlying gnark key. This is what turns a
// system/curve mismatch into a returned error instead of a panic inside
// plonk.Prove's internal type assertion.
func (b *plonkBackend) provingKey(pk *ProvingKey) (plonk.ProvingKey, error) {
	if pk == nil {
		return nil, errors.New("plonk backend: proving key is nil")
	}
	if pk.system != systemPlonk {
		return nil, errors.Errorf("plonk backend: proving key is for proof system %q, not %q", pk.system, systemPlonk)
	}
	if pk.curve != b.curve {
		return nil, errors.Errorf("plonk backend: proving key is for curve %s, backend is for curve %s", pk.curve, b.curve)
	}
	key, ok := pk.key.(plonk.ProvingKey)
	if !ok {
		return nil, errors.Errorf("plonk backend: proving key holds unexpected type %T", pk.key)
	}

	return key, nil
}

// verifyingKey is the VerifyingKey counterpart of provingKey.
func (b *plonkBackend) verifyingKey(vk *VerifyingKey) (plonk.VerifyingKey, error) {
	if vk == nil {
		return nil, errors.New("plonk backend: verifying key is nil")
	}
	if vk.system != systemPlonk {
		return nil, errors.Errorf("plonk backend: verifying key is for proof system %q, not %q", vk.system, systemPlonk)
	}
	if vk.curve != b.curve {
		return nil, errors.Errorf("plonk backend: verifying key is for curve %s, backend is for curve %s", vk.curve, b.curve)
	}
	key, ok := vk.key.(plonk.VerifyingKey)
	if !ok {
		return nil, errors.Errorf("plonk backend: verifying key holds unexpected type %T", vk.key)
	}

	return key, nil
}

// ── Constructor ────────────────────────────────────────────────────────────────

// BackendOptions configures optional proof-system-specific parameters.
type BackendOptions struct {
	// WHIRLogInvRate overrides the WHIR inverse rate log2(1/ρ) for hyperplonk,
	// hyperplonk-johnson, and hyperplonk-capacity. Zero selects the default (3, ρ = 1/8).
	// Supported non-zero values: 1 (ρ = 1/2), 2 (ρ = 1/4), 3 (ρ = 1/8).
	// Must be 0 for plonk and plonkfri.
	WHIRLogInvRate int
	// WHIRMaxFinalVars overrides the WHIR early-stopping threshold m_M for
	// BN254 hyperplonk backends (0 uses DefaultMaxFinalVars, default 0 = legacy 3).
	// Must be 0 for plonk, plonkfri, and Goldilocks backends.
	WHIRMaxFinalVars int
}

// NewProofSystemBackend creates the appropriate backend for the given proof
// system name and curve using default options.
//
//nolint:ireturn // returns ProofSystemBackend interface to select between plonk, plonkfri, and hyperplonk implementations
func NewProofSystemBackend(proofSystem string, curve ecc.ID) (ProofSystemBackend, error) {
	return NewProofSystemBackendWithOptions(proofSystem, curve, BackendOptions{})
}

// NewProofSystemBackendWithOptions creates the appropriate backend for the
// given proof system name, curve, and options. Dispatches on proofSystem:
// "plonk" → plonkBackend, "plonkfri" → plonkFRIBackend (bn254 only),
// "hyperplonk" → hyperPlonkBackend (unique-decoding, bn254 only),
// "hyperplonk-johnson" → hyperPlonkBackend (Johnson regime, bn254 only),
// "hyperplonk-capacity" → hyperPlonkBackend (conjectured capacity regime, bn254 only).
//
//nolint:ireturn // returns ProofSystemBackend interface to select between plonk, plonkfri, and hyperplonk implementations
func NewProofSystemBackendWithOptions(proofSystem string, curve ecc.ID, opts BackendOptions) (ProofSystemBackend, error) {
	switch proofSystem {
	case systemPlonk:
		if opts.WHIRLogInvRate != 0 || opts.WHIRMaxFinalVars != 0 {
			return nil, errors.Errorf("backend: WHIR options are not supported by proof system %q", proofSystem)
		}
		if curve != ecc.BLS12_381 && curve != ecc.BN254 {
			return nil, errors.Errorf("backend: plonk does not support curve %s", curve)
		}

		return &plonkBackend{curve: curve}, nil
	case systemPlonkFRI:
		if opts.WHIRLogInvRate != 0 || opts.WHIRMaxFinalVars != 0 {
			return nil, errors.Errorf("backend: WHIR options are not supported by proof system %q", proofSystem)
		}

		return newPlonkFRIBackend(curve)
	case systemHyperPlonk:
		return newHyperPlonkBackend(curve, opts.WHIRLogInvRate, opts.WHIRMaxFinalVars)
	case systemHyperPlonkJohnson:
		return newHyperPlonkJohnsonBackend(curve, opts.WHIRLogInvRate, opts.WHIRMaxFinalVars)
	case systemHyperPlonkCapacity:
		return newHyperPlonkCapacityBackend(curve, opts.WHIRLogInvRate, opts.WHIRMaxFinalVars)
	case SystemHyperPlonkGoldilocks:
		if opts.WHIRMaxFinalVars != 0 {
			return nil, errors.Errorf("backend: WHIRMaxFinalVars is not supported by proof system %q", proofSystem)
		}

		return newHyperPlonkGoldilocksBackend(SystemHyperPlonkGoldilocks, 0, opts.WHIRLogInvRate, curve)
	case SystemHyperPlonkGoldilocksJohnson:
		if opts.WHIRMaxFinalVars != 0 {
			return nil, errors.Errorf("backend: WHIRMaxFinalVars is not supported by proof system %q", proofSystem)
		}

		return newHyperPlonkGoldilocksBackend(SystemHyperPlonkGoldilocksJohnson, 1, opts.WHIRLogInvRate, curve)
	case SystemHyperPlonkGoldilocksCapacity:
		if opts.WHIRMaxFinalVars != 0 {
			return nil, errors.Errorf("backend: WHIRMaxFinalVars is not supported by proof system %q", proofSystem)
		}

		return newHyperPlonkGoldilocksBackend(SystemHyperPlonkGoldilocksCapacity, 2, opts.WHIRLogInvRate, curve)
	default:
		return nil, errors.Errorf("backend: unsupported proof system %q", proofSystem)
	}
}

// ── Helpers ────────────────────────────────────────────────────────────────────

type writerTo interface {
	WriteTo(w io.Writer) (int64, error)
}

// ErrTrailingBytes is returned when a serialized key or proof carries bytes
// after the encoded object. gnark's ReadFrom implementations stop at the end of
// the object and ignore the rest, which would make the encoding malleable.
var ErrTrailingBytes = errors.New("backend: trailing bytes after serialized object")

// readFromExact decodes raw into obj and rejects any unconsumed trailing bytes.
// It checks the reader's remaining length rather than the byte count returned
// by ReadFrom, which is not exact for every gnark implementation.
func readFromExact(obj io.ReaderFrom, raw []byte) error {
	r := bytes.NewReader(raw)
	if _, err := obj.ReadFrom(r); err != nil {
		return err
	}
	if r.Len() != 0 {
		return errors.Wrapf(ErrTrailingBytes, "%d unread bytes", r.Len())
	}

	return nil
}

func serializeWriterTo(obj writerTo) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := obj.WriteTo(&buf); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}
