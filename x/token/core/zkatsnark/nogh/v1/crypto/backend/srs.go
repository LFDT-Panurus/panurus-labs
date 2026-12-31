/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend

import (
	"math/big"
	"math/bits"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	kzg_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	kzg_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	"github.com/consensys/gnark-crypto/kzg"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	hyperplonk "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/bn254"
	plonkfri "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/plonkfri/bn254"
)

// RequiredSRSDomainSize returns the power-of-2 FFT domain size required by
// PLONK for the given constraint system.
func RequiredSRSDomainSize(cs constraint.ConstraintSystem) uint64 {
	sizeSystem := cs.GetNbConstraints() + cs.GetNbPublicVariables()
	if sizeSystem < 2 {
		return 2
	}

	return ecc.NextPowerOfTwo(uint64(sizeSystem))
}

// UniversalSRS holds a deserialized canonical KZG Structured Reference String
// for PLONK. It is immutable after construction and safe for concurrent use;
// Lagrange-form transforms for each power-of-2 domain size are computed lazily
// and cached internally.
type UniversalSRS struct {
	curve         ecc.ID
	canonical     kzg.SRS
	capacity      uint64   // len(Pk.G1); supports domainSize when domainSize+3 <= capacity
	lagrangeCache sync.Map // map[uint64]kzg.SRS
}

// Curve returns the pairing curve this SRS was generated for.
func (s *UniversalSRS) Curve() ecc.ID { return s.curve }

// MaxDomainSize returns the largest power-of-2 FFT domain size supported by
// this SRS (the largest power of 2 d such that d + 3 <= len(Pk.G1)).
func (s *UniversalSRS) MaxDomainSize() uint64 {
	if s.capacity < 5 {
		return 0
	}
	avail := s.capacity - 3

	return uint64(1) << (bits.Len64(avail) - 1)
}

//nolint:ireturn // kzg.SRS is gnark-crypto's curve-polymorphic SRS interface required by plonk.Setup
func (s *UniversalSRS) lagrange(domainSize uint64) (kzg.SRS, error) {
	if domainSize < 2 || bits.OnesCount64(domainSize) != 1 {
		return nil, errors.Errorf("backend: SRS domain size must be a power of 2 >= 2, got %d", domainSize)
	}
	if domainSize+3 > s.capacity {
		return nil, errors.Errorf("backend: universal SRS capacity too small for domain size %d (need %d G1 points, have %d; max domain size %d)",
			domainSize, domainSize+3, s.capacity, s.MaxDomainSize())
	}

	if cached, ok := s.lagrangeCache.Load(domainSize); ok {
		return cached.(kzg.SRS), nil
	}

	var lag kzg.SRS
	switch s.curve {
	case ecc.BN254:
		canon := s.canonical.(*kzg_bn254.SRS)
		lagG1, err := kzg_bn254.ToLagrangeG1(canon.Pk.G1[:domainSize])
		if err != nil {
			return nil, errors.Wrapf(err, "backend: bn254 ToLagrangeG1 failed for domain size %d", domainSize)
		}
		lag = &kzg_bn254.SRS{
			Pk: kzg_bn254.ProvingKey{G1: lagG1},
			Vk: canon.Vk,
		}
	case ecc.BLS12_381:
		canon := s.canonical.(*kzg_bls12381.SRS)
		lagG1, err := kzg_bls12381.ToLagrangeG1(canon.Pk.G1[:domainSize])
		if err != nil {
			return nil, errors.Wrapf(err, "backend: bls12-381 ToLagrangeG1 failed for domain size %d", domainSize)
		}
		lag = &kzg_bls12381.SRS{
			Pk: kzg_bls12381.ProvingKey{G1: lagG1},
			Vk: canon.Vk,
		}
	default:
		return nil, errors.Errorf("backend: universal SRS does not support curve %s", s.curve)
	}

	actual, _ := s.lagrangeCache.LoadOrStore(domainSize, lag)

	return actual.(kzg.SRS), nil
}

// unsafeSRSCacheKey keys the in-memory cache of test/dev universal KZG SRS
// bytes, matching unsafekzg's process-wide caching behavior so repeated
// SetupAll calls in tests do not regenerate the same SRS.
type unsafeSRSCacheKey struct {
	curve      ecc.ID
	domainSize uint64
}

var unsafeSRSCache sync.Map // map[unsafeSRSCacheKey][]byte

// GenerateUniversalSRS generates a serialized canonical KZG SRS for the given
// curve and minimum FFT domain size (rounded up to the next power of 2).
//
// WARNING: This uses a deterministic test toxic value (same trust model as
// gnark's test/unsafekzg). Production deployments must supply a canonical KZG
// SRS produced by an MPC ceremony in PublicParams.PlonkSRS before calling
// setup.SetupAll.
func GenerateUniversalSRS(curve ecc.ID, minDomainSize uint64) ([]byte, error) {
	if curve != ecc.BLS12_381 && curve != ecc.BN254 {
		return nil, errors.Errorf("backend: universal SRS does not support curve %s", curve)
	}
	if minDomainSize < 2 {
		minDomainSize = 2
	}
	domainSize := ecc.NextPowerOfTwo(minDomainSize)
	key := unsafeSRSCacheKey{curve: curve, domainSize: domainSize}

	if cached, ok := unsafeSRSCache.Load(key); ok {
		src := cached.([]byte)
		out := make([]byte, len(src))
		copy(out, src)

		return out, nil
	}

	sizeCanonical := domainSize + 3
	toxic := big.NewInt(42)

	var (
		srs writerTo
		err error
	)
	switch curve {
	case ecc.BN254:
		srs, err = kzg_bn254.NewSRS(sizeCanonical, toxic)
	case ecc.BLS12_381:
		srs, err = kzg_bls12381.NewSRS(sizeCanonical, toxic)
	}
	if err != nil {
		return nil, errors.Wrapf(err, "backend: universal SRS generation failed for curve %s, size %d", curve, sizeCanonical)
	}

	raw, err := serializeWriterTo(srs)
	if err != nil {
		return nil, errors.Wrapf(err, "backend: universal SRS serialization failed")
	}

	unsafeSRSCache.Store(key, raw)
	out := make([]byte, len(raw))
	copy(out, raw)

	return out, nil
}

// NewUniversalSRS deserializes raw canonical KZG SRS bytes for the given curve
// into a ready-to-use, concurrency-safe UniversalSRS handle.
func NewUniversalSRS(curve ecc.ID, raw []byte) (*UniversalSRS, error) {
	if curve != ecc.BLS12_381 && curve != ecc.BN254 {
		return nil, errors.Errorf("backend: universal SRS does not support curve %s", curve)
	}
	if len(raw) == 0 {
		return nil, errors.New("backend: universal SRS bytes must not be empty")
	}

	srs := kzg.NewSRS(curve)
	if err := readFromExact(srs, raw); err != nil {
		return nil, errors.Wrapf(err, "backend: universal SRS deserialization failed")
	}

	var capacity uint64
	switch curve {
	case ecc.BN254:
		capacity = uint64(len(srs.(*kzg_bn254.SRS).Pk.G1))
	case ecc.BLS12_381:
		capacity = uint64(len(srs.(*kzg_bls12381.SRS).Pk.G1))
	}
	if capacity < 5 {
		return nil, errors.Errorf("backend: universal SRS too small: got %d G1 points, need at least 5", capacity)
	}

	return &UniversalSRS{
		curve:     curve,
		canonical: srs,
		capacity:  capacity,
	}, nil
}

// SetupWithSRS deterministically indexes cs into ready-to-use ProvingKey and
// VerifyingKey handles without a new trusted setup ceremony.
//
//   - For "plonk", srs must be a non-nil UniversalSRS for the backend's curve
//     with sufficient capacity for cs.
//   - For "plonkfri", "hyperplonk", and "hyperplonk-johnson", setup is
//     transparent and srs is ignored (may be nil).
func SetupWithSRS(b ProofSystemBackend, cs constraint.ConstraintSystem, srs *UniversalSRS) (*ProvingKey, *VerifyingKey, error) {
	switch impl := b.(type) {
	case *plonkBackend:
		if srs == nil {
			return nil, nil, errors.New("plonk backend: universal SRS is nil")
		}
		if srs.curve != impl.curve {
			return nil, nil, errors.Errorf("plonk backend: universal SRS is for curve %s, backend is for curve %s", srs.curve, impl.curve)
		}
		domainSize := RequiredSRSDomainSize(cs)
		srsLag, err := srs.lagrange(domainSize)
		if err != nil {
			return nil, nil, err
		}
		pk, vk, err := plonk.Setup(cs, srs.canonical, srsLag)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "plonk backend: setup with universal SRS failed")
		}

		return &ProvingKey{system: systemPlonk, curve: impl.curve, key: pk},
			&VerifyingKey{system: systemPlonk, curve: impl.curve, key: vk},
			nil

	case *plonkFRIBackend:
		spr, err := impl.sparseR1CS(cs)
		if err != nil {
			return nil, nil, err
		}
		pk, vk, err := plonkfri.Setup(spr)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "plonkfri backend: dynamic setup failed")
		}

		return &ProvingKey{system: systemPlonkFRI, curve: impl.curve, key: pk},
			&VerifyingKey{system: systemPlonkFRI, curve: impl.curve, key: vk},
			nil

	case *hyperPlonkBackend:
		spr, spec, err := impl.sparseR1CS(cs)
		if err != nil {
			return nil, nil, err
		}
		maxFinalVars := impl.maxFinalVars
		if maxFinalVars == 0 {
			maxFinalVars = hyperplonk.DefaultMaxFinalVars()
		}
		pk, vk, err := hyperplonk.SetupWithOptions(spr, spec, hyperplonk.SetupOptions{
			Regime:       impl.regime,
			LogInvRate:   impl.logInvRate,
			MaxFinalVars: maxFinalVars,
		})
		if err != nil {
			return nil, nil, errors.Wrapf(err, "hyperplonk backend: dynamic setup failed")
		}

		return &ProvingKey{system: impl.system, curve: impl.curve, key: pk},
			&VerifyingKey{system: impl.system, curve: impl.curve, key: vk},
			nil

	default:
		return nil, nil, errors.Errorf("backend: %T does not support dynamic setup with universal SRS", b)
	}
}

// SetupBytesWithSRS runs SetupWithSRS and returns serialized proving and
// verifying key bytes. Used by setup.SetupAll so PLONK's fixed circuits
// (SpendCircuit, OutputCircuit) share the same universal SRS stored in
// PublicParams.
func SetupBytesWithSRS(b ProofSystemBackend, cs constraint.ConstraintSystem, srs *UniversalSRS) ([]byte, []byte, error) {
	pk, vk, err := SetupWithSRS(b, cs, srs)
	if err != nil {
		return nil, nil, err
	}

	pkWriter, ok := pk.key.(writerTo)
	if !ok {
		return nil, nil, errors.Errorf("backend: proving key type %T is not serializable", pk.key)
	}
	vkWriter, ok := vk.key.(writerTo)
	if !ok {
		return nil, nil, errors.Errorf("backend: verifying key type %T is not serializable", vk.key)
	}

	pkBytes, err := serializeWriterTo(pkWriter)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "backend: proving key serialization failed")
	}
	vkBytes, err := serializeWriterTo(vkWriter)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "backend: verifying key serialization failed")
	}

	return pkBytes, vkBytes, nil
}
