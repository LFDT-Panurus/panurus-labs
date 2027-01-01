/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend

import (
	"bytes"
	"sync"
	"sync/atomic"

	"github.com/consensys/gnark-crypto/ecc"
	fr_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	cs_bn254 "github.com/consensys/gnark/constraint/bn254"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	hyperplonk "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/bn254"
)

const (
	systemHyperPlonk         = "hyperplonk"
	systemHyperPlonkJohnson  = "hyperplonk-johnson"
	systemHyperPlonkCapacity = "hyperplonk-capacity"
)

// SetHyperPlonkMaskPoolCapacity sets the default offline WHIR mask pool
// capacity for newly created HyperPlonk proving keys (0 disables; default 0).
func SetHyperPlonkMaskPoolCapacity(capacity int) {
	hyperplonk.SetDefaultMaskPoolCapacity(capacity)
}

// SetHyperPlonkParallelVerify toggles optional multi-core Round-0 WHIR query
// verification (default false).
func SetHyperPlonkParallelVerify(enabled bool) {
	hyperplonk.SetParallelVerify(enabled)
}

// SetHyperPlonkBatchVerifySHA256 toggles 2-way hardware SHA-256 batching during
// WHIR Merkle verification (enabled by default on ARM64 with SHA-256).
func SetHyperPlonkBatchVerifySHA256(enabled bool) {
	hyperplonk.SetBatchVerifySHA256(enabled)
}

// SetHyperPlonkGPUMinDomainSize sets the minimum WHIR RS domain size for GPU
// offload (<= 0 disables GPU offload; default 1<<16).
func SetHyperPlonkGPUMinDomainSize(minSize int) {
	hyperplonk.SetGPUMinDomainSize(minSize)
}

// SetHyperPlonkOctopusProofs toggles Octopus batched Merkle multi-proofs
// (versionV9/v11/v12/v13 compact wire format; default true).
func SetHyperPlonkOctopusProofs(enabled bool) {
	hyperplonk.SetOctopusProofs(enabled)
}

// SetHyperPlonkBatchedStatement toggles single-absorb batched WHIR statement
// binding (versionV12/v13 wire format; default true).
func SetHyperPlonkBatchedStatement(enabled bool) {
	hyperplonk.SetBatchedStatement(enabled)
}

// SetHyperPlonkLocalVKProofs toggles versionV13 proofs that omit Round-0 tree 0
// (verifying key) leaves and Octopus co-paths on the wire for deterministic
// pinned arities (default false).
func SetHyperPlonkLocalVKProofs(enabled bool) {
	hyperplonk.SetLocalVKProofs(enabled)
}

// HyperPlonkLocalVKProofs reports whether versionV13 local-VK proof omission is
// enabled.
func HyperPlonkLocalVKProofs() bool {
	return hyperplonk.LocalVKProofs()
}

// AttachLocalTree0 extracts the leaf-interleaved Round-0 codeword from pk and
// attaches it to vk (verified against vk.Root) for HyperPlonk keys. It is a
// no-op for non-HyperPlonk backends.
func AttachLocalTree0(pk *ProvingKey, vk *VerifyingKey) error {
	if pk == nil || vk == nil {
		return nil
	}
	hpk, okPK := pk.key.(*hyperplonk.ProvingKey)
	hvk, okVK := vk.key.(*hyperplonk.VerifyingKey)
	if !okPK || !okVK {
		return nil
	}

	return hyperplonk.AttachLocalTree0(hpk, hvk)
}

// SetPinnedLocalVK marks whether pk belongs to a deterministic pinned hot-arity
// set eligible to emit versionV13 proofs when HyperPlonkLocalVKProofs is true.
// It is a no-op for non-HyperPlonk backends.
func SetPinnedLocalVK(pk *ProvingKey, pinned bool) {
	if pk == nil {
		return
	}
	if hpk, ok := pk.key.(*hyperplonk.ProvingKey); ok {
		hpk.SetPinnedLocalVK(pinned)
	}
}

// HasLocalTree0 reports whether vk holds a precomputed local tree 0 codeword
// for verifying versionV13 proofs.
func HasLocalTree0(vk *VerifyingKey) bool {
	if vk == nil {
		return false
	}
	if hvk, ok := vk.key.(*hyperplonk.VerifyingKey); ok {
		return hvk.HasLocalTree0()
	}

	return false
}

// DrainHyperPlonkProverPools releases slices retained in the global WHIR prover
// pools so verifier-only processes (or benchmarks after fixture setup) do not pin
// multi-gigabyte prover buffers in Go's live heap.
func DrainHyperPlonkProverPools() {
	hyperplonk.DrainProverPools()
}

// DisableMaskPool stops any background WHIR mask-refill goroutine attached to
// pk. Used when a proving key is created transiently during verifier setup and
// immediately discarded. It is a no-op for non-HyperPlonk backends.
func DisableMaskPool(pk *ProvingKey) {
	if pk == nil {
		return
	}
	if hpk, ok := pk.key.(*hyperplonk.ProvingKey); ok {
		hpk.DisableMaskPool()
	}
}

// EnterVerifySlot registers an active verifier in the shared HyperPlonk par
// worker budget. Pair with LeaveVerifySlot.
func EnterVerifySlot() {
	hyperplonk.EnterVerifySlot()
}

// LeaveVerifySlot balances a prior EnterVerifySlot call.
func LeaveVerifySlot() {
	hyperplonk.LeaveVerifySlot()
}

// TryClaimVerifyWorker attempts to claim 1 extra worker slot from the shared
// par budget for adaptive Sig || ZK overlap under the monotonic
// max(1, GOMAXPROCS/4) cutoff. Pair a true return with ReleaseVerifyWorker.
func TryClaimVerifyWorker() bool {
	return hyperplonk.TryClaimVerifyWorker()
}

// ReleaseVerifyWorker returns 1 worker slot previously obtained from
// TryClaimVerifyWorker.
func ReleaseVerifyWorker() {
	hyperplonk.ReleaseVerifyWorker()
}

// SetHyperPlonkDefaultMaxFinalVars configures the default WHIR MaxFinalVars
// used when BackendOptions.WHIRMaxFinalVars == 0 (0 = legacy 3).
func SetHyperPlonkDefaultMaxFinalVars(n int) error {
	return hyperplonk.SetDefaultMaxFinalVars(n)
}

// SetHyperPlonkMaxConcurrentProvers configures the HyperPlonk proveSem
// admission cap (<= 0 restores GOMAXPROCS).
func SetHyperPlonkMaxConcurrentProvers(n int) {
	hyperplonk.SetMaxConcurrentProvers(n)
}

// SetHyperPlonkFastSolver toggles the zero-allocation pooled SparseR1CS
// witness solver (enabled by default).
func SetHyperPlonkFastSolver(enabled bool) {
	hyperplonk.SetFastSolver(enabled)
}

// hyperPlonkBackend implements ProofSystemBackend for HyperPlonk (ePrint
// 2022/1355) with WHIR (ePrint 2024/1586) as the commitment to every
// multilinear polynomial. Like plonkfri it needs no SRS: the setup is
// transparent and deterministic, and proofs are honest-verifier
// zero-knowledge. Only bn254 is supported by the vendored implementation
// (package crypto/internal/hyperplonk/bn254), and the constraint system must
// be a SparseR1CS (scs builder).
//
// Proximity regimes (WHIR checks each round-by-round error term <= 2^-128
// without PoW grinding; the aggregate union bound across all rounds is ~123 bits
// before Fiat-Shamir loss):
//   - "hyperplonk": unique-decoding regime (proven sound in the WHIR paper).
//   - "hyperplonk-johnson": Johnson bound regime for smaller proofs (rests on
//     ePrint 2025/2110 and 2025/2051 preprints).
//   - "hyperplonk-capacity": experimental list-decoding capacity regime for the
//     smallest proofs; rests on the UNPROVEN list-decoding capacity conjecture
//     (BCIKS20 Conj. 8.4 / WHIR §6.2) and should NOT be used in production
//     deployments requiring proven soundness.
type hyperPlonkBackend struct {
	system        string
	regime        hyperplonk.Regime
	logInvRate    int
	maxFinalVars  int
	curve         ecc.ID
	decoders      sync.Pool
	lastProofSize atomic.Int64
}

func newHyperPlonkBackend(curve ecc.ID, logInvRate, maxFinalVars int) (*hyperPlonkBackend, error) {
	return newHyperPlonkBackendWithOpts(systemHyperPlonk, hyperplonk.UniqueDecoding, logInvRate, maxFinalVars, curve)
}

func newHyperPlonkJohnsonBackend(curve ecc.ID, logInvRate, maxFinalVars int) (*hyperPlonkBackend, error) {
	return newHyperPlonkBackendWithOpts(systemHyperPlonkJohnson, hyperplonk.Johnson, logInvRate, maxFinalVars, curve)
}

func newHyperPlonkCapacityBackend(curve ecc.ID, logInvRate, maxFinalVars int) (*hyperPlonkBackend, error) {
	return newHyperPlonkBackendWithOpts(systemHyperPlonkCapacity, hyperplonk.Capacity, logInvRate, maxFinalVars, curve)
}

func newHyperPlonkBackendWithOpts(system string, regime hyperplonk.Regime, logInvRate, maxFinalVars int, curve ecc.ID) (*hyperPlonkBackend, error) {
	if curve != ecc.BN254 {
		return nil, errors.Errorf("backend: proof system %q supports only curve %s, got %s", system, ecc.BN254, curve)
	}
	if logInvRate != 0 && (logInvRate < hyperplonk.MinLogInvRate || logInvRate > hyperplonk.MaxLogInvRate) {
		return nil, errors.Errorf("backend: invalid WHIR logInvRate %d for %q (supported: 0 or %d..%d)",
			logInvRate, system, hyperplonk.MinLogInvRate, hyperplonk.MaxLogInvRate)
	}
	if maxFinalVars < 0 || maxFinalVars > hyperplonk.MaxFinalVars {
		return nil, errors.Errorf("backend: invalid WHIR maxFinalVars %d for %q (supported: 0..%d)",
			maxFinalVars, system, hyperplonk.MaxFinalVars)
	}

	return &hyperPlonkBackend{
		system:       system,
		regime:       regime,
		logInvRate:   logInvRate,
		maxFinalVars: maxFinalVars,
		curve:        curve,
		decoders: sync.Pool{
			New: func() any { return &hyperplonk.ProofDecoder{} },
		},
	}, nil
}

func (b *hyperPlonkBackend) effectiveLogInvRate() int {
	if b.logInvRate == 0 {
		return hyperplonk.DefaultLogInvRate
	}

	return b.logInvRate
}

// sparseR1CS unwraps an optional *nativelookup.ConstraintSystem and returns
// the underlying bn254 SparseR1CS and native lookup spec (nil when unused).
func (b *hyperPlonkBackend) sparseR1CS(cs constraint.ConstraintSystem) (*cs_bn254.SparseR1CS, *nativelookup.Spec, error) {
	rawCS, spec := nativelookup.Unwrap(cs)
	// In gnark, cs_bn254.R1CS and cs_bn254.SparseR1CS are aliases of the same
	// Go type, so the type assertion alone cannot tell them apart: the system
	// kind must be checked too, or an R1CS would be fed to hyperplonk.Setup.
	spr, ok := rawCS.(*cs_bn254.SparseR1CS)
	if !ok || spr.Type != constraint.SystemSparseR1CS {
		return nil, nil, errors.Errorf("hyperplonk backend: constraint system must be a bn254 SparseR1CS (scs builder), got %T", rawCS)
	}

	return spr, spec, nil
}

// Setup implements ProofSystemBackend.Setup for HyperPlonk. It is
// deterministic and needs no trusted setup material.
func (b *hyperPlonkBackend) Setup(cs constraint.ConstraintSystem) ([]byte, []byte, error) {
	spr, spec, err := b.sparseR1CS(cs)
	if err != nil {
		return nil, nil, err
	}

	maxFinalVars := b.maxFinalVars
	if maxFinalVars == 0 {
		maxFinalVars = hyperplonk.DefaultMaxFinalVars()
	}
	pk, vk, err := hyperplonk.SetupWithOptions(spr, spec, hyperplonk.SetupOptions{
		Regime:       b.regime,
		LogInvRate:   b.logInvRate,
		MaxFinalVars: maxFinalVars,
	})
	if err != nil {
		return nil, nil, errors.Wrapf(err, "hyperplonk backend: setup failed")
	}

	pkBytes, err := serializeWriterTo(pk)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "hyperplonk backend: proving key serialization")
	}

	vkBytes, err := serializeWriterTo(vk)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "hyperplonk backend: verifying key serialization")
	}

	return pkBytes, vkBytes, nil
}

// NewProvingKey implements ProofSystemBackend.NewProvingKey for HyperPlonk.
// Decoding recomputes the derived key material and checks it against the
// embedded verifying key, so it is considerably more expensive than for the
// other systems: call it once per key.
func (b *hyperPlonkBackend) NewProvingKey(raw []byte) (*ProvingKey, error) {
	pk := &hyperplonk.ProvingKey{}
	if err := readFromExact(pk, raw); err != nil {
		return nil, errors.Wrapf(err, "hyperplonk backend: proving key deserialization")
	}
	if pk.Vk == nil || pk.Vk.Regime != b.regime {
		if pk.Vk == nil {
			return nil, errors.Errorf("hyperplonk backend: proving key missing verifying key for %q", b.system)
		}

		return nil, errors.Errorf("hyperplonk backend: proving key regime mismatch for %q (got %d, want %d)", b.system, pk.Vk.Regime, b.regime)
	}

	if pk.Vk.EffectiveLogInvRate() != b.effectiveLogInvRate() {
		return nil, errors.Errorf("hyperplonk backend: proving key WHIR logInvRate mismatch for %q (got %d, want %d)",
			b.system, pk.Vk.EffectiveLogInvRate(), b.effectiveLogInvRate())
	}

	return &ProvingKey{system: b.system, curve: b.curve, key: pk}, nil
}

// NewVerifyingKey implements ProofSystemBackend.NewVerifyingKey for HyperPlonk.
func (b *hyperPlonkBackend) NewVerifyingKey(raw []byte) (*VerifyingKey, error) {
	vk := &hyperplonk.VerifyingKey{}
	if err := readFromExact(vk, raw); err != nil {
		return nil, errors.Wrapf(err, "hyperplonk backend: verifying key deserialization")
	}
	if vk.Regime != b.regime {
		return nil, errors.Errorf("hyperplonk backend: verifying key regime mismatch for %q (got %d, want %d)", b.system, vk.Regime, b.regime)
	}

	if vk.EffectiveLogInvRate() != b.effectiveLogInvRate() {
		return nil, errors.Errorf("hyperplonk backend: verifying key WHIR logInvRate mismatch for %q (got %d, want %d)",
			b.system, vk.EffectiveLogInvRate(), b.effectiveLogInvRate())
	}

	return &VerifyingKey{system: b.system, curve: b.curve, key: vk}, nil
}

// Prove implements ProofSystemBackend.Prove for HyperPlonk.
func (b *hyperPlonkBackend) Prove(cs constraint.ConstraintSystem, pk *ProvingKey, w witness.Witness) ([]byte, error) {
	spr, spec, err := b.sparseR1CS(cs)
	if err != nil {
		return nil, err
	}
	key, err := b.provingKey(pk)
	if err != nil {
		return nil, err
	}
	csHasLookups := spec != nil && len(spec.Queries) > 0
	pkHasLookups := key.Vk.LookupTableVars > 0
	if csHasLookups != pkHasLookups {
		return nil, errors.Errorf("hyperplonk backend: constraint system native lookups (%t) does not match proving key (%t)", csHasLookups, pkHasLookups)
	}

	proof, err := hyperplonk.Prove(spr, key, w)
	if err != nil {
		return nil, errors.Wrapf(err, "hyperplonk backend: prove failed")
	}
	defer proof.Release()

	hint := max(int(b.lastProofSize.Load()), 512*1024)
	var buf bytes.Buffer
	buf.Grow(hint + hint/16)
	if _, err := proof.WriteTo(&buf); err != nil {
		return nil, errors.Wrapf(err, "hyperplonk backend: proof serialization")
	}
	raw := buf.Bytes()
	b.lastProofSize.Store(int64(len(raw)))
	if cap(raw) > len(raw)+len(raw)/2 {
		out := make([]byte, len(raw))
		copy(out, raw)

		return out, nil
	}

	return raw, nil
}

// maxPooledDecoderBytes caps the retained arena capacity of a ProofDecoder
// returned to b.decoders so a single oversized proof does not bloat the pool.
const maxPooledDecoderBytes = 4 << 20

// Verify implements ProofSystemBackend.Verify for HyperPlonk.
func (b *hyperPlonkBackend) Verify(vk *VerifyingKey, proofBytes []byte, publicWitness witness.Witness) error {
	key, err := b.verifyingKey(vk)
	if err != nil {
		return err
	}

	if publicWitness == nil {
		return errors.New("hyperplonk backend: public witness is nil")
	}
	public, ok := publicWitness.Vector().(fr_bn254.Vector)
	if !ok {
		return errors.Wrapf(witness.ErrInvalidWitness, "hyperplonk backend: public witness is not a bn254 vector, got %T", publicWitness.Vector())
	}

	dec, _ := b.decoders.Get().(*hyperplonk.ProofDecoder)
	if dec == nil {
		dec = &hyperplonk.ProofDecoder{}
	}
	defer func() {
		dec.Reset()
		if dec.ApproxCapBytes() <= maxPooledDecoderBytes {
			b.decoders.Put(dec)
		}
	}()

	proof, n, err := dec.DecodeForVerify(proofBytes)
	if err != nil {
		return errors.Wrapf(err, "hyperplonk backend: proof deserialization")
	}
	if n != int64(len(proofBytes)) {
		return errors.Wrapf(ErrTrailingBytes, "hyperplonk backend: proof deserialization: %d unread bytes", int64(len(proofBytes))-n)
	}

	return hyperplonk.Verify(proof, key, public)
}

// provingKey validates that pk was produced for HyperPlonk and this backend's
// curve, and returns the underlying key.
func (b *hyperPlonkBackend) provingKey(pk *ProvingKey) (*hyperplonk.ProvingKey, error) {
	if pk == nil {
		return nil, errors.New("hyperplonk backend: proving key is nil")
	}
	if pk.system != b.system {
		return nil, errors.Errorf("hyperplonk backend: proving key is for proof system %q, not %q", pk.system, b.system)
	}
	if pk.curve != b.curve {
		return nil, errors.Errorf("hyperplonk backend: proving key is for curve %s, backend is for curve %s", pk.curve, b.curve)
	}
	key, ok := pk.key.(*hyperplonk.ProvingKey)
	if !ok {
		return nil, errors.Errorf("hyperplonk backend: proving key holds unexpected type %T", pk.key)
	}
	if key.Vk == nil {
		return nil, errors.New("hyperplonk backend: proving key has nil verifying key")
	}
	if key.Vk.Regime != b.regime {
		return nil, errors.Errorf("hyperplonk backend: proving key regime %d does not match backend %q (regime %d)", key.Vk.Regime, b.system, b.regime)
	}
	if key.Vk.EffectiveLogInvRate() != b.effectiveLogInvRate() {
		return nil, errors.Errorf("hyperplonk backend: proving key WHIR logInvRate %d does not match backend logInvRate %d", key.Vk.EffectiveLogInvRate(), b.effectiveLogInvRate())
	}

	return key, nil
}

// verifyingKey is the VerifyingKey counterpart of provingKey.
func (b *hyperPlonkBackend) verifyingKey(vk *VerifyingKey) (*hyperplonk.VerifyingKey, error) {
	if vk == nil {
		return nil, errors.New("hyperplonk backend: verifying key is nil")
	}
	if vk.system != b.system {
		return nil, errors.Errorf("hyperplonk backend: verifying key is for proof system %q, not %q", vk.system, b.system)
	}
	if vk.curve != b.curve {
		return nil, errors.Errorf("hyperplonk backend: verifying key is for curve %s, backend is for curve %s", vk.curve, b.curve)
	}
	key, ok := vk.key.(*hyperplonk.VerifyingKey)
	if !ok {
		return nil, errors.Errorf("hyperplonk backend: verifying key holds unexpected type %T", vk.key)
	}
	if key.Regime != b.regime {
		return nil, errors.Errorf("hyperplonk backend: verifying key regime %d does not match backend %q (regime %d)", key.Regime, b.system, b.regime)
	}
	if key.EffectiveLogInvRate() != b.effectiveLogInvRate() {
		return nil, errors.Errorf("hyperplonk backend: verifying key WHIR logInvRate %d does not match backend logInvRate %d", key.EffectiveLogInvRate(), b.effectiveLogInvRate())
	}

	return key, nil
}
