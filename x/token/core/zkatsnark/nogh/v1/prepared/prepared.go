/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package prepared holds the augmented ("installed") form of the zkatsnark
// public parameters: the proof-system backend, the deserialized universal
// PLONK SRS (when ProofSystem == "plonk"), on-demand caches for variable-arity
// ActionCircuit constraint systems and keys, and optional migration circuit
// keys.
package prepared

import (
	"sync"
	"sync/atomic"

	"github.com/consensys/gnark/constraint"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	biniusaction "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/binius64"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/setup"
)

// Params is the role-independent part of the prepared public parameters:
// the raw public parameters, the proof-system backend selected by
// pp.ProofSystem/pp.Curve, and the deserialized universal PLONK SRS (when
// ProofSystem == "plonk"). The compiled migration constraint system is only
// present after WithMigration.
type Params struct {
	pp          *pp.PublicParams
	backend     backend.ProofSystemBackend
	plonkSRS    *backend.UniversalSRS // non-nil iff pp.ProofSystem == "plonk"
	migrationCS constraint.ConstraintSystem
	biniusCache *biniusaction.ArityCache // non-nil iff pp.ProofSystem == "binius64"
}

// PP returns the underlying public parameters.
func (b *Params) PP() *pp.PublicParams { return b.pp }

// Backend returns the proof-system backend selected for these parameters.
//
//nolint:ireturn // returns the ProofSystemBackend interface, same as backend.NewProofSystemBackend
func (b *Params) Backend() backend.ProofSystemBackend { return b.backend }

// PlonkSRS returns the deserialized universal KZG SRS, or nil if the proof
// system is not "plonk".
func (b *Params) PlonkSRS() *backend.UniversalSRS { return b.plonkSRS }

// MigrationCS returns the compiled migration circuit constraint system, or
// nil if WithMigration has not been called.
func (b *Params) MigrationCS() constraint.ConstraintSystem { return b.migrationCS }

// NewParams creates the proof-system backend and (for PLONK) deserializes the
// universal KZG SRS. Call once per set of public parameters.
func NewParams(p *pp.PublicParams) (*Params, error) {
	if p == nil {
		return nil, errors.New("prepared: public parameters must not be nil")
	}
	if p.ProofSystem == setup.ProofSystemBinius64 {
		if err := p.Validate(); err != nil {
			return nil, errors.Wrapf(err, "prepared: invalid binius64 public parameters")
		}

		return &Params{
			pp:          p,
			biniusCache: biniusaction.NewArityCache(defaultMaxActionVerifierCacheEntries),
		}, nil
	}
	b, err := backend.NewProofSystemBackendWithOptions(p.ProofSystem, p.Curve, backend.BackendOptions{
		WHIRLogInvRate: p.WHIRLogInvRate,
	})
	if err != nil {
		return nil, errors.Wrapf(err, "prepared: creating proof system backend")
	}

	var plonkSRS *backend.UniversalSRS
	if p.ProofSystem == setup.ProofSystemPlonk {
		if len(p.PlonkSRS) == 0 {
			return nil, errors.Wrapf(setup.ErrMissingKey, "prepared: missing universal PLONK SRS")
		}
		plonkSRS, err = backend.NewUniversalSRS(p.Curve, p.PlonkSRS)
		if err != nil {
			return nil, errors.Wrapf(err, "prepared: loading universal PLONK SRS")
		}
	}

	return &Params{
		pp:       p,
		backend:  b,
		plonkSRS: plonkSRS,
	}, nil
}

const defaultMaxActionVerifierCacheEntries = 64

// IsPinnedLocalVKArity reports whether (snarkIn, migIn, out) belongs to the
// deterministic pinned hot-arity set eligible for versionV13 local-VK proofs.
// Pinned entries retain the precomputed tree-0 RS codeword and are never
// evicted from the verifier arity cache, preventing eviction CPU-DoS and
// validator consensus splits.
func IsPinnedLocalVKArity(snarkIn, migIn, out int) bool {
	if migIn != 0 {
		return false
	}
	switch {
	case snarkIn == 1 && (out == 1 || out == 2):
		return true
	case snarkIn == 2 && (out == 1 || out == 2 || out == 3):
		return true
	case snarkIn == 0 && (out == 1 || out == 2):
		return true
	case snarkIn == 3 && out == 2:
		return true
	default:
		return false
	}
}

type actionArityKey struct {
	snarkIn int
	migIn   int
	out     int
}

type actionVerifierEntry struct {
	once  sync.Once
	ready atomic.Bool
	vk    *backend.VerifyingKey
	err   error
}

type actionVerifierCache struct {
	mu             sync.RWMutex
	maxNonPinned   int
	entries        map[actionArityKey]*actionVerifierEntry
	nonPinnedOrder []actionArityKey
}

func newActionVerifierCache() *actionVerifierCache {
	return &actionVerifierCache{
		maxNonPinned: defaultMaxActionVerifierCacheEntries,
		entries:      make(map[actionArityKey]*actionVerifierEntry),
	}
}

type actionProverEntry struct {
	once sync.Once
	cs   constraint.ConstraintSystem
	pk   *backend.ProvingKey
	err  error
}

type actionProverCache struct {
	mu      sync.RWMutex
	entries map[actionArityKey]*actionProverEntry
}

func newActionProverCache() *actionProverCache {
	return &actionProverCache{entries: make(map[actionArityKey]*actionProverEntry)}
}

// Verifier is the prepared public parameters for a verifying role.
type Verifier struct {
	*Params
	vkMigration *backend.VerifyingKey
	actionCache *actionVerifierCache
}

// BiniusBundle returns (building and caching on demand) the pure-Go Binius64+1
// ActionCircuit bundle for (snarkIn, out).
func (b *Params) BiniusBundle(snarkIn, out int) (*biniusaction.Bundle, error) {
	if b == nil || b.biniusCache == nil {
		return nil, errors.New("prepared: binius64 cache not initialized")
	}
	logInvRate := b.pp.WHIRLogInvRate
	if logInvRate == 0 {
		logInvRate = biniusaction.DefaultLogInvRate
	}

	return b.biniusCache.GetOrBuild(biniusaction.ArityKey{
		SnarkIn:      snarkIn,
		Out:          out,
		MaxBits:      b.pp.MaxBits,
		LogInvRate:   logInvRate,
		SecurityBits: biniusaction.DefaultSecurityBits,
	})
}

// HasActionVerifyingKey reports whether the verifying key for
// ActionCircuit(snarkIn, migIn, out) is already compiled and cached.
func (v *Verifier) HasActionVerifyingKey(snarkIn, migIn, out int) bool {
	if v.pp != nil && v.pp.ProofSystem == setup.ProofSystemBinius64 {
		if migIn != 0 || v.biniusCache == nil {
			return false
		}
		logInvRate := v.pp.WHIRLogInvRate
		if logInvRate == 0 {
			logInvRate = biniusaction.DefaultLogInvRate
		}

		return v.biniusCache.Has(biniusaction.ArityKey{
			SnarkIn:      snarkIn,
			Out:          out,
			MaxBits:      v.pp.MaxBits,
			LogInvRate:   logInvRate,
			SecurityBits: biniusaction.DefaultSecurityBits,
		})
	}
	key := actionArityKey{snarkIn: snarkIn, migIn: migIn, out: out}
	v.actionCache.mu.RLock()
	entry, ok := v.actionCache.entries[key]
	v.actionCache.mu.RUnlock()

	return ok && entry.ready.Load() && entry.vk != nil
}

// ActionVerifyingKey returns the verifying key for
// ActionCircuit(snarkIn, migIn, out). The circuit is compiled and indexed on
// demand and cached per arity tuple. Pinned hot arities retain their
// precomputed tree-0 codeword (for versionV13) and are never evicted; non-pinned
// arities are bounded by an admission cap to prevent multi-arity OOM DoS.
func (v *Verifier) ActionVerifyingKey(snarkIn, migIn, out int) (*backend.VerifyingKey, error) {
	key := actionArityKey{snarkIn: snarkIn, migIn: migIn, out: out}
	pinned := IsPinnedLocalVKArity(snarkIn, migIn, out)
	v.actionCache.mu.RLock()
	entry, ok := v.actionCache.entries[key]
	v.actionCache.mu.RUnlock()
	if !ok {
		v.actionCache.mu.Lock()
		entry, ok = v.actionCache.entries[key]
		if !ok {
			if !pinned && v.actionCache.maxNonPinned > 0 && len(v.actionCache.nonPinnedOrder) >= v.actionCache.maxNonPinned {
				evict := v.actionCache.nonPinnedOrder[0]
				copy(v.actionCache.nonPinnedOrder, v.actionCache.nonPinnedOrder[1:])
				v.actionCache.nonPinnedOrder = v.actionCache.nonPinnedOrder[:len(v.actionCache.nonPinnedOrder)-1]
				delete(v.actionCache.entries, evict)
			}
			entry = &actionVerifierEntry{}
			v.actionCache.entries[key] = entry
			if !pinned {
				v.actionCache.nonPinnedOrder = append(v.actionCache.nonPinnedOrder, key)
			}
		}
		v.actionCache.mu.Unlock()
	}

	entry.once.Do(func() {
		defer func() {
			if entry.err != nil {
				v.actionCache.mu.Lock()
				if cur, ok := v.actionCache.entries[key]; ok && cur == entry {
					delete(v.actionCache.entries, key)
					if !pinned {
						for i, k := range v.actionCache.nonPinnedOrder {
							if k == key {
								copy(v.actionCache.nonPinnedOrder[i:], v.actionCache.nonPinnedOrder[i+1:])
								v.actionCache.nonPinnedOrder = v.actionCache.nonPinnedOrder[:len(v.actionCache.nonPinnedOrder)-1]

								break
							}
						}
					}
				}
				v.actionCache.mu.Unlock()
			}
		}()

		cs, err := setup.CompileActionCircuit(v.pp, snarkIn, migIn, out)
		if err != nil {
			entry.err = errors.Wrapf(err, "prepared: compiling variable-arity action circuit (%d, %d, %d)", snarkIn, migIn, out)

			return
		}
		pk, vk, err := backend.SetupWithSRS(v.backend, cs, v.plonkSRS)
		if err != nil {
			entry.err = errors.Wrapf(err, "prepared: deriving action verifying key (%d, %d, %d)", snarkIn, migIn, out)

			return
		}
		defer backend.DisableMaskPool(pk)
		if pinned {
			if err := backend.AttachLocalTree0(pk, vk); err != nil {
				entry.err = errors.Wrapf(err, "prepared: attaching local tree0 (%d, %d, %d)", snarkIn, migIn, out)

				return
			}
		}
		entry.vk = vk
		entry.ready.Store(true)
	})

	return entry.vk, entry.err
}

// VKMigration returns the deserialized migration verifying key, or nil if
// this deployment has no migration verifying key configured.
func (v *Verifier) VKMigration() *backend.VerifyingKey { return v.vkMigration }

// NewVerifier prepares p for a verifying role.
func NewVerifier(p *pp.PublicParams) (*Verifier, error) {
	base, err := NewParams(p)
	if err != nil {
		return nil, err
	}

	return NewVerifierFrom(base)
}

// NewVerifierFrom builds a Verifier over an already-prepared Params.
func NewVerifierFrom(base *Params) (*Verifier, error) {
	if base == nil || base.pp == nil || (base.backend == nil && base.biniusCache == nil) {
		return nil, errors.New("prepared: base params must not be nil")
	}

	v := &Verifier{
		Params:      base,
		actionCache: newActionVerifierCache(),
	}

	if base.backend != nil {
		vkMigration, err := loadVerifyingKey(base, setup.CircuitMigration)
		switch {
		case errors.Is(err, setup.ErrMissingKey):
			// No migration verifying key configured.
		case err != nil:
			return nil, errors.Wrapf(err, "prepared: loading migration verifying key")
		default:
			v.vkMigration = vkMigration
		}
	}

	return v, nil
}

// WithMigration returns a copy of v additionally holding the compiled
// migration circuit and the migration verifying key.
func (v *Verifier) WithMigration() (*Verifier, error) {
	if v.vkMigration == nil {
		return nil, errors.Wrapf(setup.ErrMissingKey, "prepared: no migration verifying key configured")
	}

	migrationCS, err := compileMigration(v.pp)
	if err != nil {
		return nil, errors.Wrapf(err, "prepared: compiling migration circuit")
	}

	base := *v.Params
	base.migrationCS = migrationCS
	next := *v
	next.Params = &base

	return &next, nil
}

// Prover is the prepared public parameters for a proving role.
type Prover struct {
	*Params
	pkMigration *backend.ProvingKey
	actionCache *actionProverCache
}

// ActionCircuitAndKey returns the compiled constraint system and proving key
// for ActionCircuit(snarkIn, migIn, out). The circuit is compiled and indexed
// on demand and cached per arity tuple.
func (p *Prover) ActionCircuitAndKey(snarkIn, migIn, out int) (constraint.ConstraintSystem, *backend.ProvingKey, error) {
	key := actionArityKey{snarkIn: snarkIn, migIn: migIn, out: out}
	p.actionCache.mu.Lock()
	entry, ok := p.actionCache.entries[key]
	if !ok {
		entry = &actionProverEntry{}
		p.actionCache.entries[key] = entry
	}
	p.actionCache.mu.Unlock()

	entry.once.Do(func() {
		cs, err := setup.CompileActionCircuit(p.pp, snarkIn, migIn, out)
		if err != nil {
			entry.err = errors.Wrapf(err, "prepared: compiling variable-arity action circuit (%d, %d, %d)", snarkIn, migIn, out)

			return
		}
		pk, _, err := backend.SetupWithSRS(p.backend, cs, p.plonkSRS)
		if err != nil {
			entry.err = errors.Wrapf(err, "prepared: deriving action proving key (%d, %d, %d)", snarkIn, migIn, out)

			return
		}
		if IsPinnedLocalVKArity(snarkIn, migIn, out) {
			backend.SetPinnedLocalVK(pk, true)
		}
		entry.cs = cs
		entry.pk = pk
	})

	return entry.cs, entry.pk, entry.err
}

// PKMigration returns the deserialized migration proving key, or nil if
// WithMigration has not been called.
func (p *Prover) PKMigration() *backend.ProvingKey { return p.pkMigration }

// NewProver prepares p for a proving role.
func NewProver(p *pp.PublicParams) (*Prover, error) {
	base, err := NewParams(p)
	if err != nil {
		return nil, err
	}

	return NewProverFrom(base)
}

// NewProverFrom builds a Prover over an already-prepared Params.
func NewProverFrom(base *Params) (*Prover, error) {
	if base == nil || base.pp == nil || (base.backend == nil && base.biniusCache == nil) {
		return nil, errors.New("prepared: base params must not be nil")
	}

	return &Prover{
		Params:      base,
		actionCache: newActionProverCache(),
	}, nil
}

// WithMigration returns a copy of p additionally holding the compiled
// migration circuit and the deserialized migration proving key.
func (p *Prover) WithMigration() (*Prover, error) {
	pkMigration := p.pkMigration
	if pkMigration == nil {
		var err error
		pkMigration, err = loadProvingKey(p.Params, setup.CircuitMigration)
		if err != nil {
			return nil, errors.Wrapf(err, "prepared: loading migration proving key")
		}
	}

	migrationCS := p.migrationCS
	if migrationCS == nil {
		var err error
		migrationCS, err = compileMigration(p.pp)
		if err != nil {
			return nil, errors.Wrapf(err, "prepared: compiling migration circuit")
		}
	}

	base := *p.Params
	base.migrationCS = migrationCS
	next := *p
	next.Params = &base
	next.pkMigration = pkMigration

	return &next, nil
}

// ── Helpers ────────────────────────────────────────────────────────────────────

func compileMigration(p *pp.PublicParams) (constraint.ConstraintSystem, error) {
	gens, err := setup.MigrationGenerators(p)
	if err != nil {
		return nil, err
	}

	return setup.CompileMigrationCircuit(p, gens)
}

func loadVerifyingKey(base *Params, name setup.CircuitName) (*backend.VerifyingKey, error) {
	if base.backend == nil {
		return nil, errors.New("prepared: backend is nil")
	}
	raw, err := setup.LoadVerifyingKeyBytes(base.pp, name)
	if err != nil {
		return nil, err
	}

	return base.backend.NewVerifyingKey(raw)
}

func loadProvingKey(base *Params, name setup.CircuitName) (*backend.ProvingKey, error) {
	if base.backend == nil {
		return nil, errors.New("prepared: backend is nil")
	}
	raw, err := setup.LoadProvingKeyBytes(base.pp, name)
	if err != nil {
		return nil, err
	}

	return base.backend.NewProvingKey(raw)
}
