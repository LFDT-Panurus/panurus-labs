/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package hyperplonk is a transparent proof system for gnark's SparseR1CS on
// bn254: the HyperPlonk polynomial IOP (ePrint 2022/1355) with WHIR
// (ePrint 2024/1586) as the commitment to every multilinear polynomial,
// made non-interactive with Merkle trees and Fiat–Shamir.
//
// Status: research code, not formally audited; supports plain gates, BSB22
// commitments, sub-domain LogUp-GKR native lookups, and M2+M3 paired-row
// packing. Built to be honest-verifier zero-knowledge; the custom HVZK
// construction and argument are unreviewed (see docs/drivers/zkatsnark.md).
//
// Composition (WHIR Construction 7.4, Thm 7.5). Four polynomials in
// m = μ+2 variables are committed (2^μ = number of rows):
//
//	Q  the selectors q_L, q_R, q_M, q_O stacked: Q(X, ⟨j⟩) = q_j(X)   (setup)
//	C  the constant selector: C(X, 0, 0) = q_C(X)                    (setup)
//	S  the permutation polynomial: S(X, Y) = s_σ(Y, X)               (setup)
//	W  the wire polynomial: W(X, ⟨j⟩) is column j of w               (prover)
//
// The column is selected by the last two variables. In the Reed–Solomon
// encoding the last variables carry the highest powers, so column 3 of W is
// the top quarter of the coefficients of its codeword polynomial; that is
// where the blinding has to be (see blinding below).
//
// W is the only polynomial the prover commits to, and it is committed at its
// natural size: every extra variable would double the prover's encoding
// work. The wiring identity is proven by a layered sumcheck over product
// trees that are never committed. After the commitment the verifier draws an
// out-of-domain point and the prover answers with the value there. The PIOP
// then leaves a list of evaluation claims at a set of points; the prover
// sends the value of every polynomial at every point, and one batched WHIR
// proof covers all of them.
//
// Stacking (docs/hyperplonk/THEORY.md, S14): a selector is defined as the
// restriction of the committed polynomial to a column, q_j(X) := Q(X, ⟨j⟩), so
// a claim about q_j is a claim about Q at a point with a boolean suffix. The
// gate point of the wires (r, ⟨j⟩) is the same point as that of selector j.
//
// # Provenance
//
// This package and its sibling packages under ../internal are a copy of the
// HyperPlonk + WHIR backend of a gnark fork, so that zkatsnark can depend on
// upstream github.com/consensys/gnark instead of a fork:
//
//   - copied from: github.com/dewindtk/gnark-fork, branch
//     hyperplonk-whir-zk2, commit 27918738d9d2 (gnark v0.16.3 + HyperPlonk);
//   - backend/hyperplonk/bn254 -> this package;
//   - backend/hyperplonk/internal/* -> ../internal/*.
//
// Paths of the form docs/hyperplonk/... in the comments of these packages
// refer to that fork, where the theory, the decisions and the
// zero-knowledge argument are recorded.
//
// Differences from the source:
//
//   - the curve dispatcher backend/hyperplonk/hyperplonk.go and its test are
//     omitted: only bn254 exists, and crypto/backend calls this package
//     directly;
//   - compare_test.go (a benchmark against backend/plonk and the fork's
//     backend/plonkfri) and internal/zkexp (test-only experiments for the
//     zero-knowledge design) are omitted;
//   - the circuit-suite tests run a local suite (../internal/testcircuits)
//     instead of gnark's internal/backend/circuits, which is not importable
//     from here;
//   - errors are built with the fabric-smart-client errors package, as
//     required by the Panurus coding conventions; sentinel errors are
//     unchanged and still match with errors.Is;
//   - lint fixes, none of which changes the transcript or the proofs: a dead
//     store in whir.OpenBatchWithMask and the unused whir.addEq are removed;
//     the writer range-checks lengths before encoding them in 32 bits;
//     fft.BitReverse is replaced by utils.BitReverse; bounded integer
//     conversions are annotated; test helpers, error checks and style;
//   - verifier speed-ups, also made in the fork, that change neither the
//     transcript nor the proofs: cbip.VerifyRounds updates the running claim
//     in place, the verifier combines affine maps with cbip.Combination
//     instead of allocating per term, and whir caches the subgroup
//     generators and their inverses so foldLeaf needs no field inversion.
//
// # Security status
//
// This is research code that has NOT been externally reviewed. Part of the
// zero-knowledge argument is our own and unreviewed
// (docs/hyperplonk/ZK-SECURITY.md in the fork). Treat the proof system as
// experimental.
package hyperplonk

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	fcs "github.com/consensys/gnark/frontend/cs"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

// Fixed and default parameters (docs/hyperplonk/PLAN.md, D1, D7).
const (
	// DefaultLogInvRate is the default WHIR log2(1/ρ) = 3 (ρ = 1/8).
	DefaultLogInvRate = 3
	// MinLogInvRate is the minimum supported WHIR log2(1/ρ) = 1 (ρ = 1/2).
	MinLogInvRate = 1
	// MaxLogInvRate is the maximum supported WHIR log2(1/ρ) = 3 (ρ = 1/8).
	MaxLogInvRate = 3

	folding      = 4   // k
	securityBits = 128 // every round-by-round error ≤ 2^−128
)

// DrainProverPools releases slices retained in the global WHIR, PIOP, and SCS
// solver prover pools so verifier-only processes do not pin multi-gigabyte
// prover buffers in Go's live heap.
func DrainProverPools() {
	whir.DrainProverPools()
	piop.DrainProverPools()
	drainSCSScratch()
}

// Regime selects the proximity regime of WHIR (decision D2).
type Regime = whir.Regime

const (
	// UniqueDecoding rests on results proven in the WHIR paper. Default.
	UniqueDecoding = whir.UniqueDecoding
	// Johnson gives smaller proofs and rests in addition on ePrint 2025/2110
	// and 2025/2051 (preprints, proofs not checked by us).
	Johnson = whir.Johnson
	// Capacity gives the smallest proofs and fastest verification by assuming
	// conjectured list-decoding capacity (BCIKS20 Conj. 8.4 / WHIR §6.2).
	Capacity = whir.Capacity
)

// The committed polynomials, in commitment order.
const (
	polyQ = iota
	polyC
	polyS
	polyW
	nbPolys
)

// ErrCommitmentsUnsupported is returned by Setup for circuits using api.Commit.
var ErrCommitmentsUnsupported = piop.ErrCommitmentsUnsupported

// ErrLookupsAndCommitmentsUnsupported is returned by SetupWithLookups when a
// circuit combines BSB22 commitments with native LogUp-GKR lookups.
var ErrLookupsAndCommitmentsUnsupported = piop.ErrLookupsAndCommitmentsUnsupported

var (
	// ErrInvalidProof is returned when a proof fails structural or cryptographic verification.
	ErrInvalidProof = errors.New("hyperplonk: malformed proof")
	// ErrTooLarge is returned when a circuit exceeds the maximum supported domain size.
	ErrTooLarge = errors.New("hyperplonk: circuit too large")
	// ErrEvaluation is returned when an opened polynomial evaluation disagrees with the PIOP claim.
	ErrEvaluation = errors.New("hyperplonk: a value used by the PIOP differs from the opened value")
	// ErrConstraint is returned when the committed CBIP pad fails the verifier's linear constraints.
	ErrConstraint = errors.New("hyperplonk: the committed pad does not satisfy the verifier's constraints")
	// ErrInvalidLogInvRate is returned when a WHIR logInvRate is outside [MinLogInvRate, MaxLogInvRate].
	ErrInvalidLogInvRate = errors.New("hyperplonk: invalid WHIR logInvRate")
	// ErrInvalidMaxFinalVars is returned when a WHIR maxFinalVars is outside [0, MaxFinalVars].
	ErrInvalidMaxFinalVars = errors.New("hyperplonk: invalid WHIR maxFinalVars")
)

// MaxFinalVars is the maximum supported WHIR early-stopping threshold m_M.
const MaxFinalVars = whir.MaxFinalVars

// SetupOptions configures SetupWithOptions.
type SetupOptions struct {
	Regime           Regime
	LogInvRate       int // 0 selects DefaultLogInvRate (3); supported values are 1, 2, 3
	MaxFinalVars     int // 0 = legacy folding-1 (3); supported values are 0..whir.MaxFinalVars
	MaskPoolCapacity int // 0 uses DefaultMaskPoolCapacity() (default 0 = disabled); < 0 explicitly disables
}

// VerifyingKey is what the verifier needs: sizes, the commitment to the
// preprocessed polynomials, and a digest binding all of it.
type VerifyingKey struct {
	NumVars                     int // μ: the circuit has 2^μ rows
	NbPublic                    int
	Regime                      Regime
	LogInvRate                  int               // log₂(1/ρ₀); 0 means DefaultLogInvRate (3)
	MaxFinalVars                int               // early-stopping threshold m_M; 0 means legacy folding-1 (3)
	Circuit                     [sha256.Size]byte // hash of the preprocessed tables
	Root                        whir.Digest       // commitment to Q, C, S (and packed Qcp when present; C packs LuQ/LuT when LookupTableVars > 0)
	CommitmentConstraintIndexes []int             // BSB22 commitment constraint indexes (nil when none)
	LookupTableVars             int               // k_T: native lookup table has 2^k_T entries (0 when disabled)
	LookupQueryVars             int               // k_Q: native lookup query sub-domain has 2^k_Q rows (0 defaults to NumVars)
	PairedGate                  bool              // true when M2 (x ⊕ 1) + M3 (d = col3) paired-row gate with Q2 is active
	Digest                      [sha256.Size]byte // binds all fields above; derived, not serialized
	localTree0                  *whir.LocalTree0  // optional verifier-side precomputed tree 0 codeword (versionV13); derived, not serialized
}

// HasLocalTree0 reports whether vk holds a precomputed local tree 0 codeword
// for verifying versionV13 proofs.
func (vk *VerifyingKey) HasLocalTree0() bool {
	return vk != nil && vk.localTree0 != nil
}

// AttachLocalTree0 extracts the leaf-interleaved Round-0 codeword from pk and
// attaches it to vk after verifying its Merkle root matches vk.Root. Must be
// called during setup before vk is shared for concurrent Verify calls.
func AttachLocalTree0(pk *ProvingKey, vk *VerifyingKey) error {
	if pk == nil || pk.committed == nil || vk == nil {
		return errors.New("hyperplonk: cannot attach local tree0 with nil key or commitment")
	}
	if pk.committed.Root != vk.Root {
		return errors.New("hyperplonk: proving key commitment root does not match verifying key root")
	}
	params, err := vk.params()
	if err != nil {
		return err
	}
	if len(params.Rounds) == 0 {
		return errors.New("hyperplonk: invalid WHIR parameters (no rounds)")
	}
	lt, err := whir.NewLocalTree0(pk.committed, params.Rounds[0].Fold)
	if err != nil {
		return err
	}
	if lt.Root != vk.Root {
		return errors.New("hyperplonk: local tree0 root mismatch")
	}
	vk.localTree0 = lt

	return nil
}

// EffectiveLogInvRate returns the WHIR log₂(1/ρ₀) for this verifying key,
// mapping the zero value to DefaultLogInvRate (3).
func (vk *VerifyingKey) EffectiveLogInvRate() int {
	if vk.LogInvRate == 0 {
		return DefaultLogInvRate
	}

	return vk.LogInvRate
}

// maxCachedRoots caps the number of distinct VerifyingKey roots whose verified
// Merkle nodes are cached across Verify calls, bounding total memory even if
// callers (such as fuzzers) pass arbitrary synthetic keys. Oldest entries are
// evicted FIFO so synthetic keys cannot permanently exhaust the cache.
const maxCachedRoots = 16

type rootCacheKey struct {
	root   whir.Digest
	leaves int
}

var rootCacheStore = struct {
	mu      sync.RWMutex
	entries map[rootCacheKey]*whir.RootCache
	order   []rootCacheKey
}{
	entries: make(map[rootCacheKey]*whir.RootCache, maxCachedRoots),
}

func (vk *VerifyingKey) getRootCache(params whir.Params) *whir.RootCache {
	key := rootCacheKey{root: vk.Root, leaves: params.Rounds[0].Leaves()}
	rootCacheStore.mu.RLock()
	rc := rootCacheStore.entries[key]
	rootCacheStore.mu.RUnlock()
	if rc != nil {
		return rc
	}

	rootCacheStore.mu.Lock()
	defer rootCacheStore.mu.Unlock()
	if rc = rootCacheStore.entries[key]; rc != nil {
		return rc
	}
	if len(rootCacheStore.order) >= maxCachedRoots {
		oldest := rootCacheStore.order[0]
		copy(rootCacheStore.order, rootCacheStore.order[1:])
		rootCacheStore.order = rootCacheStore.order[:len(rootCacheStore.order)-1]
		delete(rootCacheStore.entries, oldest)
	}
	rc = whir.NewRootCache(key.root, key.leaves)
	rootCacheStore.entries[key] = rc
	rootCacheStore.order = append(rootCacheStore.order, key)

	return rc
}

// NbPublicWitness returns the number of public inputs the verifier expects.
func (vk *VerifyingKey) NbPublicWitness() int { return vk.NbPublic }

// VerifyingKey returns the verifying key that belongs to the proving key.
func (pk *ProvingKey) VerifyingKey() any { return pk.Vk }

type prunedSolverCache struct {
	once   sync.Once
	spr    *cs.SparseR1CS
	levels [][]uint32
}

// ProvingKey holds the preprocessed polynomials and their commitment.
type ProvingKey struct {
	Vk            *VerifyingKey
	index         *piop.Index
	committed     *whir.Committed
	maskPool      *maskPool
	pinnedLocalVK bool
	prunedSolver  *prunedSolverCache
}

func (pk *ProvingKey) getPrunedSolverLevels(spr *cs.SparseR1CS) [][]uint32 {
	if pk == nil || pk.index == nil || !pk.index.PairedGate || pk.prunedSolver == nil {
		return nil
	}
	c := pk.prunedSolver
	c.once.Do(func() {
		c.spr = spr
		c.levels = buildPrunedSolverLevels(spr, pk.index)
	})
	if c.spr != spr {
		return nil
	}

	return c.levels
}

// SetPinnedLocalVK marks whether this proving key belongs to a deterministic
// pinned hot-arity set eligible to emit versionV13 proofs when LocalVKProofs
// is enabled. Must be called during setup before pk is shared for concurrent
// Prove calls.
func (pk *ProvingKey) SetPinnedLocalVK(pinned bool) {
	if pk != nil {
		pk.pinnedLocalVK = pinned
	}
}

// Proof is the PIOP transcript, the value of every committed polynomial at
// every evaluation point, and one batched opening proof.
type Proof struct {
	PIOP    *piop.Proof
	Values  [][]fr.Element // [polynomial][point]
	Opening *whir.Proof
}

// Release returns pooled backing buffers owned by the proof. Call only after
// the proof will no longer be read (for example after serializing it).
func (p *Proof) Release() {
	if p != nil && p.Opening != nil {
		p.Opening.Release()
	}
}

// cachedParams caches WHIR parameters for valid (regime, logInvRate,
// maxFinalVars, numVars) tuples so Verify does not recompute NewParams/Check
// on every call.
var cachedParams = func() [3][MaxLogInvRate + 1][whir.MaxFinalVars + 1][MaxLogSize + 3]struct {
	p  whir.Params
	ok bool
} {
	var table [3][MaxLogInvRate + 1][whir.MaxFinalVars + 1][MaxLogSize + 3]struct {
		p  whir.Params
		ok bool
	}
	for reg := range 3 {
		for rate := MinLogInvRate; rate <= MaxLogInvRate; rate++ {
			for mfv := 0; mfv <= whir.MaxFinalVars; mfv++ {
				for m := range len(table[reg][rate][mfv]) {
					if p, err := whir.NewParamsWithMaxFinalVars(m, rate, folding, securityBits, Regime(reg), mfv); err == nil {
						table[reg][rate][mfv][m].p = p
						table[reg][rate][mfv][m].ok = true
					}
				}
			}
		}
	}

	return table
}()

// params returns the WHIR parameters: all polynomials have μ+2 variables.
func (vk *VerifyingKey) params() (whir.Params, error) {
	rate := vk.EffectiveLogInvRate()
	if rate < MinLogInvRate || rate > MaxLogInvRate {
		return whir.Params{}, ErrInvalidLogInvRate
	}
	if vk.MaxFinalVars < 0 || vk.MaxFinalVars > whir.MaxFinalVars {
		return whir.Params{}, ErrInvalidMaxFinalVars
	}
	m := vk.NumVars + 2
	if (vk.Regime == UniqueDecoding || vk.Regime == Johnson || vk.Regime == Capacity) && m >= 0 && m < len(cachedParams[vk.Regime][rate][vk.MaxFinalVars]) {
		if entry := cachedParams[vk.Regime][rate][vk.MaxFinalVars][m]; entry.ok {
			return entry.p, nil
		}
	}
	p, err := whir.NewParamsWithMaxFinalVars(m, rate, folding, securityBits, vk.Regime, vk.MaxFinalVars)
	if err != nil {
		return p, ErrTooLarge
	}

	return p, nil
}

// EffectiveLookupQueryVars returns the LogUp-GKR query sub-domain dimension
// k_Q in [1, NumVars] when LookupTableVars > 0, or 0 when disabled.
func (vk *VerifyingKey) EffectiveLookupQueryVars() int {
	if vk.LookupTableVars <= 0 {
		return 0
	}
	if vk.LookupQueryVars > 0 && vk.LookupQueryVars < vk.NumVars {
		return vk.LookupQueryVars
	}

	return vk.NumVars
}

// digest binds the circuit, the parameters and the commitment. It is the
// first thing absorbed into the transcript.
func (vk *VerifyingKey) digest() [sha256.Size]byte {
	subQuery := vk.LookupTableVars > 0 && vk.LookupQueryVars > 0 && vk.LookupQueryVars < vk.NumVars
	var dom string
	switch {
	case vk.PairedGate:
		dom = "gnark/hyperplonk/bn254/vk/v13"
	case subQuery:
		dom = "gnark/hyperplonk/bn254/vk/v12"
	case vk.MaxFinalVars > 0:
		dom = "gnark/hyperplonk/bn254/vk/v11"
	case vk.LookupTableVars > 0:
		dom = "gnark/hyperplonk/bn254/vk/v10"
	case len(vk.CommitmentConstraintIndexes) > 0:
		dom = "gnark/hyperplonk/bn254/vk/v8"
	default:
		dom = "gnark/hyperplonk/bn254/vk/v7"
	}
	var stackBuf [256]byte
	need := len(dom) + 48 + sha256.Size + len(vk.Root) + 8*(5+len(vk.CommitmentConstraintIndexes))
	var buf []byte
	if need <= len(stackBuf) {
		buf = stackBuf[:0]
	} else {
		buf = make([]byte, 0, need)
	}
	buf = append(buf, dom...)
	var u64 [8]byte
	for _, v := range []int{vk.NumVars, vk.NbPublic, int(vk.Regime), vk.EffectiveLogInvRate(), folding, securityBits} {
		binary.BigEndian.PutUint64(u64[:], uint64(v)) //nolint:gosec // non-negative and bounded by the circuit size
		buf = append(buf, u64[:]...)
	}
	buf = append(buf, vk.Circuit[:]...)
	buf = append(buf, vk.Root[:]...)
	if vk.PairedGate || subQuery || vk.MaxFinalVars > 0 {
		binary.BigEndian.PutUint64(u64[:], uint64(len(vk.CommitmentConstraintIndexes)))
		buf = append(buf, u64[:]...)
		for _, ci := range vk.CommitmentConstraintIndexes {
			binary.BigEndian.PutUint64(u64[:], uint64(ci)) //nolint:gosec // non-negative and bounded by the circuit size
			buf = append(buf, u64[:]...)
		}
		binary.BigEndian.PutUint64(u64[:], uint64(vk.LookupTableVars)) //nolint:gosec // non-negative and bounded by the circuit size
		buf = append(buf, u64[:]...)
		binary.BigEndian.PutUint64(u64[:], uint64(vk.MaxFinalVars)) //nolint:gosec // non-negative and bounded by whir.MaxFinalVars
		buf = append(buf, u64[:]...)
		if vk.PairedGate || subQuery {
			binary.BigEndian.PutUint64(u64[:], uint64(vk.EffectiveLookupQueryVars())) //nolint:gosec // non-negative and bounded by NumVars
			buf = append(buf, u64[:]...)
		}
		if vk.PairedGate {
			binary.BigEndian.PutUint64(u64[:], 1)
			buf = append(buf, u64[:]...)
		}
	} else {
		if len(vk.CommitmentConstraintIndexes) > 0 {
			binary.BigEndian.PutUint64(u64[:], uint64(len(vk.CommitmentConstraintIndexes)))
			buf = append(buf, u64[:]...)
			for _, ci := range vk.CommitmentConstraintIndexes {
				binary.BigEndian.PutUint64(u64[:], uint64(ci)) //nolint:gosec // non-negative and bounded by the circuit size
				buf = append(buf, u64[:]...)
			}
		}
		if vk.LookupTableVars > 0 {
			binary.BigEndian.PutUint64(u64[:], uint64(vk.LookupTableVars))
			buf = append(buf, u64[:]...)
		}
	}

	return sha256.Sum256(buf)
}

// index is the statement as the PIOP verifier sees it.
//
//lint:ignore U1000 used by tests
func (vk *VerifyingKey) index() *piop.Index {
	return &piop.Index{
		NumVars:           vk.NumVars,
		NbPublic:          vk.NbPublic,
		CommitmentIndexes: vk.CommitmentConstraintIndexes,
		LookupTableVars:   vk.LookupTableVars,
		LookupQueryVars:   vk.EffectiveLookupQueryVars(),
		PairedGate:        vk.PairedGate,
		Digest:            vk.Digest,
	}
}

// Blinding of W (zero-knowledge encoding: ePrint 2026/391, Prop. 3.19;
// docs/hyperplonk/ZK-SECURITY.md, step 3a). Column 3 of w is not constrained
// by the circuit. Its rows hold the pad (p values) and uniform values. The
// pad rows are chosen so that, given the pad and the three wire columns, the
// coefficients 3n+p … 4n−1 of the codeword polynomial of W are independent
// and uniform. The codeword is then uniform on any n − p positions.
//
// minRows is the least number of rows n for which n − p exceeds what an
// opening reveals of W through the blinded coefficients: the leaves opened in
// the first iteration and blindingSlack further values.
func minRows(regime Regime, logRate int) (int, error) {
	for mu := 1; mu <= 20; mu++ {
		p, err := whir.NewParams(mu+2, logRate, folding, securityBits, regime)
		if err != nil {
			return 0, err
		}
		if 1<<mu >= piop.PadSize(mu)+p.Rounds[0].Queries<<p.Rounds[0].Fold+blindingSlack {
			return 1 << mu, nil
		}
	}

	return 0, ErrTooLarge
}

// blindingSlack bounds the number of values revealed through the blinded
// coefficients besides the opened leaves: the two out-of-domain values, the
// values of W at the points (r, 1, 1) and q, and (when native lookups are
// active) the three col-3 LuT table evaluation points (7 in all).
const blindingSlack = 16

// rotate returns the table of P'(X, Y) = P(Y, X) for a table of 4n entries
// whose first two variables are Y: entry j·n + i moves to 4·i + j.
func rotate(t polynomial.MultiLin) polynomial.MultiLin {
	n := len(t) / 4
	out := make(polynomial.MultiLin, len(t))
	for j := range 4 {
		for i := range n {
			out[4*i+j] = t[j*n+i]
		}
	}

	return out
}

// rotatePooled is rotate backed by whir's fr slice pool (released via ReleaseWithTables).
func rotatePooled(t polynomial.MultiLin) polynomial.MultiLin {
	n := len(t) / 4
	out := polynomial.MultiLin(whir.GetFrSlice(len(t), false))
	t0, t1, t2, t3 := t[0:n], t[n:2*n], t[2*n:3*n], t[3*n:4*n]
	if n < 2*1024 || par.Workers() <= 1 {
		for i := range n {
			base := 4 * i
			out[base] = t0[i]
			out[base+1] = t1[i]
			out[base+2] = t2[i]
			out[base+3] = t3[i]
		}
	} else {
		par.Range(n, 1024, func(start, end int) {
			for i := start; i < end; i++ {
				base := 4 * i
				out[base] = t0[i]
				out[base+1] = t1[i]
				out[base+2] = t2[i]
				out[base+3] = t3[i]
			}
		})
	}

	return out
}

// rotatePoint maps a point (y₁, y₂, x) of the PIOP to the point (x, y₁, y₂)
// of the committed polynomial.
//
//lint:ignore U1000 used by tests
func rotatePoint(p []fr.Element) []fr.Element {
	out := make([]fr.Element, 0, len(p))
	out = append(out, p[2:]...)

	return append(out, p[0], p[1])
}

// Setup preprocesses the circuit. There is no trusted setup: everything is
// derived from the circuit, and the verifying key can be recomputed by anyone.
func Setup(spr *cs.SparseR1CS, regime Regime) (*ProvingKey, *VerifyingKey, error) {
	return SetupWithLookups(spr, nil, regime)
}

// SetupWithLookups preprocesses a circuit with optional native LogUp-GKR
// lookup tables and queries from spec using the default WHIR rate (logInvRate=3).
// When spec is nil or has no queries, it produces byte-for-byte identical keys to Setup.
func SetupWithLookups(spr *cs.SparseR1CS, spec *nativelookup.Spec, regime Regime) (*ProvingKey, *VerifyingKey, error) {
	return SetupWithOptions(spr, spec, SetupOptions{Regime: regime})
}

// SetupWithOptions preprocesses a circuit with optional native LogUp-GKR
// lookup tables and configurable WHIR parameters.
func SetupWithOptions(spr *cs.SparseR1CS, spec *nativelookup.Spec, opts SetupOptions) (*ProvingKey, *VerifyingKey, error) {
	logRate := opts.LogInvRate
	if logRate == 0 {
		logRate = DefaultLogInvRate
	}
	if logRate < MinLogInvRate || logRate > MaxLogInvRate {
		return nil, nil, errors.Wrapf(ErrInvalidLogInvRate, "got %d, want [%d, %d]", logRate, MinLogInvRate, MaxLogInvRate)
	}
	maxFinalVars := opts.MaxFinalVars
	if maxFinalVars < 0 || maxFinalVars > whir.MaxFinalVars {
		return nil, nil, errors.Wrapf(ErrInvalidMaxFinalVars, "got %d, want [0, %d]", maxFinalVars, whir.MaxFinalVars)
	}
	regime := opts.Regime
	rows, err := minRows(regime, logRate)
	if err != nil {
		return nil, nil, err
	}
	var idx *piop.Index
	for {
		idx, err = piop.NewIndexWithLookups(spr, spec, rows)
		if err != nil {
			return nil, nil, err
		}
		if idx.LookupTableVars == 0 {
			break
		}
		p, err := whir.NewParamsWithMaxFinalVars(idx.NumVars+2, logRate, folding, securityBits, regime, maxFinalVars)
		if err != nil {
			return nil, nil, ErrTooLarge
		}
		// Ensure the contiguous uniform random tail of column 3 codeword
		// coefficients exceeds the WHIR opening leakage.
		uniformTail := (1 << idx.NumVars) - 2*(1<<idx.LookupTableVars)
		if idx.PairedGate {
			uniformTail = (1 << (idx.NumVars - 1)) - (1 << idx.LookupTableVars)
		}
		if uniformTail >= p.Rounds[0].Queries<<p.Rounds[0].Fold+blindingSlack {
			break
		}
		rows = 1 << (idx.NumVars + 1)
	}
	var commIdxs []int
	if len(idx.CommitmentIndexes) > 0 {
		commIdxs = append([]int(nil), idx.CommitmentIndexes...)
	}
	vk := &VerifyingKey{
		NumVars:                     idx.NumVars,
		NbPublic:                    idx.NbPublic,
		Regime:                      regime,
		LogInvRate:                  logRate,
		MaxFinalVars:                maxFinalVars,
		Circuit:                     idx.Digest,
		CommitmentConstraintIndexes: commIdxs,
		LookupTableVars:             idx.LookupTableVars,
		LookupQueryVars:             idx.EffectiveLookupQueryVars(),
		PairedGate:                  idx.PairedGate,
	}
	pk := &ProvingKey{Vk: vk, index: idx, prunedSolver: new(prunedSolverCache)}
	if err := pk.commit(); err != nil {
		return nil, nil, err
	}
	vk.Root = pk.committed.Root
	vk.Digest = vk.digest()
	idx.Digest = vk.Digest // the PIOP binds the full verifying key

	poolCap := opts.MaskPoolCapacity
	if poolCap == 0 {
		poolCap = DefaultMaskPoolCapacity()
	}
	if poolCap > 0 {
		pk.EnableMaskPool(poolCap)
	}

	return pk, vk, nil
}

// commit builds and commits to the polynomials Q, C, S (and packed Qcp when
// present) of the index. When native lookups are active, LuQ and LuT are
// packed into columns 1-3 of C.
func (pk *ProvingKey) commit() error {
	idx := pk.index
	params, err := pk.Vk.params()
	if err != nil {
		return err
	}
	// Q: selector j is column j; C: the constant selector in column 0
	n := 1 << idx.NumVars
	q := make(polynomial.MultiLin, 4*n)
	qc := make(polynomial.MultiLin, 4*n)
	for i := range n {
		q[4*i], q[4*i+1], q[4*i+2], q[4*i+3] = idx.QL[i], idx.QR[i], idx.QM[i], idx.QO[i]
	}
	if idx.LookupTableVars > 0 {
		if idx.LookupTableVars > idx.NumVars-2 {
			return ErrInvalidKey
		}
		// Place (QLuSel, QLuTID, QC) in columns (0, 1, 2) so they reuse the
		// existing (q_Q, 0, 0), (q_Q, 0, 1), and (r, 1, 0) WHIR evaluation
		// points, reducing WHIR forms from 14 to 13.
		for i := range n {
			qc[4*i] = idx.QLuSel[i]
			qc[4*i+1] = idx.QLuTID[i]
			qc[4*i+2] = idx.QC[i]
		}
		nT := 1 << idx.LookupTableVars
		for j := range nT {
			qc[4*j+3] = idx.TableID[j]
			qc[4*(nT+j)+3] = idx.TableKey[j]
			qc[4*(2*nT+j)+3] = idx.TableVal[j]
		}
		if idx.PairedGate {
			q2 := make(polynomial.MultiLin, 4*n)
			for i := range n {
				q2[4*i], q2[4*i+1], q2[4*i+2], q2[4*i+3] = idx.QLA[i], idx.QRB[i], idx.QOC[i], idx.QD[i]
			}
			pk.committed, err = whir.Commit(params, q, qc, rotate(idx.Sigma), q2)

			return err
		}
		pk.committed, err = whir.Commit(params, q, qc, rotate(idx.Sigma))

		return err
	}
	for i := range n {
		qc[4*i] = idx.QC[i]
	}
	if len(idx.Qcp) == 0 {
		if idx.PairedGate {
			q2 := make(polynomial.MultiLin, 4*n)
			for i := range n {
				q2[4*i], q2[4*i+1], q2[4*i+2], q2[4*i+3] = idx.QLA[i], idx.QRB[i], idx.QOC[i], idx.QD[i]
			}
			pk.committed, err = whir.Commit(params, q, qc, rotate(idx.Sigma), q2)

			return err
		}
		pk.committed, err = whir.Commit(params, q, qc, rotate(idx.Sigma))

		return err
	}
	qcpPolys := (len(idx.Qcp) + 3) / 4
	tables := make([]polynomial.MultiLin, 0, 3+qcpPolys)
	tables = append(tables, q, qc, rotate(idx.Sigma))
	for k := 0; k < len(idx.Qcp); k += 4 {
		packed := make(polynomial.MultiLin, 4*n)
		for c := 0; c < 4 && k+c < len(idx.Qcp); c++ {
			src := idx.Qcp[k+c]
			for i := range n {
				packed[4*i+c] = src[i]
			}
		}
		tables = append(tables, packed)
	}
	pk.committed, err = whir.Commit(params, tables...)

	return err
}

// statement turns what the PIOP verifier is left with into the input of the
// batched opening: a list of linear forms on tables of 2^(μ+2) entries.
//
//   - Each evaluation claim becomes the form "value at a point" (distinct
//     points only), and refs says which polynomial must have which value
//     there.
//   - The linear constraints on the pad are merged into one with powers of
//     the challenge rho: Σ_i ρ^i·L_i(t) = 0. If some L_i(t) ≠ 0 this holds
//     for at most (number of constraints − 1) values of ρ. The pad sits in
//     the fourth column of w, so the merged constraint is a form on W whose
//     value must be minus its constant term.
//
// Prover and verifier both use this function.
type claimRef struct {
	poly, form int
	value      fr.Element
}

type verifyScratch struct {
	piopSc       piop.VerifierScratch
	idx          piop.Index
	points       [][]fr.Element
	ptArena      []fr.Element
	refs         []claimRef
	mergedT      []fr.Element
	padForm      whir.Form
	forms        []whir.Form
	formTerms    []whir.Term
	blindedPt    []fr.Element
	blindedTerms [2]whir.Term
}

var verifyScratchPool = sync.Pool{
	New: func() any { return &verifyScratch{} },
}

//lint:ignore U1000 used by tests
func statement(claims []piop.Claim, linear []cbip.Affine, rho fr.Element, numVars int) ([]whir.Form, []claimRef, error) {
	return statementWithScratch(nil, claims, linear, rho, numVars, 0, 0, 0, false)
}

func statementWithScratch(sc *verifyScratch, claims []piop.Claim, linear []cbip.Affine, rho fr.Element, numVars, numComms, tableVars, queryVars int, pairedGate bool) ([]whir.Form, []claimRef, error) {
	m := numVars + 2
	qcpPolys := (numComms + 3) / 4
	q2Polys := 0
	if pairedGate {
		q2Polys = 1
	}
	wPoly := 3 + qcpPolys + q2Polys + numComms
	var zero, one fr.Element
	one.SetOne()
	bit := func(b int) fr.Element {
		if b != 0 {
			return one
		}

		return zero
	}
	var points [][]fr.Element
	var ptArena []fr.Element
	var refs []claimRef
	if sc != nil {
		if cap(sc.points) < len(claims) {
			sc.points = make([][]fr.Element, 0, len(claims))
		}
		points = sc.points[:0]
		if cap(sc.ptArena) < len(claims)*m {
			sc.ptArena = make([]fr.Element, 0, len(claims)*m)
		}
		ptArena = sc.ptArena[:0]
		if cap(sc.refs) < len(claims)+1 {
			sc.refs = make([]claimRef, 0, len(claims)+1)
		}
		refs = sc.refs[:0]
	} else {
		points = make([][]fr.Element, 0, len(claims))
		ptArena = make([]fr.Element, 0, len(claims)*m)
		refs = make([]claimRef, 0, len(claims)+1)
	}
	var blindedClaim *piop.Claim
	for i := range claims {
		c := &claims[i]
		if c.Blinded {
			if blindedClaim != nil || tableVars == 0 || c.Oracle != piop.OracleW || len(c.Point) != tableVars {
				return nil, nil, ErrInvalidProof
			}
			blindedClaim = c

			continue
		}
		var poly int
		switch {
		case c.Oracle <= piop.OracleQC:
			poly = polyQ
			if c.Oracle == piop.OracleQC {
				poly = polyC
			}
		case c.Oracle == piop.OracleSigma:
			poly = polyS
		case c.Oracle == piop.OracleQcp:
			if c.OracleIdx < 0 || c.OracleIdx >= numComms {
				return nil, nil, ErrInvalidProof
			}
			poly = 3 + c.OracleIdx/4
		case c.Oracle == piop.OracleB:
			if c.OracleIdx < 0 || c.OracleIdx >= numComms {
				return nil, nil, ErrInvalidProof
			}
			poly = 3 + qcpPolys + c.OracleIdx
		case c.Oracle == piop.OracleLuQ:
			if tableVars == 0 || (c.OracleIdx != 0 && c.OracleIdx != 1) {
				return nil, nil, ErrInvalidProof
			}
			poly = polyC
		case c.Oracle == piop.OracleLuT:
			if tableVars == 0 || c.OracleIdx < 0 || c.OracleIdx > 2 {
				return nil, nil, ErrInvalidProof
			}
			poly = polyC
		case c.Oracle == piop.OracleQ2:
			if !pairedGate || c.OracleIdx < 0 || c.OracleIdx > 3 {
				return nil, nil, ErrInvalidProof
			}
			poly = 3
		case c.Oracle == piop.OracleW:
			poly = wPoly
		default:
			return nil, nil, ErrInvalidProof
		}
		start := len(ptArena)
		var pt []fr.Element
		switch {
		case c.OOD:
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			z := c.Z
			for i := range pt {
				pt[i] = z
				z.Square(&z)
			}
		case c.Oracle <= piop.OracleQC:
			if len(c.Point) != numVars {
				return nil, nil, ErrInvalidProof
			}
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			copy(pt, c.Point)
			if c.Oracle == piop.OracleQC {
				if tableVars > 0 {
					pt[numVars] = one
					pt[numVars+1] = zero
				} else {
					pt[numVars] = zero
					pt[numVars+1] = zero
				}
			} else {
				j := int(c.Oracle)
				pt[numVars] = bit(j >> 1)
				pt[numVars+1] = bit(j & 1)
			}
		case c.Oracle == piop.OracleQcp || c.Oracle == piop.OracleQ2:
			if len(c.Point) != numVars {
				return nil, nil, ErrInvalidProof
			}
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			copy(pt, c.Point)
			col := c.OracleIdx % 4
			pt[numVars] = bit(col >> 1)
			pt[numVars+1] = bit(col & 1)
		case c.Oracle == piop.OracleLuQ:
			if len(c.Point) != numVars {
				return nil, nil, ErrInvalidProof
			}
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			copy(pt, c.Point)
			col := c.OracleIdx
			pt[numVars] = bit(col >> 1)
			pt[numVars+1] = bit(col & 1)
		case c.Oracle == piop.OracleLuT:
			if len(c.Point) != tableVars {
				return nil, nil, ErrInvalidProof
			}
			padBits := numVars - tableVars
			if padBits < 2 {
				return nil, nil, ErrInvalidProof
			}
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			clear(pt[:padBits-2])
			pt[padBits-2] = bit(c.OracleIdx >> 1)
			pt[padBits-1] = bit(c.OracleIdx & 1)
			copy(pt[padBits:numVars], c.Point)
			pt[numVars] = one
			pt[numVars+1] = one
		default:
			if len(c.Point) != m {
				return nil, nil, ErrInvalidProof
			}
			ptArena = ptArena[:start+m]
			pt = ptArena[start : start+m : start+m]
			copy(pt, c.Point[2:])
			pt[numVars] = c.Point[0]
			pt[numVars+1] = c.Point[1]
		}
		// reuse the point if it is already in the list
		k := 0
	search:
		for ; k < len(points); k++ {
			for i := range pt {
				if !points[k][i].Equal(&pt[i]) {
					continue search
				}
			}

			break
		}
		if k == len(points) {
			points = append(points, pt)
		} else {
			ptArena = ptArena[:start]
		}
		refs = append(refs, claimRef{poly, k, c.Value})
	}

	extraForms := 1
	if blindedClaim != nil {
		extraForms = 2
	}
	var forms []whir.Form
	if sc != nil {
		if cap(sc.forms) < len(points)+extraForms {
			sc.forms = make([]whir.Form, len(points)+extraForms)
		}
		forms = sc.forms[:len(points)]
		if cap(sc.formTerms) < len(points) {
			sc.formTerms = make([]whir.Term, len(points))
		}
		ft := sc.formTerms[:len(points)]
		for i, p := range points {
			ft[i] = whir.Term{Coef: one, Point: p}
			forms[i] = ft[i : i+1 : i+1]
		}
	} else {
		forms = whir.Points(points)
	}

	// the merged pad constraint
	if len(linear) == 0 {
		return nil, nil, ErrInvalidProof
	}
	size := linear[0].Size()
	if piop.PadSizeWithLookupsAndQuery(numVars, tableVars, queryVars) != size {
		return nil, nil, ErrInvalidProof
	}

	// Blinded multiplicity claim: W(ptM) + W[4*PadRow(numVars, padIdx)+3] == MaskedM.
	if blindedClaim != nil {
		if blindedClaim.PadIdx < 0 || blindedClaim.PadIdx >= size {
			return nil, nil, ErrInvalidProof
		}
		var ptM []fr.Element
		var bForm whir.Form
		if sc != nil {
			if cap(sc.blindedPt) < m {
				sc.blindedPt = make([]fr.Element, m)
			}
			ptM = sc.blindedPt[:m]
			piop.FillMultPoint(ptM, numVars, tableVars, blindedClaim.Point)
			sc.blindedTerms[0] = whir.Term{Coef: one, Point: ptM}
			sc.blindedTerms[1] = whir.Term{Coef: one, Index: 4*piop.PadRow(numVars, blindedClaim.PadIdx) + 3, AtIndex: true}
			bForm = sc.blindedTerms[:]
		} else {
			ptM = piop.MultPoint(numVars, tableVars, blindedClaim.Point)
			bForm = whir.Form{
				{Coef: one, Point: ptM},
				{Coef: one, Index: 4*piop.PadRow(numVars, blindedClaim.PadIdx) + 3, AtIndex: true},
			}
		}
		refs = append(refs, claimRef{wPoly, len(forms), blindedClaim.Value})
		forms = append(forms, bForm)
	}

	var mergedT []fr.Element
	if sc != nil {
		if cap(sc.mergedT) < size {
			sc.mergedT = make([]fr.Element, size)
		}
		mergedT = sc.mergedT[:size]
		clear(mergedT)
	} else {
		mergedT = make([]fr.Element, size)
	}
	var mergedC, pow, tmp fr.Element
	pow.SetOne()
	for _, l := range linear {
		tmp.Mul(&l.C, &pow)
		mergedC.Add(&mergedC, &tmp)
		for _, tm := range l.Terms() {
			tmp.Mul(&tm.Coef, &pow)
			mergedT[tm.Idx].Add(&mergedT[tm.Idx], &tmp)
		}
		pow.Mul(&pow, &rho)
	}
	// pad coordinate j sits in row PadRow(numVars, j) of column 3, entry 4·row + 3 of W
	var padForm whir.Form
	if sc != nil {
		if cap(sc.padForm) < size {
			sc.padForm = make(whir.Form, 0, size)
		}
		padForm = sc.padForm[:0]
	} else {
		padForm = make(whir.Form, 0, size)
	}
	for j := range mergedT {
		if !mergedT[j].IsZero() {
			padForm = append(padForm, whir.Term{Coef: mergedT[j], Index: 4*piop.PadRow(numVars, j) + 3, AtIndex: true})
		}
	}
	if len(padForm) == 0 {
		return nil, nil, ErrInvalidProof
	}
	var want fr.Element
	want.Neg(&mergedC)
	refs = append(refs, claimRef{wPoly, len(forms), want})
	forms = append(forms, padForm)
	if sc != nil {
		sc.points = points
		sc.ptArena = ptArena
		sc.refs = refs
		sc.padForm = padForm
		sc.forms = forms
	}

	return forms, refs, nil
}

// Prove generates a proof.
func Prove(spr *cs.SparseR1CS, pk *ProvingKey, fullWitness witness.Witness, opts ...backend.ProverOption) (*Proof, error) {
	opt, err := backend.NewProverConfig(opts...)
	if err != nil {
		return nil, err
	}
	full, ok := fullWitness.Vector().(fr.Vector)
	if !ok || len(full) < pk.Vk.NbPublic {
		return nil, piop.ErrPublicInputs
	}
	public := full[:pk.Vk.NbPublic]
	n := 1 << pk.Vk.NumVars
	numComms := len(pk.Vk.CommitmentConstraintIndexes)

	if numComms == 0 {
		// Default to single-threaded solving (caller options placed after can override):
		// gnark's multi-task solver incurs per-level WaitGroup barriers across tiny
		// constraint levels (~5.9ms blocked vs ~1.4ms total CPU on M1 Max).
		extraOpts := 1
		if pk.Vk.LookupTableVars > 0 {
			extraOpts = 2
		}
		solverOpts := make([]solver.Option, 0, len(opt.SolverOpts)+extraOpts)
		solverOpts = append(solverOpts, solver.WithNbTasks(1))
		solverOpts = append(solverOpts, opt.SolverOpts...)
		if pk.Vk.LookupTableVars > 0 {
			solverOpts = append(solverOpts, solver.OverrideHint(
				solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
				pk.index.LookupSolverHint(),
			))
		}

		// Acquire prover concurrency limits before solving so we can overlap
		// witness-independent SampleMask + MaskSeed.Commit with serial spr.Solve + WiresInto.
		if pk.Vk.NumVars >= largeCircuitNumVars {
			largeProveSem <- struct{}{}
			defer func() { <-largeProveSem }()
		}
		sem := activeProveSem()
		sem <- struct{}{}
		defer func() { <-sem }()
		par.Enter()
		defer par.Leave()

		var preMaskCh chan preMaskResult
		if rnd.Reader == rand.Reader {
			if seed, mc, ok := pk.popMask(); ok {
				preMaskCh = make(chan preMaskResult, 1)
				preMaskCh <- preMaskResult{seed: seed, c: mc}
			} else if params, perr := pk.Vk.params(); perr == nil && par.TryClaimMask() {
				serial := par.ActiveProvers()*4 >= runtime.GOMAXPROCS(0)
				preMaskCh = make(chan preMaskResult, 1)
				go func() {
					defer par.ReleaseMask()
					s, serr := whir.SampleMask(params)
					if serr != nil {
						preMaskCh <- preMaskResult{err: serr}

						return
					}
					var mc *whir.Committed
					var cerr error
					if serial {
						mc, cerr = s.CommitSerial(params)
					} else {
						mc, cerr = s.Commit(params)
					}
					if cerr != nil {
						s.Release(params)
						preMaskCh <- preMaskResult{err: cerr}

						return
					}
					preMaskCh <- preMaskResult{seed: s, c: mc}
				}()
			}
		}
		preMaskConsumed := false
		defer func() {
			if preMaskCh != nil && !preMaskConsumed {
				pm := <-preMaskCh
				if pm.c != nil {
					pm.c.ReleaseWithTables()
				}
			}
		}()

		scsUsed := pk.index.SCSUsed()
		var origValues, lVec, rVec, oVec []fr.Element
		var releaseSolver func(lroCleared bool)
		if FastSolverEnabled() && len(opt.SolverOpts) == 0 && canFastSolve(spr) {
			origValues, lVec, rVec, oVec, releaseSolver, err = fastSolveSparseR1CSWithValues(spr, pk.index, pk.getPrunedSolverLevels(spr), full, scsUsed)
			if err != nil {
				return nil, err
			}
		} else {
			sol, serr := spr.Solve(fullWitness, solverOpts...)
			if serr != nil {
				return nil, serr
			}
			solution := sol.(*cs.SparseR1CSSolution)
			lVec, rVec, oVec = solution.L, solution.R, solution.O
			if pk.index.PairedGate {
				origValues = extractWireValuesFromSolution(spr, full, solution)
			}
		}
		wSlab := whir.GetFrSlice(4*n, false)
		defer whir.PutFrSlice(wSlab) // PutFrSlice wipes wSlab in parallel before pooling
		wRot := whir.GetFrSlice(4*n, false)
		var werr error
		if pk.index.PairedGate {
			_, werr = pk.index.WiresFromValuesRotated(wSlab, wRot, origValues)
			if releaseSolver != nil {
				releaseSolver(true)
			} else {
				clear(origValues)
			}
		} else if releaseSolver != nil {
			_, werr = pk.index.WiresIntoRotatedConsume(wSlab, wRot, lVec, rVec, oVec)
			releaseSolver(werr == nil)
		} else {
			_, werr = pk.index.WiresIntoRotated(wSlab, wRot, lVec, rVec, oVec)
			clear(lVec)
			clear(rVec)
			clear(oVec)
		}
		if werr != nil {
			whir.PutFrSlice(wRot)

			return nil, werr
		}

		preMaskConsumed = true

		return proveWiresSlabLockedWithPreMask(pk, public, polynomial.MultiLin(wSlab), polynomial.MultiLin(wRot), nil, nil, preMaskCh)
	}

	comms, ok := spr.GetCommitments().(constraint.PlonkCommitments)
	if !ok || len(comms) != numComms {
		return nil, ErrCommitmentsUnsupported
	}
	params, err := pk.Vk.params()
	if err != nil {
		return nil, err
	}

	// Acquire prover concurrency limits before solving so BSB22 commitment
	// construction inside the hint respects the same limits and worker budget.
	if pk.Vk.NumVars >= largeCircuitNumVars {
		largeProveSem <- struct{}{}
		defer func() { <-largeProveSem }()
	}
	sem := activeProveSem()
	sem <- struct{}{}
	defer func() { <-sem }()
	par.Enter()
	defer par.Leave()

	bCommitted := make([]*whir.Committed, numComms)
	bTables := make([][]fr.Element, numComms)
	bCol0 := make([][]fr.Element, numComms)
	bComms := make([]piop.BCommitment, numComms)
	defer func() {
		for d := range bCommitted {
			if bCommitted[d] != nil {
				bCommitted[d].ReleaseWithTables()
			} else if bTables[d] != nil {
				whir.PutFrSlice(bTables[d])
			}
			if bCol0[d] != nil {
				whir.PutFrSlice(bCol0[d])
			}
		}
	}()

	m := params.NumVars
	nbPub := pk.Vk.NbPublic
	bTr := piop.NewTranscript(pk.Vk.Digest, public)
	bsb22Hint := func(_ *big.Int, ins, outs []*big.Int) error {
		if len(ins) < 1 || len(outs) < 1 || !ins[0].IsInt64() {
			return errors.New("hyperplonk: invalid BSB22 hint arguments")
		}
		d := int(ins[0].Int64())
		if d < 0 || d >= numComms {
			return errors.Errorf("hyperplonk: BSB22 commitment depth %d out of range [0, %d)", d, numComms)
		}
		if bCommitted[d] != nil {
			return errors.Errorf("hyperplonk: duplicate BSB22 commitment depth %d", d)
		}
		for prev := range d {
			if bCommitted[prev] == nil {
				return errors.Errorf("hyperplonk: BSB22 commitment %d invoked before %d", d, prev)
			}
		}
		committed := comms[d].Committed
		vals := ins[1:]
		if len(vals) != len(committed) {
			return errors.Errorf("hyperplonk: BSB22 commitment %d got %d inputs, want %d", d, len(vals), len(committed))
		}
		bTable := whir.GetFrSlice(4*n, false)
		bTables[d] = bTable
		if err := rnd.Fill(bTable); err != nil {
			return err
		}
		for i, row := range committed {
			if row < 0 || nbPub+row >= n {
				return errors.Errorf("hyperplonk: BSB22 commitment %d row %d out of range [0, %d)", d, row, n-nbPub)
			}
			bTable[4*(nbPub+row)].SetBigInt(vals[i])
		}
		c, err := whir.CommitSalted(params, polynomial.MultiLin(bTable))
		if err != nil {
			return err
		}
		bCommitted[d] = c
		col0 := whir.GetFrSlice(n, false)
		for i := range n {
			col0[i] = bTable[4*i]
		}
		bCol0[d] = col0
		tRef := polynomial.MultiLin(bTable)
		oodFn := func(z fr.Element) fr.Element { return whir.EvalMultiLin(tRef, whir.Pow(z, m)) }
		bComms[d] = piop.BCommitment{
			Bytes: c.Root[:],
			OOD:   oodFn,
			Table: col0,
		}
		_, chal := piop.BSB22Step(bTr, c.Root[:], oodFn)
		chal.BigInt(outs[0])

		return nil
	}

	// Enforce single-threaded solving AFTER caller SolverOpts so bsb22Hint's
	// shared slices and transcript are never mutated concurrently across tasks.
	solverOpts := make([]solver.Option, 0, len(opt.SolverOpts)+2)
	solverOpts = append(solverOpts, opt.SolverOpts...)
	solverOpts = append(solverOpts, solver.WithNbTasks(1))
	solverOpts = append(solverOpts, solver.OverrideHint(
		solver.GetHintID(fcs.Bsb22CommitmentComputePlaceholder),
		bsb22Hint,
	))

	sol, err := spr.Solve(fullWitness, solverOpts...)
	if err != nil {
		return nil, err
	}
	for d := range numComms {
		if bCommitted[d] == nil {
			return nil, errors.Errorf("hyperplonk: BSB22 commitment %d was not produced during solving", d)
		}
	}
	solution := sol.(*cs.SparseR1CSSolution)
	wSlab := whir.GetFrSlice(4*n, false)
	defer whir.PutFrSlice(wSlab)
	wRot := whir.GetFrSlice(4*n, false)
	_, werr := pk.index.WiresIntoRotated(wSlab, wRot, solution.L, solution.R, solution.O)
	clear(solution.L)
	clear(solution.R)
	clear(solution.O)
	if werr != nil {
		whir.PutFrSlice(wRot)

		return nil, werr
	}

	return proveWiresSlabLocked(pk, public, polynomial.MultiLin(wSlab), polynomial.MultiLin(wRot), bCommitted, bComms)
}

// proveSem bounds the number of concurrent proveWires executions to
// GOMAXPROCS so heavily concurrent callers (e.g. multiple transfer workers
// spawning spend+output proofs simultaneously) keep all cores saturated
// without multiplying live prover memory and thrashing L2/L3 caches.
//
// largeProveSem further caps concurrent large-circuit proofs (NumVars >= 18,
// where each proof's working set exceeds ~500 MB) to 1 so the active proof
// gets all GOMAXPROCS cores without par.Claim starvation, minimizing both
// per-op latency and peak heap memory under high worker counts.
var (
	proveSemPtr   atomic.Pointer[chan struct{}]
	largeProveSem = make(chan struct{}, 1)
)

func init() {
	ch := make(chan struct{}, max(1, runtime.GOMAXPROCS(0)))
	proveSemPtr.Store(&ch)
}

func activeProveSem() chan struct{} {
	return *proveSemPtr.Load()
}

// SetMaxConcurrentProvers configures the proveSem admission cap. Passing n <= 0
// restores the default (runtime.GOMAXPROCS(0)).
func SetMaxConcurrentProvers(n int) {
	if n <= 0 {
		n = max(1, runtime.GOMAXPROCS(0))
	}
	ch := make(chan struct{}, n)
	proveSemPtr.Store(&ch)
}

const largeCircuitNumVars = 18

// proveWires proves for given wire columns, valid or not (used by tests).
//
//lint:ignore U1000 used by tests
func proveWires(pk *ProvingKey, public []fr.Element, wires [4][]fr.Element) (*Proof, error) {
	n := 1 << pk.Vk.NumVars
	for _, col := range wires {
		if len(col) != n {
			return nil, errors.Errorf("hyperplonk: wire columns must have %d entries", n)
		}
	}
	wSlab := whir.GetFrSlice(4*n, false)
	defer whir.PutFrSlice(wSlab)
	for c, col := range wires {
		copy(wSlab[c*n:], col)
	}

	return proveWiresSlab(pk, public, polynomial.MultiLin(wSlab))
}

func proveWiresSlab(pk *ProvingKey, public []fr.Element, wSlab polynomial.MultiLin) (*Proof, error) {
	if pk.Vk.NumVars >= largeCircuitNumVars {
		largeProveSem <- struct{}{}
		defer func() { <-largeProveSem }()
	}
	sem := activeProveSem()
	sem <- struct{}{}
	defer func() { <-sem }()
	par.Enter()
	defer par.Leave()

	return proveWiresSlabLocked(pk, public, wSlab, nil, nil, nil)
}

type preMaskResult struct {
	seed *whir.MaskSeed
	c    *whir.Committed
	err  error
}

func proveWiresSlabLocked(pk *ProvingKey, public []fr.Element, wSlab, wRot polynomial.MultiLin, bCommitted []*whir.Committed, bComms []piop.BCommitment) (*Proof, error) {
	var preMaskCh chan preMaskResult
	if rnd.Reader == rand.Reader {
		if seed, mc, ok := pk.popMask(); ok {
			preMaskCh = make(chan preMaskResult, 1)
			preMaskCh <- preMaskResult{seed: seed, c: mc}
		}
	}

	return proveWiresSlabLockedWithPreMask(pk, public, wSlab, wRot, bCommitted, bComms, preMaskCh)
}

func proveWiresSlabLockedWithPreMask(pk *ProvingKey, public []fr.Element, wSlab, wRot polynomial.MultiLin, bCommitted []*whir.Committed, bComms []piop.BCommitment, preMaskCh chan preMaskResult) (*Proof, error) {
	params, err := pk.Vk.params()
	if err != nil {
		if wRot != nil {
			whir.PutFrSlice(wRot)
		}
		if preMaskCh != nil {
			if pm := <-preMaskCh; pm.c != nil {
				pm.c.ReleaseWithTables()
			}
		}

		return nil, err
	}
	m := params.NumVars
	committed := make([]*whir.Committed, 0, 1+len(bCommitted)+1)
	committed = append(committed, pk.committed)
	committed = append(committed, bCommitted...)
	var commitErr error
	type maskResult struct {
		c   *whir.Committed
		err error
	}
	var wCommitted *whir.Committed
	wRotOwned := wRot != nil
	defer func() {
		if wCommitted != nil {
			wCommitted.ReleaseWithTables()
		} else if wRotOwned && wRot != nil {
			whir.PutFrSlice(wRot)
		}
	}()
	var seed *whir.MaskSeed
	var maskCh chan maskResult
	var mask maskResult
	maskJoined := false
	preJoined := false
	if preMaskCh == nil {
		// the mask of the opening is independent of everything else: sample it
		// now and commit to it while the PIOP runs when spare cores are available
		// (the commitment draws no randomness, so the prover's random stream is
		// read by one goroutine)
		seed, err = whir.SampleMask(params)
		if err != nil {
			return nil, err
		}
	}
	defer func() {
		if preMaskCh != nil && !preJoined {
			pm := <-preMaskCh
			preJoined = true
			if pm.c != nil {
				pm.c.ReleaseWithTables()
			}

			return
		}
		if maskCh != nil && !maskJoined {
			mask = <-maskCh
			maskJoined = true
		}
		if mask.c != nil {
			mask.c.ReleaseWithTables()
		} else if preMaskCh == nil && seed != nil {
			seed.Release(params)
		}
	}()
	// the PIOP commits to w (μ+2 variables, column first); it is committed
	// with the column last, at its natural size, with salted leaves
	commit := func(t polynomial.MultiLin) piop.Commitment {
		if wRot != nil {
			t = wRot
			wRotOwned = false
		} else {
			t = rotatePooled(t)
		}
		c, err := whir.CommitSalted(params, t)
		if err != nil {
			whir.PutFrSlice(t)
			commitErr = err

			return piop.Commitment{OOD: func(fr.Element) fr.Element { return fr.Element{} }}
		}
		wCommitted = c
		committed = append(committed, c)
		if preMaskCh == nil && maskCh == nil && par.TryClaimMask() {
			serial := par.ActiveProvers()*4 >= runtime.GOMAXPROCS(0)
			maskCh = make(chan maskResult, 1)
			go func() {
				defer par.ReleaseMask()
				var mc *whir.Committed
				var merr error
				if serial {
					mc, merr = seed.CommitSerial(params)
				} else {
					mc, merr = seed.Commit(params)
				}
				maskCh <- maskResult{mc, merr}
			}()
		}

		return piop.Commitment{
			Bytes: c.Root[:],
			OOD:   func(z fr.Element) fr.Element { return whir.EvalMultiLin(t, whir.Pow(z, m)) },
		}
	}
	sc := verifyScratchPool.Get().(*verifyScratch)
	defer verifyScratchPool.Put(sc)
	p, claims, linear, tr, err := piop.ProveWiresInPlaceWithCommitmentsAndClaims(&sc.piopSc, pk.index, public, wSlab, bComms, commit)
	if commitErr != nil {
		return nil, commitErr
	}
	if err != nil {
		return nil, err
	}
	forms, refs, err := statementWithScratch(sc, claims, linear, tr.Challenge("constraints"), pk.Vk.NumVars, len(bComms), pk.Vk.LookupTableVars, pk.Vk.EffectiveLookupQueryVars(), pk.Vk.PairedGate)
	if err != nil {
		return nil, err
	}
	known := make([]whir.KnownEval, len(refs))
	for i, r := range refs {
		known[i] = whir.KnownEval{Poly: r.poly, Form: r.form, Value: r.value}
	}
	if preMaskCh != nil {
		pm := <-preMaskCh
		preJoined = true
		if pm.err != nil {
			return nil, pm.err
		}
		seed = pm.seed
		mask = maskResult{c: pm.c}
		maskJoined = true
	}
	sparseCol0Mask := uint64(1) << polyC
	if pk.Vk.LookupTableVars > 0 {
		sparseCol0Mask = 0
	}
	values, maskValues, fw := whir.EvaluationsWithMaskAndWeights(committed, seed.Table(), forms, known, sparseCol0Mask)
	defer fw.Release()
	proof := &Proof{PIOP: p, Values: values}
	if !maskJoined {
		if maskCh != nil {
			mask = <-maskCh
			maskJoined = true
		} else {
			mask.c, mask.err = seed.Commit(params)
			maskJoined = true
		}
	}
	if mask.err != nil {
		return nil, mask.err
	}
	omitTree0 := pk.pinnedLocalVK && whir.LocalVKProofs()
	if proof.Opening, err = whir.OpenBatchWithMaskValuesWeightsAndOmitTree0(tr, params, committed, forms, proof.Values, maskValues, mask.c, sparseCol0Mask, fw, omitTree0); err != nil {
		return nil, err
	}

	return proof, nil
}

// Verify checks a proof against the public inputs.
func Verify(proof *Proof, vk *VerifyingKey, public fr.Vector) error {
	if vk == nil || vk.NumVars <= 0 || vk.NbPublic < 0 {
		return ErrInvalidKey
	}
	if vk.LookupTableVars < 0 || (vk.LookupTableVars > 0 && vk.LookupTableVars > vk.NumVars-2) {
		return ErrInvalidKey
	}
	if vk.LookupTableVars == 0 && vk.LookupQueryVars != 0 {
		return ErrInvalidKey
	}
	if vk.LookupTableVars > 0 && (vk.LookupQueryVars < 0 || vk.LookupQueryVars > vk.NumVars) {
		return ErrInvalidKey
	}
	if vk.LookupTableVars > 0 && vk.LookupQueryVars > 0 {
		minKQ := 2
		if vk.PairedGate {
			minKQ = 3
		}
		if vk.LookupQueryVars < minKQ {
			return ErrInvalidKey
		}
	}
	if vk.MaxFinalVars < 0 || vk.MaxFinalVars > whir.MaxFinalVars {
		return ErrInvalidKey
	}
	if vk.Digest != vk.digest() {
		return ErrInvalidKey
	}
	if proof == nil || proof.PIOP == nil || proof.Opening == nil || len(proof.PIOP.WCommit) != sha256.Size {
		return ErrInvalidProof
	}
	numComms := len(vk.CommitmentConstraintIndexes)
	if numComms > piop.MaxCommitments {
		return ErrCommitmentsUnsupported
	}
	if vk.LookupTableVars > 0 && numComms > 0 {
		return ErrLookupsAndCommitmentsUnsupported
	}
	if (vk.LookupTableVars > 0) != (proof.PIOP.Lookup != nil) {
		return ErrInvalidProof
	}
	if vk.PairedGate && (vk.LookupTableVars == 0 || numComms > 0) {
		return ErrInvalidKey
	}
	if vk.PairedGate != (proof.PIOP.PairedGateEvals != nil) {
		return ErrInvalidProof
	}
	if len(proof.PIOP.BCommits) != numComms {
		return ErrInvalidProof
	}
	for d := range numComms {
		if len(proof.PIOP.BCommits[d]) != sha256.Size {
			return ErrInvalidProof
		}
	}
	params, err := vk.params()
	if err != nil {
		return err
	}
	sc := verifyScratchPool.Get().(*verifyScratch)
	defer verifyScratchPool.Put(sc)

	sc.idx = piop.Index{
		NumVars:           vk.NumVars,
		NbPublic:          vk.NbPublic,
		CommitmentIndexes: vk.CommitmentConstraintIndexes,
		LookupTableVars:   vk.LookupTableVars,
		LookupQueryVars:   vk.EffectiveLookupQueryVars(),
		PairedGate:        vk.PairedGate,
		Digest:            vk.Digest,
	}
	claims, linear, tr, err := piop.VerifyWithScratch(&sc.piopSc, &sc.idx, public, proof.PIOP)
	if err != nil {
		return err
	}
	forms, refs, err := statementWithScratch(sc, claims, linear, tr.Challenge("constraints"), vk.NumVars, numComms, vk.LookupTableVars, vk.EffectiveLookupQueryVars(), vk.PairedGate)
	if err != nil {
		return err
	}
	qcpPolys := (numComms + 3) / 4
	q2Polys := 0
	if vk.PairedGate {
		q2Polys = 1
	}
	expectedPolys := nbPolys + qcpPolys + q2Polys + numComms
	if len(proof.Values) != expectedPolys {
		return ErrInvalidProof
	}
	for _, row := range proof.Values {
		if len(row) != len(forms) {
			return ErrInvalidProof
		}
	}
	// every value the PIOP used must be the opened value of its polynomial
	// at its point (Construction 7.4, decision phase, items 1 and 3), and
	// the merged constraint must hold for the committed pad
	for i, r := range refs {
		if !proof.Values[r.poly][r.form].Equal(&r.value) {
			if i == len(refs)-1 {
				return ErrConstraint
			}

			return ErrEvaluation
		}
	}
	var roots [2 + piop.MaxCommitments]whir.Digest
	var nbPolysArr [2 + piop.MaxCommitments]int
	var saltedArr [2 + piop.MaxCommitments]bool
	roots[0] = vk.Root
	nbPolysArr[0] = 3 + qcpPolys + q2Polys
	saltedArr[0] = false
	for d := range numComms {
		copy(roots[1+d][:], proof.PIOP.BCommits[d])
		nbPolysArr[1+d] = 1
		saltedArr[1+d] = true
	}
	copy(roots[1+numComms][:], proof.PIOP.WCommit)
	nbPolysArr[1+numComms] = 1
	saltedArr[1+numComms] = true
	nbTrees := 2 + numComms

	return whir.VerifyBatchWithLocalTree0(tr, params, roots[:nbTrees], nbPolysArr[:nbTrees], saltedArr[:nbTrees], forms, proof.Values, proof.Opening, vk.getRootCache(params), vk.localTree0)
}
