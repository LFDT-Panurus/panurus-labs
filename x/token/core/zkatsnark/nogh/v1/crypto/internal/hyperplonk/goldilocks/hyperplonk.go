/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package goldilocks implements optional, transparent, post-quantum-secure
// Small-Field HyperPlonk + WHIR over the Goldilocks prime field
// F_p (p = 2^64 - 2^32 + 1) with degree-4 extension F_{p^4} (256.00 bits).
package goldilocks

import (
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"sync"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/scs"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// Default and supported WHIR parameters.
const (
	DefaultLogInvRate   = 2
	MinLogInvRate       = 1
	MaxLogInvRate       = 3
	DefaultMaxFinalVars = 6
	folding             = 4
	securityBits        = 128
)

// Regime selects the WHIR proximity regime.
type Regime = whir.Regime

// SparseR1CS is the compiled Goldilocks PLONKish constraint system.
type SparseR1CS = scs.SparseR1CS

// Vector is a slice of Goldilocks base-field elements.
type Vector = scs.Vector

// VectorWitness implements gnark's witness.Witness over Goldilocks.
type VectorWitness = scs.VectorWitness

// HintOverride maps a solver.HintID to a custom hint function.
type HintOverride = scs.HintOverride

// Compile compiles a frontend.Circuit over Goldilocks using gnark's
// frontend.CompileGeneric[constraint.U64W1] with zero gnark fork.
func Compile(circuit frontend.Circuit, opts ...frontend.CompileOption) (*SparseR1CS, error) {
	return scs.Compile(circuit, opts...)
}

// NewWitness constructs a Goldilocks VectorWitness from vec (len == nbPublic + nbSecret).
func NewWitness(nbPublic, nbSecret int, vec Vector) (*VectorWitness, error) {
	return scs.NewWitness(nbPublic, nbSecret, vec)
}

const (
	// UniqueDecoding is proven sound in the WHIR paper (ePrint 2024/1586).
	UniqueDecoding = whir.UniqueDecoding
	// Johnson uses the Johnson list-decoding bound (ePrint 2025/2110, 2025/2051).
	Johnson = whir.Johnson
	// Capacity is benchmark-only (conjecture refuted in general).
	Capacity = whir.Capacity
)

const (
	polyQ = iota
	polyC
	polyS
	polyL // only present when LookupTableVars > 0
)

func prePolyCount(hasLookups, pairedGate bool) int {
	n := 3
	if hasLookups {
		n++
	}
	if pairedGate {
		n++
	}

	return n
}

func polyQ2Index(hasLookups bool) int {
	if hasLookups {
		return 4
	}

	return 3
}

func polyWIndex(hasLookups, pairedGate bool) int {
	return prePolyCount(hasLookups, pairedGate)
}

func totalPolys(hasLookups, pairedGate bool) int {
	return prePolyCount(hasLookups, pairedGate) + 1
}

var (
	// ErrInvalidKey is returned for malformed or inconsistent proving/verifying keys.
	ErrInvalidKey = errors.New("goldilocks/hyperplonk: invalid key")
	// ErrInvalidProof is returned for malformed or rejected proofs.
	ErrInvalidProof = errors.New("goldilocks/hyperplonk: invalid proof")
	// ErrEvaluation is returned when an opened evaluation disagrees with a PIOP claim.
	ErrEvaluation = errors.New("goldilocks/hyperplonk: evaluation mismatch")
	// ErrConstraint is returned when the committed CBIP pad fails linear constraints.
	ErrConstraint = errors.New("goldilocks/hyperplonk: pad constraint failed")
)

// SetupOptions configures SetupWithOptions.
type SetupOptions struct {
	Regime       Regime
	LogInvRate   int                // 0 selects DefaultLogInvRate (2)
	MaxFinalVars int                // 0 selects DefaultMaxFinalVars (6)
	LookupSpec   *nativelookup.Spec // optional Native LogUp-GKR lookup spec
}

// VerifyingKey holds the transparent, domain-separated verifying key for
// Goldilocks HyperPlonk + WHIR.
type VerifyingKey struct {
	NumVars         int
	NbPublic        int
	LookupQueryVars int
	LookupTableVars int
	PairedGate      bool
	Regime          Regime
	LogInvRate      int
	MaxFinalVars    int
	Circuit         [sha256.Size]byte
	Root            whir.Digest
	Digest          [sha256.Size]byte
}

// ProvingKey holds the preprocessed index and base-field WHIR commitment.
type ProvingKey struct {
	Vk        *VerifyingKey
	index     *piop.Index
	committed *whir.CommittedBase
}

// Proof is a Goldilocks HyperPlonk + WHIR proof.
type Proof struct {
	PIOP    *piop.Proof
	Values  [][]e4.E4 // [nbPolys][nbForms]
	Opening *whir.Proof
}

func (vk *VerifyingKey) effectiveLogInvRate() int {
	if vk.LogInvRate == 0 {
		return DefaultLogInvRate
	}

	return vk.LogInvRate
}

// EffectiveLogInvRate returns the active WHIR log2 inverse rate for vk,
// defaulting to DefaultLogInvRate when LogInvRate is 0.
func (vk *VerifyingKey) EffectiveLogInvRate() int {
	return vk.effectiveLogInvRate()
}

func (vk *VerifyingKey) effectiveMaxFinalVars() int {
	if vk.MaxFinalVars == 0 {
		return DefaultMaxFinalVars
	}

	return vk.MaxFinalVars
}

func (vk *VerifyingKey) validate() error {
	if vk == nil || vk.NumVars <= 0 || vk.NumVars > piop.MaxLogSize ||
		vk.NbPublic < 0 || vk.NbPublic > (1<<vk.NumVars) ||
		vk.LookupQueryVars < 0 || vk.LookupQueryVars > vk.NumVars ||
		vk.LookupTableVars < 0 || vk.LookupTableVars >= vk.NumVars ||
		(vk.LookupQueryVars == 0) != (vk.LookupTableVars == 0) ||
		(vk.PairedGate && vk.LookupTableVars == 0) ||
		vk.Regime < UniqueDecoding || vk.Regime > Capacity ||
		vk.effectiveLogInvRate() < MinLogInvRate || vk.effectiveLogInvRate() > MaxLogInvRate ||
		vk.effectiveMaxFinalVars() <= 0 || vk.effectiveMaxFinalVars() > whir.MaxFinalVars {
		return ErrInvalidKey
	}
	n := 1 << vk.NumVars
	if vk.LookupTableVars == 0 {
		if n < whir.PadSize(vk.NumVars)+whir.MinRandomRows {
			return ErrInvalidKey
		}
	} else {
		minColRand := whir.MinLookupRandomRows
		if vk.PairedGate {
			minColRand = whir.MinPairedRandomRows
		}
		padCoords := whir.PadSizeWithLookups(vk.NumVars, vk.LookupTableVars, vk.LookupQueryVars)
		if padCoords+minColRand+(1<<vk.LookupTableVars) > n {
			return ErrInvalidKey
		}
	}

	return nil
}

func (vk *VerifyingKey) params() (whir.Params, error) {
	return whir.NewParamsWithOptions(
		vk.NumVars+2,
		vk.effectiveLogInvRate(),
		folding,
		securityBits,
		vk.Regime,
		vk.effectiveMaxFinalVars(),
		0,
	)
}

func (vk *VerifyingKey) computeDigest() [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("goldilocks-hyperplonk-vk/v1"))
	var u64 [8]byte
	pairedInt := 0
	if vk.PairedGate {
		pairedInt = 1
	}
	for _, v := range []int{
		vk.NumVars, vk.NbPublic, vk.LookupQueryVars, vk.LookupTableVars, pairedInt,
		int(vk.Regime),
		vk.effectiveLogInvRate(), vk.effectiveMaxFinalVars(),
		folding, securityBits,
	} {
		binary.BigEndian.PutUint64(u64[:], uint64(v)) //nolint:gosec // bounded non-negative
		h.Write(u64[:])
	}
	h.Write(vk.Circuit[:])
	h.Write(vk.Root[:])
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))

	return out
}

// Bounded RootCache store for verified VK Merkle trees (matches BN254).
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
	rc = whir.NewRootCache(vk.Root, key.leaves)
	rootCacheStore.entries[key] = rc
	rootCacheStore.order = append(rootCacheStore.order, key)

	return rc
}

// SetupWithOptions transparently preprocesses spr into a Goldilocks ProvingKey
// and VerifyingKey.
func SetupWithOptions(spr *scs.SparseR1CS, opts SetupOptions) (*ProvingKey, *VerifyingKey, error) {
	if spr == nil {
		return nil, nil, ErrInvalidKey
	}
	logRate := opts.LogInvRate
	if logRate == 0 {
		logRate = DefaultLogInvRate
	}
	if logRate < MinLogInvRate || logRate > MaxLogInvRate {
		return nil, nil, errors.Wrapf(ErrInvalidKey, "invalid logInvRate %d", logRate)
	}
	maxFinal := opts.MaxFinalVars
	if maxFinal == 0 {
		maxFinal = DefaultMaxFinalVars
	}
	if maxFinal < 0 || maxFinal > whir.MaxFinalVars {
		return nil, nil, errors.Wrapf(ErrInvalidKey, "invalid maxFinalVars %d", maxFinal)
	}

	_, minRows, err := whir.MinRows(opts.Regime, logRate)
	if err != nil {
		return nil, nil, err
	}
	col3Blinding, err := whir.Round0Blinding(opts.Regime, logRate)
	if err != nil {
		return nil, nil, err
	}
	idx, err := piop.NewIndexWithLookupAndBlinding(spr, opts.LookupSpec, minRows, col3Blinding)
	if err != nil {
		return nil, nil, err
	}

	vk := &VerifyingKey{
		NumVars:         idx.NumVars,
		NbPublic:        idx.NbPublic,
		LookupQueryVars: idx.LookupQueryVars,
		LookupTableVars: idx.LookupTableVars,
		PairedGate:      idx.PairedGate,
		Regime:          opts.Regime,
		LogInvRate:      logRate,
		MaxFinalVars:    maxFinal,
		Circuit:         idx.Digest,
	}
	params, err := vk.params()
	if err != nil {
		return nil, nil, err
	}

	// Build column-major base-field preprocessed tables Q, C, S (and L, Q2
	// when enabled), so pos = col*n + row puts col in the top 2 bits [mu, mu+1].
	n := 1 << idx.NumVars
	q := make([]fr.Element, 4*n)
	c := make([]fr.Element, 4*n)
	s := make([]fr.Element, 4*n)
	var l, q2 []fr.Element
	if idx.HasLookups() {
		l = make([]fr.Element, 4*n)
	}
	if idx.PairedGate {
		q2 = make([]fr.Element, 4*n)
	}
	copy(q[0:n], idx.QL)
	copy(q[n:2*n], idx.QR)
	copy(q[2*n:3*n], idx.QM)
	copy(q[3*n:4*n], idx.QO)
	copy(c[0:n], idx.QC)
	if idx.HasLookups() {
		copy(c[n:2*n], idx.QTbl)
		copy(c[2*n:3*n], idx.QActive)
		copy(c[3*n:4*n], idx.LTbl)
		copy(l[0:n], idx.LKey)
		copy(l[n:2*n], idx.LVal)
	}
	if idx.PairedGate {
		copy(q2[0:n], idx.QLA)
		copy(q2[n:2*n], idx.QRB)
		copy(q2[2*n:3*n], idx.QOC)
		copy(q2[3*n:4*n], idx.QD)
	}
	copy(s, idx.Sigma)

	preTables := [][]fr.Element{q, c, s}
	if idx.HasLookups() {
		preTables = append(preTables, l)
	}
	if idx.PairedGate {
		preTables = append(preTables, q2)
	}
	committed, err := whir.CommitBase(params, preTables...)
	if err != nil {
		return nil, nil, err
	}
	vk.Root = committed.Root
	vk.Digest = vk.computeDigest()

	pk := &ProvingKey{
		Vk:        vk,
		index:     idx,
		committed: committed,
	}

	return pk, vk, nil
}

type claimRef struct {
	poly, form int
	value      e4.E4
}

// e4Basis returns the 4 basis elements [1, u, v, u*v] of F_{p^4} over F_p.
func e4Basis() [e4.Degree]e4.E4 {
	var basis [e4.Degree]e4.E4
	basis[0].B0.A0.SetOne() // 1
	basis[1].B0.A1.SetOne() // u
	basis[2].B1.A0.SetOne() // v
	basis[3].B1.A1.SetOne() // u*v

	return basis
}

func appendColBits(r []e4.E4, col int) []e4.E4 {
	out := make([]e4.E4, len(r)+2)
	copy(out, r)
	if col&1 != 0 {
		out[len(r)].SetOne()
	}
	if (col>>1)&1 != 0 {
		out[len(r)+1].SetOne()
	}

	return out
}

func samePoint(a, b []e4.E4) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(&b[i]) {
			return false
		}
	}

	return true
}

func buildStatement(claims []piop.Claim, linear []piop.Affine, rho e4.E4, mu, kQ, kT int, pairedGate bool) ([]whir.Form, []claimRef, error) {
	hasLookups := kT > 0
	pW := polyWIndex(hasLookups, pairedGate)
	pQ2 := polyQ2Index(hasLookups)
	var points [][]e4.E4
	var refs []claimRef
	for _, cl := range claims {
		var poly int
		var pt []e4.E4
		switch cl.Oracle {
		case piop.OracleQL, piop.OracleQR, piop.OracleQM, piop.OracleQO:
			poly = polyQ
			pt = appendColBits(cl.Point, int(cl.Oracle))
		case piop.OracleQLA, piop.OracleQRB, piop.OracleQOC, piop.OracleQD:
			if !pairedGate {
				return nil, nil, ErrInvalidProof
			}
			poly = pQ2
			pt = appendColBits(cl.Point, int(cl.Oracle-piop.OracleQLA))
		case piop.OracleQC:
			poly = polyC
			pt = appendColBits(cl.Point, 0)
		case piop.OracleQTbl:
			if !hasLookups {
				return nil, nil, ErrInvalidProof
			}
			poly = polyC
			pt = appendColBits(cl.Point, 1)
		case piop.OracleQActive:
			if !hasLookups {
				return nil, nil, ErrInvalidProof
			}
			poly = polyC
			pt = appendColBits(cl.Point, 2)
		case piop.OracleLTbl:
			if !hasLookups {
				return nil, nil, ErrInvalidProof
			}
			poly = polyC
			pt = appendColBits(cl.Point, 3)
		case piop.OracleLKey:
			if !hasLookups {
				return nil, nil, ErrInvalidProof
			}
			poly = polyL
			pt = appendColBits(cl.Point, 0)
		case piop.OracleLVal:
			if !hasLookups {
				return nil, nil, ErrInvalidProof
			}
			poly = polyL
			pt = appendColBits(cl.Point, 1)
		case piop.OracleSigma:
			poly = polyS
			pt = cl.Point
		case piop.OracleW:
			poly = pW
			pt = cl.Point
		default:
			return nil, nil, ErrInvalidProof
		}
		k := -1
		for i, existing := range points {
			if samePoint(existing, pt) {
				k = i

				break
			}
		}
		if k < 0 {
			k = len(points)
			points = append(points, pt)
		}
		refs = append(refs, claimRef{poly: poly, form: k, value: cl.Value})
	}

	forms := make([]whir.Form, len(points), len(points)+1)
	for i, pt := range points {
		forms[i] = whir.At(pt)
	}

	// Merge all E4 CBIP linear constraints with powers of rho into one sparse
	// AtIndex whir.Form on base-field W column 3 (4 base coords per E4 pad msg).
	nbMsgs := whir.BasePadSize(mu)
	if hasLookups {
		nbMsgs = whir.PadSizeWithLookups(mu, kT, kQ) / e4.Degree
	}
	mergedT := make([]e4.E4, nbMsgs)
	var mergedC, tmp e4.E4
	pow := e4.One()
	for _, l := range linear {
		tmp.Mul(&l.C, &pow)
		mergedC.Add(&mergedC, &tmp)
		for _, tm := range l.Terms {
			if tm.Idx < 0 || tm.Idx >= nbMsgs {
				return nil, nil, ErrInvalidProof
			}
			tmp.Mul(&tm.Coef, &pow)
			mergedT[tm.Idx].Add(&mergedT[tm.Idx], &tmp)
		}
		pow.Mul(&pow, &rho)
	}

	n := 1 << mu
	basis := e4Basis()
	var padForm whir.Form
	for k := range mergedT {
		if mergedT[k].IsZero() {
			continue
		}
		for c := range e4.Degree {
			var coef e4.E4
			coef.Mul(&mergedT[k], &basis[c])
			row := piop.PadRowFor(mu, hasLookups, 4*k+c)
			padForm = append(padForm, whir.Term{
				Coef:    coef,
				Index:   3*n + row,
				AtIndex: true,
			})
		}
	}
	if len(padForm) == 0 {
		return nil, nil, ErrInvalidProof
	}
	var want e4.E4
	want.Neg(&mergedC)
	refs = append(refs, claimRef{poly: pW, form: len(forms), value: want})
	forms = append(forms, padForm)

	return forms, refs, nil
}

// Prove generates a transparent HVZK Goldilocks HyperPlonk + WHIR proof for
// fullWitness (public || secret). Secret intermediate buffers are wiped on return.
func Prove(spr *scs.SparseR1CS, pk *ProvingKey, fullWitness []fr.Element, overrides scs.HintOverride) (*Proof, error) {
	if spr == nil || pk == nil || pk.Vk == nil || pk.index == nil {
		return nil, ErrInvalidKey
	}
	if len(fullWitness) != spr.NbPublic+spr.NbSecret {
		return nil, piop.ErrPublicInputs
	}
	par.Enter()
	defer par.Leave()
	params, err := pk.Vk.params()
	if err != nil {
		return nil, err
	}

	values := make([]fr.Element, spr.NbWires())
	defer clear(values)
	effOverrides := overrides
	if pk.index.HasLookups() {
		merged := make(scs.HintOverride, len(overrides)+1)
		maps.Copy(merged, overrides)
		merged[solver.GetHintID(nativelookup.NativeLookupHintPlaceholder)] = nativelookup.MakeSolverHint(pk.index.LookupSpec)
		effOverrides = merged
	}
	if err := spr.SolveValues(values, fullWitness, effOverrides); err != nil {
		return nil, err
	}

	wCol := whir.GetBaseSlab(pk.Vk.NumVars + 2)
	defer whir.PutBaseSlab(wCol, pk.Vk.NumVars+2)

	pad, err := pk.index.WiresFromValues(wCol, values)
	if err != nil {
		return nil, err
	}
	defer clear(pad)

	wCommitted, err := whir.CommitBaseSalted(params, wCol)
	if err != nil {
		return nil, err
	}
	defer wCommitted.Release()

	mask, err := whir.SampleAndCommitMask(params)
	if err != nil {
		return nil, err
	}
	defer mask.Release()

	m := params.NumVars
	public := fullWitness[:pk.Vk.NbPublic]
	pProof, claims, linear, tr, err := piop.Prove(
		pk.index,
		pk.Vk.Digest,
		public,
		wCol,
		pad,
		wCommitted.Root,
		func(z e4.E4) e4.E4 { return whir.EvalMultiLinBase(wCol, whir.Pow(z, m)) },
	)
	if err != nil {
		return nil, err
	}

	rho := tr.Challenge("constraints")
	forms, _, err := buildStatement(claims, linear, rho, pk.Vk.NumVars, pk.Vk.LookupQueryVars, pk.Vk.LookupTableVars, pk.Vk.PairedGate)
	if err != nil {
		return nil, err
	}

	committed := []*whir.CommittedBase{pk.committed, wCommitted}
	evalValues, maskValues := whir.EvaluationsWithMask(committed, mask, forms)
	opening, err := whir.OpenBatchWithMask(tr, params, committed, forms, evalValues, maskValues, mask)
	if err != nil {
		return nil, err
	}

	return &Proof{
		PIOP:    pProof,
		Values:  evalValues,
		Opening: opening,
	}, nil
}

// Verify verifies a Goldilocks HyperPlonk + WHIR proof against vk and public inputs.
func Verify(proof *Proof, vk *VerifyingKey, public []fr.Element) error {
	if err := vk.validate(); err != nil || vk.Digest != vk.computeDigest() {
		return ErrInvalidKey
	}
	if proof == nil || proof.PIOP == nil || proof.Opening == nil {
		return ErrInvalidProof
	}
	params, err := vk.params()
	if err != nil {
		return err
	}

	claims, linear, tr, err := piop.Verify(vk.NumVars, vk.NbPublic, vk.LookupQueryVars, vk.LookupTableVars, vk.PairedGate, vk.Digest, public, proof.PIOP)
	if err != nil {
		return err
	}
	rho := tr.Challenge("constraints")
	forms, refs, err := buildStatement(claims, linear, rho, vk.NumVars, vk.LookupQueryVars, vk.LookupTableVars, vk.PairedGate)
	if err != nil {
		return err
	}
	hasLookups := vk.LookupTableVars > 0
	if len(proof.Values) != totalPolys(hasLookups, vk.PairedGate) {
		return ErrInvalidProof
	}
	for _, row := range proof.Values {
		if len(row) != len(forms) {
			return ErrInvalidProof
		}
	}
	for i, r := range refs {
		if !proof.Values[r.poly][r.form].Equal(&r.value) {
			if i == len(refs)-1 {
				return ErrConstraint
			}

			return ErrEvaluation
		}
	}

	roots := []whir.Digest{vk.Root, proof.PIOP.WCommit}
	nbPolysArr := []int{prePolyCount(hasLookups, vk.PairedGate), 1}
	saltedArr := []bool{false, true}

	return whir.VerifyBatchWithCache(tr, params, roots, nbPolysArr, saltedArr, forms, proof.Values, proof.Opening, vk.getRootCache(params))
}
