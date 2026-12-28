/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package whir implements base-field-committed Small-Field WHIR over Goldilocks
// F_p (p = 2^64 - 2^32 + 1) with degree-4 extension F_{p^4} (256.00 bits).
package whir

import (
	"fmt"
	"math"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// logField is log2(|F_{p^4}|) = 4 * log2(2^64 - 2^32 + 1).
const logField = 255.99999999865604

// maxLogDomain is the largest RS evaluation domain supported (Goldilocks has
// 2-adicity 32; cap at 26 matching BN254 WHIR resource bounds).
const maxLogDomain = 26

// ExtDegree is the extension degree [F_{p^4} : F_p].
const ExtDegree = 4

// MaxFinalVars is the maximum supported early-stopping threshold m_M for the
// final polynomial sent in clear (2^MaxFinalVars = 256 E4 elements).
const MaxFinalVars = 8

// MaxRound0PoWBits is the maximum supported Round-0 proof-of-work grinding
// difficulty in bits (Grover-safe PQ budget: w/2 bits).
const MaxRound0PoWBits = 24

// HVZK constants scaled by ExtDegree = 4 relative to prime-field BN254 WHIR:
// every evaluation of a base-field polynomial W ∈ F_p^{4n} at an F_{p^4} point
// reveals 4 F_p-linear equations, so all random-row and slack budgets scale 4x.
const (
	// MinRandomRows is the minimum unwired random rows in columns a, b, c (4 * 1).
	MinRandomRows = 4
	// MinLookupRandomRows is the minimum unwired random rows when native lookups are active (4 * 3).
	MinLookupRandomRows = 12
	// MinPairedRandomRows is the minimum unwired random rows in PairedGate mode (4 * 6).
	MinPairedRandomRows = 24
	// MinHidingSlots is the minimum hiding slots for column-3 blinding (4 * 8).
	MinHidingSlots = 32
	// BlindingSlack bounds F_p-linear equations revealed through blinded col-3
	// coefficients besides opened leaves: 7 E4 evaluations * 4 = 28 <= 64 (4 * 16).
	BlindingSlack = 64
)

// Regime selects the proximity parameter δ and soundness theory.
type Regime int

const (
	// UniqueDecoding: δ = (1 − ρ)/2. Proven sound in the WHIR paper (ePrint 2024/1586).
	UniqueDecoding Regime = iota
	// Johnson: δ = 1 − 1.05·√ρ (η = √ρ/20, WHIR §6.2; MCA from ePrint 2025/2110 & 2025/2051).
	Johnson
	// Capacity: δ = 1 − 1.05·ρ (conjectured list-decoding capacity).
	// BENCHMARK-ONLY: general capacity conjecture was refuted (ePrint 2025/2010, 2025/2046).
	Capacity
)

// String returns the human-readable name of the proximity regime.
func (r Regime) String() string {
	switch r {
	case Johnson:
		return "Johnson"
	case Capacity:
		return "Capacity"
	default:
		return "UniqueDecoding"
	}
}

// Round describes iteration i of WHIR.
type Round struct {
	NumVars   int // m_i
	LogDomain int // log2|L_i|
	Fold      int // k_i
	Queries   int // t_i
	PoWBits   int // optional PoW grinding bits (Round 0 only; PQ-budgeted at PoWBits/2)
}

// LogInvRate is log2(1/ρ_i) = LogDomain − NumVars.
func (r Round) LogInvRate() int { return r.LogDomain - r.NumVars }

// Leaves is the number of Merkle leaves of f_i: 2^(LogDomain - Fold).
func (r Round) Leaves() int { return 1 << (r.LogDomain - r.Fold) }

// Params fixes one instance of Small-Field Goldilocks WHIR.
type Params struct {
	NumVars      int // m = m_0
	LogInvRate   int // log2(1/ρ_0)
	Folding      int // k
	SecurityBits int // λ: every round-by-round error is at most 2^-λ
	Regime       Regime
	Rounds       []Round // i = 0..M-1
	FinalVars    int     // m_M: final polynomial sent in clear
}

// NewParams derives the WHIR schedule with default early stopping (folding - 1).
func NewParams(numVars, logInvRate, folding, securityBits int, regime Regime) (Params, error) {
	return NewParamsWithOptions(numVars, logInvRate, folding, securityBits, regime, 0, 0)
}

// NewParamsWithOptions derives the WHIR schedule with optional early stopping
// (maxFinalVars) and optional Round-0 PQ-budgeted PoW grinding (round0PoWBits).
func NewParamsWithOptions(numVars, logInvRate, folding, securityBits int, regime Regime, maxFinalVars, round0PoWBits int) (Params, error) {
	if round0PoWBits != 0 {
		return Params{}, errors.New("whir: round0PoWBits > 0 is not yet implemented")
	}
	if numVars < 0 || numVars > 26 || logInvRate < 1 || numVars+logInvRate > maxLogDomain ||
		folding < 1 || securityBits < 1 || regime < UniqueDecoding || regime > Capacity ||
		maxFinalVars < 0 || maxFinalVars > MaxFinalVars {
		return Params{}, errors.New("whir: invalid parameters")
	}
	stopAt := folding - 1
	if maxFinalVars > 0 {
		stopAt = maxFinalVars
	}
	p := Params{NumVars: numVars, LogInvRate: logInvRate, Folding: folding, SecurityBits: securityBits, Regime: regime}
	remaining := numVars
	logDomain := numVars + logInvRate
	for i := 0; i == 0 || (remaining > stopAt && remaining >= folding); i++ {
		k := min(folding, remaining)
		r := Round{NumVars: remaining, LogDomain: logDomain, Fold: k}
		effectiveSec := float64(securityBits)
		if i == 0 && round0PoWBits > 0 {
			r.PoWBits = round0PoWBits
			effectiveSec -= float64(round0PoWBits) / 2.0
		}
		r.Queries = int(math.Ceil((effectiveSec + 0.01) / -math.Log2(1-p.delta(r))))
		p.Rounds = append(p.Rounds, r)
		remaining -= k
		logDomain--
	}
	p.FinalVars = remaining
	if err := p.Check(); err != nil {
		return Params{}, err
	}

	return p, nil
}

func (p Params) rate(r Round) float64 { return math.Pow(2, -float64(r.LogInvRate())) }

func (p Params) delta(r Round) float64 {
	rho := p.rate(r)
	switch p.Regime {
	case Johnson:
		return 1 - 1.05*math.Sqrt(rho)
	case Capacity:
		return 1 - 1.05*rho
	default:
		return (1 - rho) / 2
	}
}

func (p Params) logListSize(r Round) float64 {
	switch p.Regime {
	case Johnson:
		return math.Log2(10) + float64(r.LogInvRate())
	case Capacity:
		return math.Log2(20) + float64(r.LogInvRate())
	default:
		return 0
	}
}

func (p Params) logMCA(r Round, vars, s int) float64 {
	rate := float64(r.LogInvRate())
	switch p.Regime {
	case Johnson:
		n := float64(vars) + rate

		return 7*math.Log2(10.5) - math.Log2(3) + 1.5*rate + math.Log2(float64(s-1)) + 2*n - logField
	case Capacity:
		return math.Log2(float64(s-1)) + math.Log2(20) + float64(vars) + 2*rate - logField
	default:
		return math.Log2(float64(s-1)) + float64(vars) + rate - logField
	}
}

// ErrorTerm is one round-by-round soundness error of WHIR Thm 5.2 / Thm 5.6, as log2.
type ErrorTerm struct {
	Name string
	Log2 float64
}

func logAdd(a, b float64) float64 {
	if a < b {
		a, b = b, a
	}

	return a + math.Log2(1+math.Pow(2, b-a))
}

// Errors evaluates every round-by-round error term for a batched opening of
// nbPolys polynomials with nbClaims constraints over F_{p^4}.
func (p Params) Errors(nbClaims, nbPolys int) []ErrorTerm {
	var out []ErrorTerm
	if nbPolys > 1 {
		r0 := p.Rounds[0]
		out = append(out, ErrorTerm{"batch", logAdd(p.logMCA(r0, r0.NumVars, nbPolys), math.Log2(float64(nbPolys-1))+p.logListSize(r0)-logField)})
		out = append(out, ErrorTerm{"commit-out", math.Log2(float64(nbPolys)) + float64(r0.NumVars) + 2*p.logListSize(r0) - 1 - logField})
	}
	if nbClaims > 1 {
		out = append(out, ErrorTerm{"combine", math.Log2(float64(nbClaims-1)) + p.logListSize(p.Rounds[0]) - logField})
	}
	const d = 3
	for i, r := range p.Rounds {
		l := p.logListSize(r)
		if i > 0 {
			prev := p.Rounds[i-1]
			out = append(out, ErrorTerm{fmt.Sprintf("out[%d]", i), float64(r.NumVars) + 2*l - 1 - logField})
			prevL := p.logListSize(prev)
			qErr := float64(prev.Queries) * math.Log2(1-p.delta(prev))
			if prev.PoWBits > 0 {
				qErr -= float64(prev.PoWBits) / 2.0
			}
			shift := logAdd(qErr, prevL+math.Log2(float64(prev.Queries+1))-logField)
			out = append(out, ErrorTerm{fmt.Sprintf("shift[%d]", i), shift})
		}
		for s := 1; s <= r.Fold; s++ {
			fold := logAdd(p.logMCA(r, r.NumVars-s, 2), math.Log2(d)+l-logField)
			out = append(out, ErrorTerm{fmt.Sprintf("fold[%d,%d]", i, s), fold})
		}
	}
	last := p.Rounds[len(p.Rounds)-1]
	lastQErr := float64(last.Queries) * math.Log2(1-p.delta(last))
	if last.PoWBits > 0 {
		lastQErr -= float64(last.PoWBits) / 2.0
	}
	out = append(out, ErrorTerm{"final", lastQErr})

	return out
}

// Check verifies that every round-by-round soundness error is <= 2^(-SecurityBits)
// for up to 16 claims and 16 polynomials.
func (p Params) Check() error {
	if len(p.Rounds) == 0 {
		return errors.New("whir: empty round schedule")
	}
	for _, e := range p.Errors(16, 16) {
		if e.Log2 > -float64(p.SecurityBits) {
			return errors.Errorf("whir: error term %s is 2^%.2f > 2^-%d", e.Name, e.Log2, p.SecurityBits)
		}
	}

	return nil
}

// BasePadSize returns the number of E4 CBIP pad messages for a circuit of 2^mu
// rows without native lookups (matching piop.PadSize on BN254).
func BasePadSize(mu int) int {
	d := mu + 2

	return 4*mu + 2 + 3*d*(d-1)/2 + 6*d + 2*d + 1
}

// PadSize returns the number of base-field F_p pad coordinates in W column 3
// required for 4x-scaled CBIP HVZK over F_{p^4} (without native lookups).
func PadSize(mu int) int {
	return ExtDegree * BasePadSize(mu)
}

// PadSizeWithLookups returns the number of base-field F_p pad coordinates in W
// column 3 when native LogUp-GKR lookups (table 2^kT, queries 2^kQ) are active.
func PadSizeWithLookups(mu, kT, kQ int) int {
	if kT <= 0 {
		return PadSize(mu)
	}
	if kQ <= 0 || kQ > mu {
		kQ = mu
	}
	base := BasePadSize(mu)

	return ExtDegree * (base + 8 +
		3*kQ*(kQ-1)/2 + 10*kQ +
		3*kT*(kT-1)/2 + 10*kT)
}

// Round0Blinding returns the minimum number of contiguous uniform random
// column-3 rows required to statistically blind all Round-0 WHIR leaf openings
// (t_0 * 2^k_0) plus PIOP/OOD/shift linear evaluations (BlindingSlack).
func Round0Blinding(regime Regime, logRate int) (int, error) {
	const (
		folding      = 4
		securityBits = 128
	)
	p, err := NewParams(12, logRate, folding, securityBits, regime)
	if err != nil {
		return 0, err
	}

	return p.Rounds[0].Queries<<p.Rounds[0].Fold + BlindingSlack, nil
}

// MinRows returns the smallest power-of-2 row count 2^mu such that
// 2^mu >= PadSize(mu) + t_0 * 2^k_0 + BlindingSlack (full HVZK margin).
func MinRows(regime Regime, logRate int) (int, int, error) {
	const (
		folding      = 4
		securityBits = 128
	)
	for mu := 1; mu <= 20; mu++ {
		p, err := NewParams(mu+2, logRate, folding, securityBits, regime)
		if err != nil {
			continue
		}
		need := PadSize(mu) + p.Rounds[0].Queries<<p.Rounds[0].Fold + BlindingSlack
		if 1<<mu >= need {
			return mu, 1 << mu, nil
		}
	}

	return 0, 0, errors.New("whir: no valid mu <= 20 satisfies HVZK MinRows")
}
