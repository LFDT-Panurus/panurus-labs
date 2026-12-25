/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"fmt"
	"math"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// log2 of the bn254 scalar field size.
const logField = 253.59669135500215

// MaxFinalVars is the maximum supported early-stopping threshold m_M for the
// final polynomial sent in clear (2^MaxFinalVars = 256 field elements,
// matching maxFinal in proof marshaling).
const MaxFinalVars = 8

// MaxRound0PoWBits is the maximum supported Round-0 proof-of-work grinding
// difficulty in bits. Under post-quantum (Grover) budgeting, w bits of PoW
// contribute w/2 bits of query soundness.
const MaxRound0PoWBits = 24

// Regime selects the proximity parameter δ and with it the soundness theory
// (see docs/drivers/zkatsnark.md, "WHIR Small-Field 128-Bit Soundness").
type Regime int

const (
	// UniqueDecoding: δ = (1 − ρ)/2. Mutual correlated agreement is proven
	// in the WHIR paper (ePrint 2024/1586, Lemma 4.10, Cor. 4.11); lists
	// have size 1.
	UniqueDecoding Regime = iota
	// Johnson: δ = 1 − 1.05·√ρ (η = √ρ/20, WHIR §6.2). Mutual correlated
	// agreement from ePrint 2025/2110, Thm 2 (multiplicity 10); list size
	// 1/(2η√ρ) = 10/ρ by the Johnson bound (WHIR Thm 4.3). Preprint results.
	Johnson
	// Capacity: δ = 1 − 1.05·ρ (η = ρ/20, conjectured list-decoding capacity,
	// BCIKS20 Conj. 8.4 / WHIR §6.2). Conjectured list size ℓ = 1/η = 20/ρ and
	// linear MCA error (s − 1)·20·n/(ρ·|F|). BENCHMARK-ONLY: the general
	// capacity conjecture was refuted (ePrint 2025/2010, 2025/2046; ECCC
	// 2026/237) and this exact formula is unverified even under large-char
	// partial bounds (ePrint 2026/2056). Do not use in production.
	Capacity
)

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

// Round describes iteration i of the protocol: the oracle f_i, a codeword of
// RS[F, L_i, m_i], the number of sumcheck/folding rounds k_i applied to it,
// and the number t_i of queries made to it.
type Round struct {
	NumVars   int // m_i
	LogDomain int // log₂|L_i|
	Fold      int // k_i
	Queries   int // t_i
	PoWBits   int // optional PoW grinding bits (Round 0 only; PQ-budgeted at PoWBits/2)
}

// LogInvRate is log₂(1/ρ_i) = LogDomain − NumVars.
func (r Round) LogInvRate() int { return r.LogDomain - r.NumVars }

// Leaves is the number of Merkle leaves of f_i: one per point of L_i^(2^k_i).
func (r Round) Leaves() int { return 1 << (r.LogDomain - r.Fold) }

// Params fixes one instance of WHIR (ePrint 2024/1586, Construction 5.1).
type Params struct {
	NumVars      int // m = m₀
	LogInvRate   int // log₂(1/ρ₀)
	Folding      int // k
	SecurityBits int // λ: every round-by-round error is at most 2^−λ
	Regime       Regime
	Rounds       []Round // i = 0..M−1
	FinalVars    int     // m_M: the final polynomial is sent in clear
}

// NewParams derives the schedule.
//
//   - k₀ = min(k, m); further iterations with k_i = k while at least k
//     variables remain. The rest (fewer than k variables) is sent in clear.
//   - L_i = L_{i−1}², so |L_i| = |L₀|/2^i and the rate drops by 2^(k−1) per
//     iteration (WHIR §2.1).
//   - t_i is the least number of queries with (1 − δ_i)^t ≤ 2^−λ up to the
//     additive term of ε_shift, which Check accounts for exactly.
func NewParams(numVars, logInvRate, folding, securityBits int, regime Regime) (Params, error) {
	return NewParamsWithMaxFinalVars(numVars, logInvRate, folding, securityBits, regime, 0)
}

// NewParamsWithMaxFinalVars derives the WHIR schedule with optional early
// stopping when the remaining number of variables is at most maxFinalVars.
//
// When maxFinalVars == 0, it defaults to folding-1, matching NewParams.
// Otherwise maxFinalVars must lie in [1, MaxFinalVars], and folding stops
// after round 0 as soon as remaining <= maxFinalVars (or remaining < folding).
func NewParamsWithMaxFinalVars(numVars, logInvRate, folding, securityBits int, regime Regime, maxFinalVars int) (Params, error) {
	return NewParamsWithOptions(numVars, logInvRate, folding, securityBits, regime, maxFinalVars, 0)
}

// NewParamsWithOptions derives the WHIR schedule with optional early stopping
// (maxFinalVars) and optional Round-0-only post-quantum-budgeted proof-of-work
// grinding (round0PoWBits in [0, MaxRound0PoWBits]).
//
// Security: round0PoWBits is conservatively budgeted at w/2 bits subtracted
// from the round-by-round (RBR) security target securityBits (preserving at
// least 2^(-securityBits) RBR error under Grover search on the PoW). Note that
// securityBits is the per-round RBR exponent, not the unbounded QROM query
// complexity (~securityBits/2 bits without depth-bounded position binding).
func NewParamsWithOptions(numVars, logInvRate, folding, securityBits int, regime Regime, maxFinalVars, round0PoWBits int) (Params, error) {
	if numVars < 0 || numVars > 26 || logInvRate < 1 || numVars+logInvRate > maxLogDomain ||
		folding < 1 || securityBits < 1 || regime < UniqueDecoding || regime > Capacity ||
		maxFinalVars < 0 || maxFinalVars > MaxFinalVars ||
		round0PoWBits < 0 || round0PoWBits > MaxRound0PoWBits || round0PoWBits >= 2*securityBits {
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
			effectiveSec -= float64(round0PoWBits) / 2.0 // PQ Grover-safe budget
		}
		// the +0.01 leaves room for the additive term ℓ·(t+1)/|F|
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

// delta is δ_i for the codes RS[F, L_i^(2^s), m_i − s], s ≤ k_i. They all
// have rate ρ_i.
//
// Unique decoding: Lemma 4.10 holds for δ < δ_C/2 with δ_C the relative
// minimum distance, which for Reed–Solomon is 1 − ρ + 1/|L| > 1 − ρ. So
// δ = (1 − ρ)/2 lies strictly inside the allowed range (THEORY S10).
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

// logListSize is log₂ of the list size bound ℓ at distance δ_i.
func (p Params) logListSize(r Round) float64 {
	switch p.Regime {
	case Johnson:
		return math.Log2(10) + float64(r.LogInvRate()) // 1/(2η√ρ) = 10/ρ
	case Capacity:
		return math.Log2(20) + float64(r.LogInvRate()) // 1/η = 20/ρ
	default:
		return 0
	}
}

// logMCA is log₂ of err*(C, s, δ) for C = RS[F, L, m'] with rate ρ_i and
// the generator (1, x, …, x^(s−1)): the error of mutual correlated agreement
// for a random combination of s words.
//
//   - Unique decoding: (s − 1)·2^m'/(ρ·|F|) (WHIR Cor. 4.11).
//   - Johnson: (1/|F|)·((10 + 1/2)⁷/(3·ρ^(3/2)))·(s − 1)·n² with n = |L|
//     (ePrint 2025/2051, Def. 9.1, Thm 9.2, multiplicity 10). For s = 2 this
//     is the bound of ePrint 2025/2110, Thm 2.
//   - Capacity: (s − 1)·20·n/(ρ·|F|) = (s − 1)·20·2^m'/(ρ²·|F|) (conjectured
//     list-decoding capacity, BCIKS20 Conj. 8.4 / WHIR §6.2, η = ρ/20).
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

// ErrorTerm is one round-by-round soundness error of WHIR Thm 5.2 (or of
// Thm 5.6 for the combination of constraints), as log₂.
type ErrorTerm struct {
	Name string
	Log2 float64
}

func logAdd(a, b float64) float64 { // log₂(2^a + 2^b)
	if a < b {
		a, b = b, a
	}

	return a + math.Log2(1+math.Pow(2, b-a))
}

// Errors evaluates every error term for a batched opening of nbPolys
// polynomials with nbClaims constraints.
func (p Params) Errors(nbClaims, nbPolys int) []ErrorTerm {
	var out []ErrorTerm
	// Thm 7.5, ε_com: combining the committed words into one,
	// err*(C, s, δ) + (s − 1)·ℓ/|F| (ℓ: list size of the interleaved code,
	// equal to that of the code by Lemma 4.4)
	if nbPolys > 1 {
		r0 := p.Rounds[0]
		out = append(out, ErrorTerm{"batch", logAdd(p.logMCA(r0, r0.NumVars, nbPolys), math.Log2(float64(nbPolys-1))+p.logListSize(r0)-logField)})
		// Thm 7.5, ε_out at commitment time: s·2^m·ℓ²/(2|F|)
		out = append(out, ErrorTerm{"commit-out", math.Log2(float64(nbPolys)) + float64(r0.NumVars) + 2*p.logListSize(r0) - 1 - logField})
	}
	// Thm 5.6: (t − 1)·ℓ/|F|
	if nbClaims > 1 {
		out = append(out, ErrorTerm{"combine", math.Log2(float64(nbClaims-1)) + p.logListSize(p.Rounds[0]) - logField})
	}
	const d = 3 // d* = 1 + deg_Z ŵ + max deg_X ŵ = 3 for linear weights Z·W(X), W multilinear
	for i, r := range p.Rounds {
		l := p.logListSize(r)
		if i > 0 {
			prev := p.Rounds[i-1]
			// ε_out ≤ 2^m_i·ℓ²/(2|F|)
			out = append(out, ErrorTerm{fmt.Sprintf("out[%d]", i), float64(r.NumVars) + 2*l - 1 - logField})
			// ε_shift ≤ 2^(-w/2)·(1 − δ_{i−1})^t_{i−1} + ℓ·(t_{i−1} + 1)/|F|
			q := float64(prev.Queries)*math.Log2(1-p.delta(prev)) - float64(prev.PoWBits)/2.0
			out = append(out, ErrorTerm{fmt.Sprintf("shift[%d]", i), logAdd(q, l+math.Log2(float64(prev.Queries+1))-logField)})
		}
		// ε_fold ≤ d·ℓ/|F| + err*(RS[L_i^(2^s), m_i − s], 2, δ_i), s = 1..k_i
		for s := 1; s <= r.Fold; s++ {
			out = append(out, ErrorTerm{fmt.Sprintf("fold[%d,%d]", i, s), logAdd(math.Log2(d)+l-logField, p.logMCA(r, r.NumVars-s, 2))})
		}
	}
	last := p.Rounds[len(p.Rounds)-1]
	out = append(out, ErrorTerm{"final", float64(last.Queries)*math.Log2(1-p.delta(last)) - float64(last.PoWBits)/2.0})

	return out
}

// Check verifies that every error term is at most 2^−λ and that the schedule
// is consistent.
func (p Params) Check() error {
	if p.SecurityBits < 1 || len(p.Rounds) == 0 {
		return errors.New("whir: inconsistent schedule")
	}
	vars := p.NumVars
	for i, r := range p.Rounds {
		if r.NumVars != vars || r.LogDomain < r.NumVars || r.LogDomain > maxLogDomain ||
			r.Fold < 0 || r.Fold > r.NumVars || r.Queries < 1 {
			return errors.New("whir: inconsistent schedule")
		}
		if i == 0 {
			if r.PoWBits < 0 || r.PoWBits > MaxRound0PoWBits {
				return errors.New("whir: inconsistent schedule")
			}
		} else {
			if r.PoWBits != 0 || r.LogDomain != p.Rounds[i-1].LogDomain-1 {
				return errors.New("whir: inconsistent schedule")
			}
		}
		vars -= r.Fold
	}
	if vars != p.FinalVars {
		return errors.New("whir: inconsistent schedule")
	}
	for _, e := range p.Errors(64, 16) {
		if e.Log2 > -float64(p.SecurityBits) {
			return errors.Errorf("whir: error term %s is 2^%.2f, above 2^-%d", e.Name, e.Log2, p.SecurityBits)
		}
	}

	return nil
}
