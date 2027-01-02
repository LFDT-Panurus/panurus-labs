// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package fri implements Binius64+1's exact integer FRI query calculation, deterministic
// dynamic-programming folding schedule optimizer, and FRI fold/query verifiers.
package fri

import (
	"math/big"
	"math/bits"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// OracleSpec describes one input oracle submitted to BaseFold/FRI.
type OracleSpec struct {
	Len  int
	IsZK bool
}

// LogMsgLen returns ceil(log2(Len)), with 0 for Len <= 1.
func (s OracleSpec) LogMsgLen() int {
	return log2Ceil(s.Len)
}

// CodewordSpec describes how an input oracle is batched and lifted into the first FRI round.
type CodewordSpec struct {
	LogEarlyBatchSize int
	LogLaterBatchSize int
	LogLift           int
}

// LogBatchSize returns LogEarlyBatchSize + LogLaterBatchSize.
func (c CodewordSpec) LogBatchSize() int {
	return c.LogEarlyBatchSize + c.LogLaterBatchSize
}

// Params holds the complete FRI configuration for a batch of input oracles.
type Params struct {
	LogDim         int // reduced RS dimension (log2)
	LogInvRate     int
	InputOracles   []CodewordSpec
	FoldArities    []int
	LogTerminalDim int
	MaxLogMsgLen   int
	LogNOracles    int
	NTestQueries   int
}

// IndexBits returns LogDim + LogInvRate (the log length of the first-round RS codeword).
func (p *Params) IndexBits() int { return p.LogDim + p.LogInvRate }

// LogDomainSize returns LogDim + LogInvRate (matching ReedSolomonCode::log_len).
func (p *Params) LogDomainSize() int { return p.LogDim + p.LogInvRate }

// NFinalChallenges returns LogTerminalDim.
func (p *Params) NFinalChallenges() int { return p.LogTerminalDim }

// NOracles returns len(FoldArities) + 1 (one commitment per fold round plus terminal).
func (p *Params) NOracles() int { return len(p.FoldArities) + 1 }

// LogMsgLen returns MaxLogMsgLen + LogNOracles (= NFoldRounds).
func (p *Params) LogMsgLen() int { return p.MaxLogMsgLen + p.LogNOracles }

// NFoldRounds returns total fold challenges across batching, folding, and terminal rounds.
func (p *Params) NFoldRounds() int { return p.LogMsgLen() }

// LogBatchSize returns LogMsgLen() - LogDim.
func (p *Params) LogBatchSize() int { return p.LogMsgLen() - p.LogDim }

// CalculateNTestQueries computes the exact minimum number of FRI test queries q >= 0 such that
// ((1 + 2^(-logInvRate)) / 2)^q <= 2^(-securityBits), i.e.:
//
//	(2^logInvRate + 1)^q <= 2^(q*(logInvRate + 1) - securityBits)
//
// Uses exact arbitrary-precision integer arithmetic (math/big) with zero floating-point rounding,
// matching crates/iop/src/fri/common.rs::calculate_n_test_queries.
func CalculateNTestQueries(securityBits, logInvRate int) (int, error) {
	if securityBits < 0 || securityBits > 512 {
		return 0, errors.Errorf("binius64/fri: invalid securityBits %d", securityBits)
	}
	if logInvRate < 1 || logInvRate > 16 {
		return 0, errors.Errorf("binius64/fri: invalid logInvRate %d", logInvRate)
	}
	if securityBits == 0 {
		return 0, nil
	}
	base := big.NewInt((int64(1) << uint(logInvRate)) + 1)
	lhs := big.NewInt(1)
	rhs := new(big.Int)
	one := big.NewInt(1)
	for q := 1; q <= 4096; q++ {
		lhs.Mul(lhs, base)
		exp := q*(logInvRate+1) - securityBits
		if exp < 0 {
			continue
		}
		rhs.Lsh(one, uint(exp))
		if lhs.Cmp(rhs) <= 0 {
			return q, nil
		}
	}

	return 0, errors.Errorf("binius64/fri: query count exceeded cap for securityBits=%d logInvRate=%d", securityBits, logInvRate)
}

func log2Ceil(n int) int {
	if n <= 1 {
		return 0
	}

	return bits.Len(uint(n - 1))
}

func optimalVerifyLayer(nQueries, treeDepth int) int {
	if nQueries == 0 {
		return 0
	}
	d := log2Ceil(nQueries)
	if d > treeDepth {
		return treeDepth
	}

	return d
}

func merkleProofSizeBytes(logNLeaves, nQueries, layerDepth int) int {
	const digestBytes = 32

	return ((logNLeaves-layerDepth)*nQueries + (1 << uint(layerDepth))) * digestBytes
}

func computeLayerReductionSize(logCodeLen, arity, nTestQueries int) int {
	const elemBytes = 16
	leavesSize := (elemBytes << uint(arity)) * nTestQueries
	logNCosets := logCodeLen - arity
	optLayer := optimalVerifyLayer(nTestQueries, logNCosets)
	merkleSize := merkleProofSizeBytes(logNCosets, nTestQueries, optLayer)

	return leavesSize + merkleSize
}

type dpEntry struct {
	proofSize int
	hasArity  bool
	arity     int
}

func computeOptimalArities(maxLogMsgLen, logInvRate, nTestQueries int) []dpEntry {
	const elemBytes = 16
	minSizes := make([]dpEntry, maxLogMsgLen+1)
	for i := 0; i <= maxLogMsgLen; i++ {
		logCodeLen := i + logInvRate
		best := dpEntry{
			proofSize: elemBytes << uint(logCodeLen),
			hasArity:  false,
		}
		// min_concave over arity = 1..=i (keeps later argument on ties, stops on strict increase).
		if i >= 1 {
			bestA := 1
			bestCost := computeLayerReductionSize(logCodeLen, 1, nTestQueries) + minSizes[i-1].proofSize
			for a := 2; a <= i; a++ {
				cost := computeLayerReductionSize(logCodeLen, a, nTestQueries) + minSizes[i-a].proofSize
				if cost <= bestCost {
					bestA = a
					bestCost = cost
				} else {
					break
				}
			}
			if bestCost < best.proofSize {
				best = dpEntry{
					proofSize: bestCost,
					hasArity:  true,
					arity:     bestA,
				}
			}
		}
		minSizes[i] = best
	}

	return minSizes
}

// OptimalForBatch computes the deterministic FRI parameters and folding arities minimizing proof
// size for the given batch of round oracles, matching crates/iop/src/fri/common.rs::FRIParams::optimal_for_batch.
func OptimalForBatch(oracles []OracleSpec, logInvRate, nTestQueries int) (*Params, error) {
	if len(oracles) == 0 {
		return nil, errors.New("binius64/fri: OptimalForBatch requires at least one oracle")
	}

	type committedSpec struct {
		logMsgLen int
		fixed     bool
		batchSize int
	}
	committed := make([]committedSpec, len(oracles))
	minReduced := 0
	maxReduced := 0
	maxLogMsgLen := 0
	for i, o := range oracles {
		l := o.LogMsgLen()
		if l > maxLogMsgLen {
			maxLogMsgLen = l
		}
		if o.IsZK {
			cLen := l + 1
			committed[i] = committedSpec{logMsgLen: cLen, fixed: true, batchSize: 1}
			if cLen-1 > minReduced {
				minReduced = cLen - 1
			}
		} else {
			committed[i] = committedSpec{logMsgLen: l, fixed: false}
			if l > maxReduced {
				maxReduced = l
			}
		}
	}
	if minReduced > maxReduced {
		maxReduced = minReduced
	}

	minSizes := computeOptimalArities(maxReduced, logInvRate, nTestQueries)

	// min_concave over reduced_log_dim descending from maxReduced down to minReduced.
	bestDim := maxReduced
	evalDim := func(dim int) int {
		nonFixed := 0
		for _, c := range committed {
			if !c.fixed {
				arity := 0
				if c.logMsgLen > dim {
					arity = c.logMsgLen - dim
				}
				nonFixed += computeLayerReductionSize(c.logMsgLen+logInvRate, arity, nTestQueries)
			}
		}

		return nonFixed + minSizes[dim].proofSize
	}
	bestCost := evalDim(maxReduced)
	for dim := maxReduced - 1; dim >= minReduced; dim-- {
		cost := evalDim(dim)
		if cost <= bestCost {
			bestDim = dim
			bestCost = cost
		} else {
			break
		}
	}

	var foldArities []int
	cur := bestDim
	for minSizes[cur].hasArity {
		a := minSizes[cur].arity
		foldArities = append(foldArities, a)
		cur -= a
	}
	logTerminalDim := cur

	// Build CodewordSpecs matching choose_codeword_specs_for_oracles.
	inputOracles := make([]CodewordSpec, len(oracles))
	for i, o := range oracles {
		c := committed[i]
		logBatch := c.batchSize
		if !c.fixed {
			if c.logMsgLen > bestDim {
				logBatch = c.logMsgLen - bestDim
			} else {
				logBatch = 0
			}
		}
		dim := c.logMsgLen - logBatch
		lift := bestDim - dim
		if o.IsZK {
			inputOracles[i] = CodewordSpec{
				LogEarlyBatchSize: logBatch,
				LogLaterBatchSize: 0,
				LogLift:           lift,
			}
		} else {
			inputOracles[i] = CodewordSpec{
				LogEarlyBatchSize: 0,
				LogLaterBatchSize: logBatch,
				LogLift:           lift,
			}
		}
	}

	maxEarly, maxLater := 0, 0
	for _, spec := range inputOracles {
		if spec.LogEarlyBatchSize > maxEarly {
			maxEarly = spec.LogEarlyBatchSize
		}
		if spec.LogLaterBatchSize > maxLater {
			maxLater = spec.LogLaterBatchSize
		}
	}

	return &Params{
		LogDim:         bestDim,
		LogInvRate:     logInvRate,
		InputOracles:   inputOracles,
		FoldArities:    foldArities,
		LogTerminalDim: logTerminalDim,
		MaxLogMsgLen:   bestDim + maxEarly + maxLater,
		LogNOracles:    log2Ceil(len(oracles)),
		NTestQueries:   nTestQueries,
	}, nil
}
