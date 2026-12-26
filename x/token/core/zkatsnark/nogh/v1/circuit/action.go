/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit

import (
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
)

// ActionCircuit is the unified, variable-arity SNARK circuit for every
// zkatsnark action (plain issuance, fabtoken-upgrade issuance, ZKAT-DLOG
// upgrade issuance, plain transfer, fabtoken-upgrade transfer, mixed
// ZKAT-DLOG transfer, and redeem).
//
// It is compiled on demand for the exact (snarkInArity, migInArity, outArity)
// shape of the action using PLONK's universal KZG SRS or PLONK-FRI's
// transparent setup, producing a SINGLE proof per action (plus one
// MigrationCircuit proof per ZKAT-DLOG input when migInArity > 0).
//
// Constraint groups:
//  1. ∀i ∈ [0, snarkInArity):
//     CommitmentsIn[i] == NoteCommitment(InValues[i], TokenType, InRandomness[i])
//     InValues[i] ∈ [0, 2^MaxBits)
//  2. ∀k ∈ [0, migInArity):
//     MigValueHashIn[k] == ValueHash(MigValues[k], MigSalts[k])
//     (MigValues[k] ∈ [1, 2^MaxBits) is enforced by the paired MigrationCircuit)
//  3. ∀j ∈ [0, outArity):
//     CommitmentsOut[j] == NoteCommitment(OutValues[j], TokenType, OutRandomness[j])
//     OutValues[j] ∈ [1, 2^MaxBits)
//  4. Conservation: Σ InValues + Σ MigValues + PublicValueDelta == Σ OutValues
//  5. Type commitment (shared TokenType wire enforces homogeneity across all inputs & outputs):
//     TypeCommitment == TypeCommitment(TokenType, TypeRandomness)
//  6. Action binding: ActionHashHi and ActionHashLo are public inputs bound
//     directly into the PLONK / PLONK-FRI Fiat-Shamir transcript and PI(X).
type ActionCircuit struct {
	// Public inputs
	CommitmentsIn    []frontend.Variable `gnark:",public"`
	MigValueHashIn   []frontend.Variable `gnark:",public"`
	CommitmentsOut   []frontend.Variable `gnark:",public"`
	TypeCommitment   frontend.Variable   `gnark:",public"`
	PublicValueDelta frontend.Variable   `gnark:",public"`
	ActionHashHi     frontend.Variable   `gnark:",public"`
	ActionHashLo     frontend.Variable   `gnark:",public"`

	// Private inputs
	InValues       []frontend.Variable
	InRandomness   []frontend.Variable
	MigValues      []frontend.Variable
	MigSalts       []frontend.Variable
	OutValues      []frontend.Variable
	OutRandomness  []frontend.Variable
	TokenType      frontend.Variable
	TypeRandomness frontend.Variable

	// Compile-time parameters
	// MaxBits is the bit-width of the value range constraint. Zero selects
	// params.DefaultMaxBits.
	MaxBits int
	// CommitmentScheme selects the in-circuit hash function for note, value, and
	// type commitments. Empty selects params.DefaultCommitmentScheme ("poseidon2").
	CommitmentScheme string
	// UseLookups enables LogUp lookup tables (api.Commit / BSB22) for supported
	// in-circuit hash functions such as SHA-256.
	UseLookups bool
	// NativeLookup, when non-nil, enables protocol-level native LogUp-GKR
	// lookup tables for supported in-circuit hash functions such as SHA-256.
	// Mutually exclusive with UseLookups.
	NativeLookup *nativelookup.Collector `gnark:"-"`
}

// NewActionCircuit returns an empty ActionCircuit sized for snarkInArity
// normal SNARK inputs, migInArity ZKAT-DLOG migration inputs, outArity
// outputs, the given MaxBits range-check width, and an optional hash function
// (defaulting to params.DefaultCommitmentScheme when omitted or empty).
func NewActionCircuit(snarkInArity, migInArity, outArity, maxBits int, hashFunc ...string) *ActionCircuit {
	hf := params.DefaultCommitmentScheme
	if len(hashFunc) > 0 && hashFunc[0] != "" {
		hf = hashFunc[0]
	}

	return &ActionCircuit{
		CommitmentsIn:    make([]frontend.Variable, snarkInArity),
		MigValueHashIn:   make([]frontend.Variable, migInArity),
		CommitmentsOut:   make([]frontend.Variable, outArity),
		InValues:         make([]frontend.Variable, snarkInArity),
		InRandomness:     make([]frontend.Variable, snarkInArity),
		MigValues:        make([]frontend.Variable, migInArity),
		MigSalts:         make([]frontend.Variable, migInArity),
		OutValues:        make([]frontend.Variable, outArity),
		OutRandomness:    make([]frontend.Variable, outArity),
		MaxBits:          maxBits,
		CommitmentScheme: hf,
	}
}

// Define encodes the ActionCircuit constraints into the constraint system.
func (c *ActionCircuit) Define(api frontend.API) error {
	snarkIn := len(c.CommitmentsIn)
	migIn := len(c.MigValueHashIn)
	outArity := len(c.CommitmentsOut)
	if snarkIn+migIn+outArity == 0 {
		return errors.New("action circuit: at least one input or output is required")
	}
	if len(c.InValues) != snarkIn || len(c.InRandomness) != snarkIn {
		return errors.Errorf("action circuit: snark input slice length mismatch (CommitmentsIn=%d, InValues=%d, InRandomness=%d)", snarkIn, len(c.InValues), len(c.InRandomness))
	}
	if len(c.MigValues) != migIn || len(c.MigSalts) != migIn {
		return errors.Errorf("action circuit: migration input slice length mismatch (MigValueHashIn=%d, MigValues=%d, MigSalts=%d)", migIn, len(c.MigValues), len(c.MigSalts))
	}
	if len(c.OutValues) != outArity || len(c.OutRandomness) != outArity {
		return errors.Errorf("action circuit: output slice length mismatch (CommitmentsOut=%d, OutValues=%d, OutRandomness=%d)", outArity, len(c.OutValues), len(c.OutRandomness))
	}

	maxBits := c.MaxBits
	if maxBits <= 0 {
		maxBits = params.DefaultMaxBits
	}
	if maxBits > params.MaxAllowedBits {
		return errors.Errorf("action circuit: MaxBits %d exceeds maximum allowed %d", maxBits, params.MaxAllowedBits)
	}

	hashOpts := gadgets.HashOptions{
		UseLookups:   c.UseLookups,
		NativeLookup: c.NativeLookup,
		ValueBits:    maxBits,
	}
	commitmentScheme := c.CommitmentScheme
	if commitmentScheme == "" {
		commitmentScheme = params.DefaultCommitmentScheme
	}
	scheme, err := params.ParseCommitmentScheme(commitmentScheme)
	if err != nil {
		return err
	}
	skipValueRangeCheck := scheme == params.CommitmentSHA256Compact ||
		(scheme == params.CommitmentSHA256 && c.NativeLookup != nil)

	var sumIn frontend.Variable = 0
	for i := range snarkIn {
		cm, err := gadgets.NoteCommitmentWithOptions(api, c.CommitmentScheme, hashOpts, c.InValues[i], c.TokenType, c.InRandomness[i])
		if err != nil {
			return err
		}
		api.AssertIsEqual(cm, c.CommitmentsIn[i])
		if !skipValueRangeCheck {
			_ = api.ToBinary(c.InValues[i], maxBits)
		}
		sumIn = api.Add(sumIn, c.InValues[i])
	}

	for k := range migIn {
		vh, err := gadgets.ValueHashWithOptions(api, c.CommitmentScheme, hashOpts, c.MigValues[k], c.MigSalts[k])
		if err != nil {
			return err
		}
		api.AssertIsEqual(vh, c.MigValueHashIn[k])
		sumIn = api.Add(sumIn, c.MigValues[k])
	}

	var sumOut frontend.Variable = 0
	for j := range outArity {
		cm, err := gadgets.NoteCommitmentWithOptions(api, c.CommitmentScheme, hashOpts, c.OutValues[j], c.TokenType, c.OutRandomness[j])
		if err != nil {
			return err
		}
		api.AssertIsEqual(cm, c.CommitmentsOut[j])
		if !skipValueRangeCheck {
			_ = api.ToBinary(c.OutValues[j], maxBits)
		}
		api.AssertIsDifferent(c.OutValues[j], 0)
		sumOut = api.Add(sumOut, c.OutValues[j])
	}

	// Conservation: Σ InValues + Σ MigValues + PublicValueDelta == Σ OutValues
	api.AssertIsEqual(api.Add(sumIn, c.PublicValueDelta), sumOut)

	// Single shared TypeCommitment proves type homogeneity across all SNARK
	// inputs and all outputs.
	tc, err := gadgets.TypeCommitmentWithOptions(api, c.CommitmentScheme, hashOpts, c.TokenType, c.TypeRandomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.TypeCommitment)

	return nil
}
