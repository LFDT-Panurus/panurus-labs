/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math/big"
	"sort"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
)

// domainSeparator prevents an action hash produced by this scheme from being
// confused with any other protocol context.
const domainSeparator = "zkatsnark-action-v3"

// ProofResult holds the public fields one input or output token contributes
// to an action's canonical ActionHash.
type ProofResult struct {
	Commitment []byte // 32 bytes (or 96 bytes PedersenXY for ZKAT-DLOG migration)
	ValueHash  []byte // 32 bytes for ZKAT-DLOG migration inputs; nil for regular inputs/outputs
	Recipient  []byte // non-empty for transfer/issue outputs; nil for inputs/redeems
}

func sortedProofResults(results []ProofResult) []ProofResult {
	sorted := make([]ProofResult, len(results))
	copy(sorted, results)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if c := bytes.Compare(a.Commitment, b.Commitment); c != 0 {
			return c < 0
		}
		if c := bytes.Compare(a.ValueHash, b.ValueHash); c != 0 {
			return c < 0
		}

		return bytes.Compare(a.Recipient, b.Recipient) < 0
	})

	return sorted
}

func writeLengthPrefixed(h hash.Hash, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

// ComputeActionHash computes the canonical, deterministic 32-byte SHA-256
// digest bound into ActionCircuit via public inputs ActionHashHi/ActionHashLo.
// Must be computed byte-identically by the prover and the validator.
func ComputeActionHash(
	actionType string,
	typeCommitment []byte,
	publicValueDelta uint64,
	inputs, outputs []ProofResult,
) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(domainSeparator))
	writeLengthPrefixed(h, []byte(actionType))
	_, _ = h.Write(typeCommitment)

	var u64Buf [8]byte
	binary.BigEndian.PutUint64(u64Buf[:], publicValueDelta)
	_, _ = h.Write(u64Buf[:])

	binary.BigEndian.PutUint64(u64Buf[:], uint64(len(inputs)))
	_, _ = h.Write(u64Buf[:])
	for _, r := range sortedProofResults(inputs) {
		writeLengthPrefixed(h, r.Commitment)
		writeLengthPrefixed(h, r.ValueHash)
	}

	binary.BigEndian.PutUint64(u64Buf[:], uint64(len(outputs)))
	_, _ = h.Write(u64Buf[:])
	for _, r := range sortedProofResults(outputs) {
		writeLengthPrefixed(h, r.Commitment)
		writeLengthPrefixed(h, r.Recipient)
	}

	return h.Sum(nil)
}

// SplitActionHash splits a 32-byte SHA-256 digest into two 128-bit field
// elements (hi, lo), preserving full 256-bit collision resistance with zero
// modular-reduction bias.
func SplitActionHash(digest []byte) (hi, lo *big.Int) {
	hi = new(big.Int).SetBytes(digest[:16])
	lo = new(big.Int).SetBytes(digest[16:32])

	return hi, lo
}

// NoteWitness holds the private opening (Value, Randomness) and public
// Commitment of one SNARK input or output note in an ActionCircuit witness.
type NoteWitness struct {
	Value           uint64
	RandomnessBytes []byte
	CommitmentBytes []byte
}

// MigWitness holds the private opening (Value, Salt) and public ValueHash of
// one ZKAT-DLOG migration input in an ActionCircuit witness.
type MigWitness struct {
	Value     uint64
	SaltBytes []byte
	VHBytes   []byte
}

// BuildActionWitness constructs a variable-arity ActionCircuit assignment for
// the given SNARK inputs, ZKAT-DLOG migration inputs, outputs, shared token
// type / type commitment, publicValueDelta, and 32-byte canonical actionHash.
func BuildActionWitness(
	curve ecc.ID,
	maxBits int,
	tokenType string,
	typeRandomnessBytes []byte,
	typeCommitmentBytes []byte,
	snarkInputs []NoteWitness,
	migInputs []MigWitness,
	outputs []NoteWitness,
	publicValueDelta uint64,
	actionHash []byte,
) (*circuit.ActionCircuit, error) {
	if len(snarkInputs)+len(migInputs)+len(outputs) == 0 {
		return nil, errors.New("prover: action circuit requires at least one input or output")
	}
	cc, err := newCurveCtx(curve, "")
	if err != nil {
		return nil, err
	}

	tr, err := cc.canonical(typeRandomnessBytes)
	if err != nil {
		return nil, errors.Wrap(err, "prover: invalid type randomness")
	}
	tc, err := cc.canonical(typeCommitmentBytes)
	if err != nil {
		return nil, errors.Wrap(err, "prover: invalid type commitment")
	}

	assign := circuit.NewActionCircuit(len(snarkInputs), len(migInputs), len(outputs), maxBits)
	for i, in := range snarkInputs {
		cm, err := cc.canonical(in.CommitmentBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid input %d commitment", i)
		}
		r, err := cc.fromBytes(in.RandomnessBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid input %d randomness", i)
		}
		assign.CommitmentsIn[i] = cm
		assign.InValues[i] = new(big.Int).SetUint64(in.Value)
		assign.InRandomness[i] = r
	}
	for k, m := range migInputs {
		vh, err := cc.canonical(m.VHBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid migration input %d value hash", k)
		}
		s, err := cc.canonical(m.SaltBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid migration input %d salt", k)
		}
		assign.MigValueHashIn[k] = vh
		assign.MigValues[k] = new(big.Int).SetUint64(m.Value)
		assign.MigSalts[k] = s
	}
	for j, out := range outputs {
		cm, err := cc.canonical(out.CommitmentBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid output %d commitment", j)
		}
		r, err := cc.fromBytes(out.RandomnessBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid output %d randomness", j)
		}
		assign.CommitmentsOut[j] = cm
		assign.OutValues[j] = new(big.Int).SetUint64(out.Value)
		assign.OutRandomness[j] = r
	}

	hashHi, hashLo := SplitActionHash(actionHash)
	assign.TypeCommitment = tc
	assign.PublicValueDelta = new(big.Int).SetUint64(publicValueDelta)
	assign.ActionHashHi = hashHi
	assign.ActionHashLo = hashLo
	assign.TokenType = new(big.Int).SetBytes(poseidon2.TokenTypeBytes(tokenType))
	assign.TypeRandomness = tr

	return assign, nil
}

// BuildPedersenActionWitness constructs a variable-arity PedersenActionCircuit
// assignment when PublicParams.CommitmentScheme == "pedersen".
func BuildPedersenActionWitness(
	curve ecc.ID,
	maxBits int,
	tokenType string,
	typeRandomnessBytes []byte,
	typeCommitmentBytes []byte,
	snarkInputs []NoteWitness,
	migInputs []MigWitness,
	outputs []NoteWitness,
	publicValueDelta uint64,
	actionHash []byte,
) (*circuit.PedersenActionCircuit, error) {
	if len(snarkInputs)+len(migInputs)+len(outputs) == 0 {
		return nil, errors.New("prover: action circuit requires at least one input or output")
	}
	cc, err := newCurveCtx(curve, params.CommitmentPedersen)
	if err != nil {
		return nil, err
	}
	es, err := edwards.ForCurve(curve)
	if err != nil {
		return nil, errors.Wrap(err, "prover: edwards curve")
	}

	tr, err := cc.canonical(typeRandomnessBytes)
	if err != nil {
		return nil, errors.Wrap(err, "prover: invalid type randomness")
	}
	tcX, tcY, err := es.CheckPointBytes(typeCommitmentBytes)
	if err != nil {
		return nil, errors.Wrap(err, "prover: invalid pedersen type commitment")
	}

	assign := circuit.NewPedersenActionCircuit(len(snarkInputs), len(migInputs), len(outputs), maxBits)
	for i, in := range snarkInputs {
		cmX, cmY, err := es.CheckPointBytes(in.CommitmentBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid input %d pedersen commitment", i)
		}
		r, err := cc.fromBytes(in.RandomnessBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid input %d randomness", i)
		}
		assign.CommitmentsInX[i] = cmX
		assign.CommitmentsInY[i] = cmY
		assign.InValues[i] = new(big.Int).SetUint64(in.Value)
		assign.InRandomness[i] = r
	}
	for k, m := range migInputs {
		vcX, vcY, err := es.CheckPointBytes(m.VHBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid migration input %d pedersen value commitment", k)
		}
		s, err := cc.canonical(m.SaltBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid migration input %d salt", k)
		}
		assign.MigValueCommitInX[k] = vcX
		assign.MigValueCommitInY[k] = vcY
		assign.MigValues[k] = new(big.Int).SetUint64(m.Value)
		assign.MigSalts[k] = s
	}
	for j, out := range outputs {
		cmX, cmY, err := es.CheckPointBytes(out.CommitmentBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid output %d pedersen commitment", j)
		}
		r, err := cc.fromBytes(out.RandomnessBytes)
		if err != nil {
			return nil, errors.Wrapf(err, "prover: invalid output %d randomness", j)
		}
		assign.CommitmentsOutX[j] = cmX
		assign.CommitmentsOutY[j] = cmY
		assign.OutValues[j] = new(big.Int).SetUint64(out.Value)
		assign.OutRandomness[j] = r
	}

	hashHi, hashLo := SplitActionHash(actionHash)
	assign.TypeCommitmentX = tcX
	assign.TypeCommitmentY = tcY
	assign.PublicValueDelta = new(big.Int).SetUint64(publicValueDelta)
	assign.ActionHashHi = hashHi
	assign.ActionHashLo = hashLo
	assign.TokenType = new(big.Int).SetBytes(cc.suite.EncodeTokenType(tokenType))
	assign.TypeRandomness = tr

	return assign, nil
}

//nolint:ireturn // dispatches between ActionCircuit and PedersenActionCircuit
func buildActionCircuitWitness(
	publicParams *pp.PublicParams,
	tokenType string,
	typeRandomnessBytes []byte,
	typeCommitmentBytes []byte,
	snarkInputs []NoteWitness,
	migInputs []MigWitness,
	outputs []NoteWitness,
	publicValueDelta uint64,
	actionHash []byte,
) (frontend.Circuit, error) {
	if params.IsPedersen(publicParams.CommitmentScheme) {
		return BuildPedersenActionWitness(
			publicParams.Curve, publicParams.MaxBits,
			tokenType, typeRandomnessBytes, typeCommitmentBytes,
			snarkInputs, migInputs, outputs,
			publicValueDelta, actionHash,
		)
	}

	return BuildActionWitness(
		publicParams.Curve, publicParams.MaxBits,
		tokenType, typeRandomnessBytes, typeCommitmentBytes,
		snarkInputs, migInputs, outputs,
		publicValueDelta, actionHash,
	)
}
