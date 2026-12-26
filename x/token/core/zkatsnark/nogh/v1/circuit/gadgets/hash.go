/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"github.com/consensys/gnark/frontend"
	stdmimc "github.com/consensys/gnark/std/hash/mimc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

func resolveCommitmentScheme(hashFunc string) (string, error) {
	if hashFunc == "" {
		return params.DefaultCommitmentScheme, nil
	}
	hf, err := params.ParseCommitmentScheme(hashFunc)
	if err != nil {
		return "", errors.Wrap(err, "gadgets")
	}

	return hf, nil
}

// HashOptions configures optional circuit-level optimizations for hash gadgets.
type HashOptions struct {
	// UseLookups enables in-circuit log-derivative lookup tables (api.Commit / BSB22)
	// for supported hash functions such as SHA-256.
	UseLookups bool
	// NativeLookup, when non-nil, enables protocol-level native LogUp-GKR
	// lookups for supported hash functions (hyperplonk / hyperplonk-johnson).
	// Mutually exclusive with UseLookups.
	NativeLookup *nativelookup.Collector
	// ValueBits, when in (0, 64], constrains value inputs in "sha256-compact"
	// and native-lookup "sha256" commitments to [0, 2^ValueBits) instead of
	// [0, 2^64), allowing callers like ActionCircuit to reuse the range check
	// without duplicating ToBinary constraints. Zero defaults to 64.
	ValueBits int
}

// NoteCommitmentWithHash computes the note commitment for
// (value, tokenType, randomness) using the selected in-circuit hash function.
// An empty hashFunc selects params.DefaultCommitmentScheme ("poseidon2").
//
// All hash functions use plain PLONK gates only (no api.Commit), so they are
// compatible with plonk and plonkfri.
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).NoteCommitment.
func NoteCommitmentWithHash(api frontend.API, hashFunc string, value, tokenType, randomness frontend.Variable) (frontend.Variable, error) {
	return NoteCommitmentWithOptions(api, hashFunc, HashOptions{}, value, tokenType, randomness)
}

// NoteCommitmentWithOptions computes the note commitment for
// (value, tokenType, randomness) using the selected in-circuit hash function
// and circuit optimization options. An empty hashFunc selects
// params.DefaultCommitmentScheme ("poseidon2").
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).NoteCommitment.
func NoteCommitmentWithOptions(api frontend.API, hashFunc string, opts HashOptions, value, tokenType, randomness frontend.Variable) (frontend.Variable, error) {
	hf, err := resolveCommitmentScheme(hashFunc)
	if err != nil {
		return nil, err
	}
	if hf == params.CommitmentPoseidon2 {
		return NoteCommitmentCircuit(api, value, tokenType, randomness)
	}
	if hf == params.CommitmentSHA256Compact {
		return sha256CompactNoteCommitment(api, opts, value, tokenType, randomness)
	}
	if hf == params.CommitmentSHA256 && opts.NativeLookup != nil {
		return sha256NoteCommitmentNative(api, opts, value, tokenType, randomness)
	}

	return hashVariablesWithOptions(api, hf, opts, api.Add(value, poseidon2.DomainNoteCommitShift()), tokenType, randomness)
}

// ValueHashWithHash computes the salted value hash for (value, salt) using the
// selected in-circuit hash function. An empty hashFunc selects
// params.DefaultCommitmentScheme ("poseidon2").
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).ValueHash.
func ValueHashWithHash(api frontend.API, hashFunc string, value, salt frontend.Variable) (frontend.Variable, error) {
	return ValueHashWithOptions(api, hashFunc, HashOptions{}, value, salt)
}

// ValueHashWithOptions computes the salted value hash for (value, salt) using
// the selected in-circuit hash function and circuit optimization options. An
// empty hashFunc selects params.DefaultCommitmentScheme ("poseidon2").
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).ValueHash.
func ValueHashWithOptions(api frontend.API, hashFunc string, opts HashOptions, value, salt frontend.Variable) (frontend.Variable, error) {
	hf, err := resolveCommitmentScheme(hashFunc)
	if err != nil {
		return nil, err
	}
	if hf == params.CommitmentPoseidon2 {
		return ValueHashCircuit(api, value, salt)
	}
	if hf == params.CommitmentSHA256Compact {
		return sha256CompactValueHash(api, opts, value, salt)
	}
	if hf == params.CommitmentSHA256 && opts.NativeLookup != nil {
		return sha256ValueHashNative(api, opts, value, salt)
	}

	return hashVariablesWithOptions(api, hf, opts, api.Add(value, poseidon2.DomainValueHashShift()), salt)
}

// TypeCommitmentWithHash computes the hiding type commitment for
// (tokenType, typeRandomness) using the selected in-circuit hash function.
// An empty hashFunc selects params.DefaultCommitmentScheme ("poseidon2").
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).TypeCommitment.
func TypeCommitmentWithHash(api frontend.API, hashFunc string, tokenType, typeRandomness frontend.Variable) (frontend.Variable, error) {
	return TypeCommitmentWithOptions(api, hashFunc, HashOptions{}, tokenType, typeRandomness)
}

// TypeCommitmentWithOptions computes the hiding type commitment for
// (tokenType, typeRandomness) using the selected in-circuit hash function and
// circuit optimization options. An empty hashFunc selects
// params.DefaultCommitmentScheme ("poseidon2").
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).TypeCommitment.
func TypeCommitmentWithOptions(api frontend.API, hashFunc string, opts HashOptions, tokenType, typeRandomness frontend.Variable) (frontend.Variable, error) {
	hf, err := resolveCommitmentScheme(hashFunc)
	if err != nil {
		return nil, err
	}
	if hf == params.CommitmentPoseidon2 {
		return TypeCommitmentCircuit(api, tokenType, typeRandomness)
	}
	if hf == params.CommitmentSHA256Compact {
		return sha256CompactTypeCommitment(api, opts, tokenType, typeRandomness)
	}
	if hf == params.CommitmentSHA256 && opts.NativeLookup != nil {
		return sha256TypeCommitmentNative(api, opts, tokenType, typeRandomness)
	}

	return hashVariablesWithOptions(api, hf, opts, tokenType, typeRandomness)
}

func hashVariablesWithOptions(api frontend.API, hashFunc string, opts HashOptions, inputs ...frontend.Variable) (frontend.Variable, error) {
	if opts.UseLookups && opts.NativeLookup != nil {
		return nil, errors.New("gadgets: UseLookups and NativeLookup are mutually exclusive")
	}

	switch hashFunc {
	case params.CommitmentMiMC:
		h, err := stdmimc.NewMiMC(api)
		if err != nil {
			return nil, errors.Wrap(err, "gadgets: failed to create MiMC instance")
		}
		h.Write(inputs...)

		return h.Sum(), nil

	case params.CommitmentSHA256:
		if opts.NativeLookup != nil {
			return sha256FieldElementsNativeLookup(api, opts.NativeLookup, inputs...)
		}
		if opts.UseLookups {
			return sha256FieldElementsLookup(api, inputs...)
		}

		return sha256FieldElementsPlain(api, inputs...), nil

	case params.CommitmentSHA3:
		return keccak256FieldElementsPlain(api, 0x06, inputs...), nil

	case params.CommitmentKeccak256:
		return keccak256FieldElementsPlain(api, 0x01, inputs...), nil

	default:
		return nil, errors.Errorf("gadgets: unsupported hash function %q", hashFunc)
	}
}
