/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"github.com/consensys/gnark/frontend"
	stdmimc "github.com/consensys/gnark/std/hash/mimc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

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

// NoteCommitmentWithHash computes the note commitment for
// (value, tokenType, randomness) using the selected in-circuit hash function.
// An empty hashFunc selects params.DefaultCommitmentScheme ("poseidon2").
//
// All hash functions use plain PLONK gates only (no api.Commit), so they are
// compatible with plonk and plonkfri.
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).NoteCommitment.
func NoteCommitmentWithHash(api frontend.API, hashFunc string, value, tokenType, randomness frontend.Variable) (frontend.Variable, error) {
	hf, err := resolveCommitmentScheme(hashFunc)
	if err != nil {
		return nil, err
	}
	if hf == params.CommitmentPoseidon2 {
		return NoteCommitmentCircuit(api, value, tokenType, randomness)
	}

	return hashVariables(api, hf, api.Add(value, poseidon2.DomainNoteCommitShift()), tokenType, randomness)
}

// ValueHashWithHash computes the salted value hash for (value, salt) using the
// selected in-circuit hash function. An empty hashFunc selects
// params.DefaultCommitmentScheme ("poseidon2").
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).ValueHash.
func ValueHashWithHash(api frontend.API, hashFunc string, value, salt frontend.Variable) (frontend.Variable, error) {
	hf, err := resolveCommitmentScheme(hashFunc)
	if err != nil {
		return nil, err
	}
	if hf == params.CommitmentPoseidon2 {
		return ValueHashCircuit(api, value, salt)
	}

	return hashVariables(api, hf, api.Add(value, poseidon2.DomainValueHashShift()), salt)
}

// TypeCommitmentWithHash computes the hiding type commitment for
// (tokenType, typeRandomness) using the selected in-circuit hash function.
// An empty hashFunc selects params.DefaultCommitmentScheme ("poseidon2").
//
// INVARIANT: must match crypto/hash.For(curve, hashFunc).TypeCommitment.
func TypeCommitmentWithHash(api frontend.API, hashFunc string, tokenType, typeRandomness frontend.Variable) (frontend.Variable, error) {
	hf, err := resolveCommitmentScheme(hashFunc)
	if err != nil {
		return nil, err
	}
	if hf == params.CommitmentPoseidon2 {
		return TypeCommitmentCircuit(api, tokenType, typeRandomness)
	}

	return hashVariables(api, hf, tokenType, typeRandomness)
}

func hashVariables(api frontend.API, hashFunc string, inputs ...frontend.Variable) (frontend.Variable, error) {
	switch hashFunc {
	case params.CommitmentMiMC:
		h, err := stdmimc.NewMiMC(api)
		if err != nil {
			return nil, errors.Wrap(err, "gadgets: failed to create MiMC instance")
		}
		h.Write(inputs...)

		return h.Sum(), nil

	case params.CommitmentSHA256:
		return sha256FieldElementsPlain(api, inputs...), nil

	case params.CommitmentSHA3:
		return keccak256FieldElementsPlain(api, 0x06, inputs...), nil

	case params.CommitmentKeccak256:
		return keccak256FieldElementsPlain(api, 0x01, inputs...), nil

	default:
		return nil, errors.Errorf("gadgets: unsupported hash function %q", hashFunc)
	}
}
