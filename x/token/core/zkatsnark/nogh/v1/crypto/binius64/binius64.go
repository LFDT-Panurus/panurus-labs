// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package binius64 exposes the public ActionCircuit prover, verifier, and bounded arity cache
// facade for the pure-Go Binius64+1 (ePrint 2026/3591) proof system.
package binius64

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/action"
)

const (
	// DefaultLogInvRate is the production FRI inverse rate (2^3 = 8 => rate 1/8).
	DefaultLogInvRate = action.DefaultLogInvRate
	// DefaultSecurityBits is the production FRI query-phase security target (128 bits).
	DefaultSecurityBits = action.DefaultSecurityBits
)

// ArityKey uniquely identifies a compiled Binius64+1 ActionCircuit bundle.
type ArityKey = action.ArityKey

// ArityCache is a thread-safe bounded cache of compiled ActionCircuit bundles.
type ArityCache = action.ArityCache

// Bundle holds a compiled ActionCircuit together with its ZKVerifier and ZKProver.
type Bundle = action.Bundle

// PublicInputs holds the public statement of a Binius64+1 ZKAT-SNARK action proof.
type PublicInputs = action.PublicInputs

// Witness holds the secret inputs of a Binius64+1 ZKAT-SNARK action proof.
type Witness = action.Witness

// NewArityCache creates an ArityCache with capacity maxEntries (defaults to 64 if <= 0).
func NewArityCache(maxEntries int) *ArityCache {
	return action.NewArityCache(maxEntries)
}

// NoteCommitmentBytes computes the Corollary-56 97-byte SHA-256 note commitment.
func NoteCommitmentBytes(value uint64, tokenType, randBytes [32]byte) [32]byte {
	return action.NoteCommitmentBytes(value, tokenType, randBytes)
}

// TypeCommitmentBytes computes the Corollary-56 65-byte SHA-256 type commitment.
func TypeCommitmentBytes(tokenType, typeRand [32]byte) [32]byte {
	return action.TypeCommitmentBytes(tokenType, typeRand)
}
