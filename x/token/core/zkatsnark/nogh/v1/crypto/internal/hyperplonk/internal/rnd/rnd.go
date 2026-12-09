// Copyright 2020-2026 Consensys Software Inc.
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

// Package rnd is the single source of the prover's randomness: random rows,
// pad, blinding values, mask polynomial and leaf salts. It reads from
// crypto/rand. Tests may replace Reader to make proofs reproducible.
package rnd

import (
	"crypto/rand"
	"io"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// Reader is where all prover randomness comes from.
var Reader io.Reader = rand.Reader

// Element returns a field element that is uniform up to 2^-130: 48 random
// bytes reduced modulo the 254-bit field size.
func Element() (fr.Element, error) {
	var buf [48]byte
	var e fr.Element
	if _, err := io.ReadFull(Reader, buf[:]); err != nil {
		return e, err
	}
	e.SetBytes(buf[:])

	return e, nil
}

// Fill sets every element of v to a fresh random value, each as Element
// does. The bytes are read in one call and in order; only the reduction
// modulo the field size is done in parallel.
func Fill(v []fr.Element) error {
	buf := make([]byte, 48*len(v))
	if _, err := io.ReadFull(Reader, buf); err != nil {
		return err
	}
	par.Range(len(v), 1<<10, func(start, end int) {
		for i := start; i < end; i++ {
			v[i].SetBytes(buf[48*i : 48*i+48])
		}
	})

	return nil
}

// Bytes fills b with random bytes.
func Bytes(b []byte) error {
	_, err := io.ReadFull(Reader, b)

	return err
}
