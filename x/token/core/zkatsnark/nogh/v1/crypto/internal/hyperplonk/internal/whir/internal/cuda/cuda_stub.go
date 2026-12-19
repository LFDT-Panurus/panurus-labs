//go:build !cuda || !cgo

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package cuda provides an optional CUDA GPU backend for WHIR.
package cuda

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

// Available reports whether the CUDA GPU backend is enabled and initialized.
func Available() bool { return false }

// EncodeBitRevAndHash is a no-op stub when built without -tags cuda.
func EncodeBitRevAndHash(
	_ []fr.Element,
	_ []fr.Element,
	_, _ int,
	_ [][32]byte,
	_ []byte,
	_ bool,
	_ [][]fr.Element,
	_ func(logDom, n int) []fr.Element,
) bool {
	return false
}

// EncodeBitRevAndHashZeroCopy is a no-op stub when built without -tags cuda.
func EncodeBitRevAndHashZeroCopy(
	_ []fr.Element,
	_, _ int,
	_ [][32]byte,
	_ []byte,
	_ bool,
	_ [][]fr.Element,
	_ func(logDom, n int) []fr.Element,
) ([]fr.Element, func(), bool) {
	return nil, nil, false
}
