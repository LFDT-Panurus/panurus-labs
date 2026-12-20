//go:build !darwin || !arm64 || !metal || !cgo

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package metal provides an optional Apple Silicon Metal GPU backend for WHIR.
package metal

import "github.com/consensys/gnark-crypto/ecc/bn254/fr"

// Available reports whether the Metal GPU backend is enabled and initialized.
func Available() bool { return false }

// EncodeBitRevAndHash is a no-op stub when built without -tags metal.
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

// EncodeBitRevAndHashZeroCopy is a no-op stub when built without -tags metal.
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

// EncodeBitRevAndBuildTreeZeroCopy is a no-op stub when built without -tags metal.
func EncodeBitRevAndBuildTreeZeroCopy(
	_ []fr.Element,
	_, _ int,
	_ [][32]byte,
	_ []byte,
	_ bool,
	_ [][]fr.Element,
	_ func(logDom, n int) []fr.Element,
) ([]fr.Element, [][32]byte, func(), bool) {
	return nil, nil, nil, false
}
