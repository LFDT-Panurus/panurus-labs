/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"unsafe"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir/internal/cuda"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir/internal/metal"
)

func gpuAvailable() bool {
	return metal.Available() || cuda.Available()
}

func gpuEncodeBitRevAndHash(
	table polynomial.MultiLin,
	logDomain, foldK int,
	level []Digest,
	saltBuf []byte,
	stdForm bool,
) ([]fr.Element, bool) {
	cw, rel, ok := gpuEncodeBitRevAndHashZeroCopy(table, logDomain, foldK, level, saltBuf, stdForm)
	if !ok {
		return nil, false
	}
	coeffs := getFrSlice(len(cw), false)
	copy(coeffs, cw)
	rel()

	return coeffs, true
}

func gpuEncodeBitRevAndHashZeroCopy(
	table polynomial.MultiLin,
	logDomain, foldK int,
	level []Digest,
	saltBuf []byte,
	stdForm bool,
) ([]fr.Element, func(), bool) {
	n := len(table)
	size := 1 << logDomain
	if n < 512 || size < (1<<16) || size <= n || n&(n-1) != 0 || !gpuAvailable() {
		return nil, nil, false
	}
	subDom := domain(n)
	subTwiddles, err := subDom.Twiddles()
	if err != nil {
		return nil, nil, false
	}
	var levelRaw [][32]byte
	if len(level) > 0 {
		levelRaw = unsafe.Slice((*[32]byte)(unsafe.Pointer(&level[0])), len(level))
	}
	if metal.Available() {
		return metal.EncodeBitRevAndHashZeroCopy(table, logDomain, foldK, levelRaw, saltBuf, stdForm, subTwiddles, twiddlePrefix)
	}
	if cuda.Available() {
		return cuda.EncodeBitRevAndHashZeroCopy(table, logDomain, foldK, levelRaw, saltBuf, stdForm, subTwiddles, twiddlePrefix)
	}

	return nil, nil, false
}
