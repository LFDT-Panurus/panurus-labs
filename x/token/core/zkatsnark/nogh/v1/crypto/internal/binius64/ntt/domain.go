// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package ntt implements the Gao-Mateer binary additive NTT (NeighborsLast) and Reed-Solomon
// codeword reconstruction over GF(2^128) matching binius-math.
package ntt

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// Domain holds the Gao-Mateer subspace basis and pre-expanded twiddle table for a domain of size 2^LogSize.
type Domain struct {
	LogSize  int
	Basis    []field.B128
	Expanded []field.B128
}

// NewDomain generates the canonical Gao-Mateer domain of dimension logSize (0 <= logSize <= 30),
// matching crates/math/src/ntt/domain_context.rs::gao_mateer_basis.
func NewDomain(logSize int) (*Domain, error) {
	if logSize < 0 || logSize > 30 {
		return nil, errors.Errorf("binius64/ntt: invalid logSize %d", logSize)
	}
	if logSize == 0 {
		return &Domain{LogSize: 0}, nil
	}
	beta := field.TraceOneElement
	for range 128 - logSize {
		beta = beta.Square().Add(beta)
	}
	basis := make([]field.B128, logSize)
	basis[logSize-1] = beta
	for i := logSize - 2; i >= 0; i-- {
		beta = beta.Square().Add(beta)
		basis[i] = beta
	}

	expanded := make([]field.B128, 1<<(logSize-1))
	expanded[0] = field.Zero
	for i := 1; i < logSize; i++ {
		stride := 1 << (i - 1)
		b := basis[i]
		for j := range stride {
			expanded[j+stride] = expanded[j].Add(b)
		}
	}

	return &Domain{
		LogSize:  logSize,
		Basis:    basis,
		Expanded: expanded,
	}, nil
}

// Twiddle returns the additive NTT twiddle factor for the given block index.
func (d *Domain) Twiddle(block int) field.B128 {
	return d.Expanded[block]
}
