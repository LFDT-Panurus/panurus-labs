// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package ntt

import (
	"math/bits"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// ForwardTransform executes the in-place NeighborsLast additive NTT forward transform on data
// (length 2^logD), matching crates/math/src/ntt/reference.rs::NeighborsLastReference.
func (d *Domain) ForwardTransform(data []field.B128, skipEarly, skipLate int) error {
	n := len(data)
	if n == 0 || (n&(n-1)) != 0 {
		return errors.Errorf("binius64/ntt: data length %d must be a power of two", n)
	}
	logD := bits.TrailingZeros(uint(n))
	if logD-skipLate > d.LogSize {
		return errors.Errorf("binius64/ntt: logD-skipLate=%d exceeds domain LogSize=%d", logD-skipLate, d.LogSize)
	}
	if skipEarly < 0 || skipLate < 0 || skipEarly+skipLate > logD {
		return errors.Errorf("binius64/ntt: invalid skips (%d, %d) for logD=%d", skipEarly, skipLate, logD)
	}
	endLayer := logD - skipLate
	for layer := skipEarly; layer < endLayer; layer++ {
		if skipLate == 0 && layer == logD-2 && n >= 16 &&
			field.NTTForwardLast2(data, d.Expanded[:n>>2], d.Expanded[:n>>1]) {
			break
		}
		numBlocks := 1 << layer
		half := 1 << (logD - layer - 1)
		// Block 0 always has twiddle == 0.
		field.NTTXorSlice(data[0:half], data[half:2*half])
		for block := 1; block < numBlocks; block++ {
			start := block << (logD - layer)
			t := d.Expanded[block]
			field.NTTButterflySlice(data[start:start+half], data[start+half:start+2*half], t)
		}
	}

	return nil
}

// InverseTransform executes the in-place NeighborsLast additive NTT inverse transform on data.
func (d *Domain) InverseTransform(data []field.B128, skipEarly, skipLate int) error {
	n := len(data)
	if n == 0 || (n&(n-1)) != 0 {
		return errors.Errorf("binius64/ntt: data length %d must be a power of two", n)
	}
	logD := bits.TrailingZeros(uint(n))
	if logD-skipLate > d.LogSize {
		return errors.Errorf("binius64/ntt: logD-skipLate=%d exceeds domain LogSize=%d", logD-skipLate, d.LogSize)
	}
	if skipEarly < 0 || skipLate < 0 || skipEarly+skipLate > logD {
		return errors.Errorf("binius64/ntt: invalid skips (%d, %d) for logD=%d", skipEarly, skipLate, logD)
	}
	for layer := logD - skipLate - 1; layer >= skipEarly; layer-- {
		numBlocks := 1 << layer
		half := 1 << (logD - layer - 1)
		field.NTTXorSlice(data[0:half], data[half:2*half])
		for block := 1; block < numBlocks; block++ {
			start := block << (logD - layer)
			t := d.Expanded[block]
			field.NTTInvButterflySlice(data[start:start+half], data[start+half:start+2*half], t)
		}
	}

	return nil
}

// ReconstructInfosetCodeword reconstructs the full RS codeword of length len(infoset) << logInvRate
// from its information-set prefix, matching crates/iop/src/merkle_channel.rs::recv_committed_infoset.
func ReconstructInfosetCodeword(infoset []field.B128, logInvRate int) ([]field.B128, error) {
	kFin := len(infoset)
	if kFin == 0 || (kFin&(kFin-1)) != 0 {
		return nil, errors.Errorf("binius64/ntt: infoset length %d must be a power of two", kFin)
	}
	logDim := bits.TrailingZeros(uint(kFin))
	if logInvRate < 0 || logInvRate > 16 || logDim+logInvRate > 24 {
		return nil, errors.Errorf("binius64/ntt: invalid logDim=%d logInvRate=%d", logDim, logInvRate)
	}
	fullLen := kFin << logInvRate
	if logDim == 0 {
		out := make([]field.B128, fullLen)
		for i := range out {
			out[i] = infoset[0]
		}

		return out, nil
	}
	domain, err := NewDomain(logDim + logInvRate)
	if err != nil {
		return nil, err
	}
	padded := make([]field.B128, fullLen)
	copy(padded, infoset)
	if err := domain.InverseTransform(padded, logInvRate, 0); err != nil {
		return nil, err
	}
	if err := domain.ForwardTransform(padded, 0, 0); err != nil {
		return nil, err
	}

	return padded, nil
}
