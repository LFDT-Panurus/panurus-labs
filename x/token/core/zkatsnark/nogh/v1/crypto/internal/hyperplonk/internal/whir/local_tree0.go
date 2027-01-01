/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// LocalTree0 holds a verifier's precomputed leaf-interleaved Reed–Solomon
// codeword for tree 0 (the preprocessed verifying key polynomials) in standard
// (non-Montgomery) form, bound to Root at construction time.
//
// When passed to VerifyBatchWithLocalTree0, Round-0 proofs with OmitTree0=true
// (versionV13) omit tree 0's leaves and Octopus co-paths on the wire.
type LocalTree0 struct {
	Root     Digest
	NbLeaves int
	LeafLen  int
	Leaves   []fr.Element // flat [NbLeaves * LeafLen] in standard form (StdLeaves=true)
}

// NewLocalTree0 extracts the leaf-interleaved Round-0 codeword for tree 0 from
// an unsalted Committed value in canonical standard (non-Montgomery) form.
func NewLocalTree0(c *Committed, fold int) (*LocalTree0, error) {
	if c == nil || len(c.codewords) == 0 {
		return nil, errors.New("whir: local tree0 requires a non-empty commitment")
	}
	if c.saltBuf != nil {
		return nil, errors.New("whir: local tree0 requires an unsalted commitment")
	}
	if fold < 0 || fold > 16 {
		return nil, errors.Errorf("whir: invalid fold %d for local tree0", fold)
	}
	domainSize := len(c.codewords[0])
	stride := 1 << fold
	if domainSize == 0 || domainSize < stride || (domainSize&(domainSize-1)) != 0 {
		return nil, errors.Errorf("whir: invalid codeword length %d for fold %d", domainSize, fold)
	}
	for _, cw := range c.codewords[1:] {
		if len(cw) != domainSize {
			return nil, errors.New("whir: inconsistent codeword lengths in local tree0")
		}
	}

	nbLeaves := domainSize >> fold
	leafLen := len(c.codewords) * stride
	leaves := make([]fr.Element, nbLeaves*leafLen)
	logNb := bits.TrailingZeros(uint(nbLeaves))

	fillRange := func(start, end int) {
		for i := start; i < end; i++ {
			dst := leaves[i*leafLen : (i+1)*leafLen]
			pos := 0
			if c.bitRev {
				base := bitRevIdx(i, logNb) << fold
				for _, cw := range c.codewords {
					if fold <= 4 {
						for _, rs := range bitRevSmall[fold][:stride] {
							dst[pos] = cw[base+rs]
							pos++
						}
					} else {
						for s := range stride {
							dst[pos] = cw[base+bitRevIdx(s, fold)]
							pos++
						}
					}
				}
			} else {
				for _, cw := range c.codewords {
					for s := range stride {
						dst[pos] = cw[i+s*nbLeaves]
						pos++
					}
				}
			}
			if !c.stdForm {
				for p := range dst {
					dst[p] = dst[p].Bits()
				}
			}
		}
	}
	if nbLeaves < 256 || par.Workers() <= 1 {
		fillRange(0, nbLeaves)
	} else {
		par.Range(nbLeaves, 64, fillRange)
	}

	return &LocalTree0{
		Root:     c.Root,
		NbLeaves: nbLeaves,
		LeafLen:  leafLen,
		Leaves:   leaves,
	}, nil
}

// Leaf returns the standard-form leaf slice for query index ix.
// Callers must ensure 0 <= ix < lt.NbLeaves.
func (lt *LocalTree0) Leaf(ix int) []fr.Element {
	off := ix * lt.LeafLen

	return lt.Leaves[off : off+lt.LeafLen]
}
