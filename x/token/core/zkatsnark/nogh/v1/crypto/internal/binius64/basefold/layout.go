// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

// Package basefold implements Binius64+1's BaseFold q+1 ZK pad round layout and batched
// sumcheck+FRI opening verifier matching crates/iop/src/basefold/.
package basefold

import (
	"slices"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
)

// RoundLayout describes how one round's constituent oracles sit inside its committed round oracle.
type RoundLayout struct {
	LogLen       int
	IsZK         bool
	BlockOffsets []int
	PadLen       int
}

// Spec returns the OracleSpec of the combined round oracle itself.
func (r RoundLayout) Spec() fri.OracleSpec {
	return fri.OracleSpec{
		Len:  1 << uint(r.LogLen),
		IsZK: r.IsZK,
	}
}

type extent struct {
	start int
	end   int
}

// LayoutRound lays out a single round's constituent oracles with a ZK pad of padQueries coordinates
// (pass nTestQueries + 1 for Binius64+1 Lemma 30), matching crates/iop/src/basefold/layout.rs.
func LayoutRound(specs []fri.OracleSpec, padQueries int) RoundLayout {
	order := make([]int, len(specs))
	for i := range order {
		order[i] = i
	}
	// Stable descending sort by Len (matches Rust slice::sort_by_key Reverse(len)).
	slices.SortStableFunc(order, func(a, b int) int {
		if specs[a].Len > specs[b].Len {
			return -1
		}
		if specs[a].Len < specs[b].Len {
			return 1
		}

		return 0
	})

	extents := make([]extent, 0, len(specs))
	blockOffsets := make([]int, len(specs))
	end := 1
	for _, i := range order {
		logBlock := specs[i].LogMsgLen()
		blockSize := 1 << uint(logBlock)
		offset := 0
		pos := len(extents)
		for j, ext := range extents {
			if (offset+1)<<uint(logBlock) <= ext.start {
				pos = j

				break
			}
			offset = (ext.end + blockSize - 1) / blockSize
		}
		start := offset << uint(logBlock)
		ext := extent{start: start, end: start + specs[i].Len}
		extents = slices.Insert(extents, pos, ext)
		if nextEnd := (offset + 1) << uint(logBlock); nextEnd > end {
			end = nextEnd
		}
		blockOffsets[i] = offset
	}

	isZK := false
	for _, s := range specs {
		if s.IsZK {
			isZK = true

			break
		}
	}
	padLen := 0
	if isZK {
		padLen = padQueries
	}
	contentEnd := 0
	if len(extents) > 0 {
		contentEnd = extents[len(extents)-1].end
	}
	if contentEnd+padLen > end {
		end = contentEnd + padLen
	}

	logLen := 0
	for (1 << uint(logLen)) < end {
		logLen++
	}

	return RoundLayout{
		LogLen:       logLen,
		IsZK:         isZK,
		BlockOffsets: blockOffsets,
		PadLen:       padLen,
	}
}

// ZKCommitPoint complements every coordinate of point (1 - p[i]), matching
// crates/iop/src/basefold/layout.rs::zk_commit_point.
func ZKCommitPoint(point []field.B128) []field.B128 {
	out := make([]field.B128, len(point))
	for i, p := range point {
		out[i] = field.One.Add(p)
	}

	return out
}
