/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"sync"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

const maxPoolLog = 24

var (
	baseSlabPools [maxPoolLog + 1]sync.Pool
	e4SlabPools   [maxPoolLog + 1]sync.Pool
)

func getBaseSlab(logN int) []fr.Element {
	n := 1 << logN
	if logN >= 12 && logN <= maxPoolLog {
		if p, ok := baseSlabPools[logN].Get().(*[]fr.Element); ok && p != nil && len(*p) == n {
			return *p
		}
	}

	return make([]fr.Element, n)
}

func putBaseSlab(s []fr.Element, logN int) {
	if s == nil {
		return
	}
	clear(s)
	if logN >= 12 && logN <= maxPoolLog && len(s) == 1<<logN {
		baseSlabPools[logN].Put(&s)
	}
}

func getE4Slab(logN int) []e4.E4 {
	n := 1 << logN
	if logN >= 11 && logN <= maxPoolLog {
		if p, ok := e4SlabPools[logN].Get().(*[]e4.E4); ok && p != nil && len(*p) == n {
			return *p
		}
	}

	return make([]e4.E4, n)
}

func putE4Slab(s []e4.E4, logN int) {
	if s == nil {
		return
	}
	clear(s)
	if logN >= 11 && logN <= maxPoolLog && len(s) == 1<<logN {
		e4SlabPools[logN].Put(&s)
	}
}
