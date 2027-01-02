// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build purego || !amd64

package inner

import "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"

func evalWordsLUT8(dst []field.B128, lut *[8][256]field.B128, words []uint64) {
	for i, w := range words[:len(dst)] {
		dst[i] = evalWordLUT8(lut, w)
	}
}
