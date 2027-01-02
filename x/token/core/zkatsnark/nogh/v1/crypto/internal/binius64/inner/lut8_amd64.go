// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

package inner

import "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"

func evalWordsLUT8(dst []field.B128, lut *[8][256]field.B128, words []uint64) {
	if len(dst) == 0 {
		return
	}
	if lut == nil {
		panic("binius64/inner: evalWordsLUT8 nil lut")
	}
	if len(words) < len(dst) {
		panic("binius64/inner: evalWordsLUT8 words shorter than dst")
	}
	evalWordsLUT8Asm(dst, lut, words[:len(dst)])
}

//go:noescape
func evalWordsLUT8Asm(dst []field.B128, lut *[8][256]field.B128, words []uint64)
