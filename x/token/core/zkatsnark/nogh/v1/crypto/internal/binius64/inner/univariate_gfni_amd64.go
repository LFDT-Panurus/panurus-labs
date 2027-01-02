// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

package inner

import (
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"golang.org/x/sys/cpu"
)

var useGFNIUnivariateSkip = cpu.X86.HasAVX512GFNI && cpu.X86.HasAVX512F && cpu.X86.HasAVX512BW && cpu.X86.HasAVX512VL

func hasGFNIUnivariateSkip() bool {
	return useGFNIUnivariateSkip
}

func univariateSkipGFNI(
	eqLo, eqHi []uint64,
	aB, bB, cB *[8][]byte,
	mat *[8]uint64,
	nChunks int,
) field.B128 {
	if nChunks <= 0 {
		return field.Zero
	}
	if mat == nil {
		panic("binius64/inner: univariateSkipGFNI nil mat")
	}
	need := nChunks * 64
	if len(eqLo) < need || len(eqHi) < need {
		panic("binius64/inner: univariateSkipGFNI eqLo/eqHi shorter than 64*nChunks")
	}
	var aPtrs, bPtrs, cPtrs [8]*byte
	for j := range 8 {
		if len(aB[j]) < need || len(bB[j]) < need || len(cB[j]) < need {
			panic("binius64/inner: univariateSkipGFNI byte plane shorter than 64*nChunks")
		}
		aPtrs[j] = &aB[j][0]
		bPtrs[j] = &bB[j][0]
		cPtrs[j] = &cB[j][0]
	}
	var acc [8]field.B128
	univariateSkipGFNIAsm(&acc, &eqLo[0], &eqHi[0], &aPtrs, &bPtrs, &cPtrs, mat, nChunks)
	var res field.B128
	for b := range 8 {
		res = res.Add(acc[b].Mul(field.FromB8(1 << uint(b))))
	}
	clear(acc[:])

	return res
}

//go:noescape
func univariateSkipGFNIAsm(
	acc *[8]field.B128,
	eqLo *uint64,
	eqHi *uint64,
	aPtrs *[8]*byte,
	bPtrs *[8]*byte,
	cPtrs *[8]*byte,
	mat *[8]uint64,
	nChunks int,
)
