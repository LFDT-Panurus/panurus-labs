//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"unsafe"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"golang.org/x/sys/cpu"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

var hasAVX512F = cpu.X86.HasAVX512F

//go:noescape
func difFFTBaseStageAVX512Asm(uPtr, vPtr, twPtr *uint64, count int)

//go:noescape
func difFFTE4StageAVX512Asm(uPtr, vPtr, twPtr *uint64, count int)

//go:noescape
func subVecBaseAVX512Asm(dst, src *uint64, count int)

func difFFTBaseButterflies(u, v, tw []fr.Element) {
	n := len(u)
	i := 0
	if hasAVX512F && n >= 8 {
		n8 := n &^ 7
		difFFTBaseStageAVX512Asm(
			(*uint64)(unsafe.Pointer(&u[0])),
			(*uint64)(unsafe.Pointer(&v[0])),
			(*uint64)(unsafe.Pointer(&tw[0])),
			n8,
		)
		i = n8
	}
	var diff fr.Element
	for ; i < n; i++ {
		a, b := u[i], v[i]
		u[i].Add(&a, &b)
		diff.Sub(&a, &b)
		v[i].Mul(&diff, &tw[i])
	}
}

func difFFTE4Butterflies(u, v []e4.E4, tw []fr.Element) {
	n := len(u)
	i := 0
	if hasAVX512F && n >= 2 {
		n2 := n &^ 1
		difFFTE4StageAVX512Asm(
			(*uint64)(unsafe.Pointer(&u[0])),
			(*uint64)(unsafe.Pointer(&v[0])),
			(*uint64)(unsafe.Pointer(&tw[0])),
			n2,
		)
		i = n2
	}
	var diff e4.E4
	for ; i < n; i++ {
		a, b := u[i], v[i]
		u[i].Add(&a, &b)
		diff.Sub(&a, &b)
		v[i].MulByBase(&diff, &tw[i])
	}
}

func subVecBase(dst, src []fr.Element) {
	n := len(dst)
	i := 0
	if hasAVX512F && n >= 8 {
		n8 := n &^ 7
		subVecBaseAVX512Asm(
			(*uint64)(unsafe.Pointer(&dst[0])),
			(*uint64)(unsafe.Pointer(&src[0])),
			n8,
		)
		i = n8
	}
	for ; i < n; i++ {
		dst[i].Sub(&dst[i], &src[i])
	}
}

func subVecE4(dst, src []e4.E4) {
	n := len(dst)
	i := 0
	if hasAVX512F && n >= 2 {
		n2 := n &^ 1
		subVecBaseAVX512Asm(
			(*uint64)(unsafe.Pointer(&dst[0])),
			(*uint64)(unsafe.Pointer(&src[0])),
			n2*4,
		)
		i = n2
	}
	for ; i < n; i++ {
		dst[i].Sub(&dst[i], &src[i])
	}
}
