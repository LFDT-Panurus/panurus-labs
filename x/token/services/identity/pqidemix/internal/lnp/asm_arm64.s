// Copyright IBM Corp. All Rights Reserved.
//
// SPDX-License-Identifier: Apache-2.0

//go:build arm64 && !purego

#include "textflag.h"

// func crtPolyMACArm64(acc, a, b *[64]uint64, p, pinvNeg uint64)
// Computes acc[j] = (acc[j] + montMul(a[j], b[j])) mod p for j in [0, 64),
// where p < 2^50 and p * pinvNeg == -1 (mod 2^64).
TEXT ·crtPolyMACArm64(SB), NOSPLIT, $0-40
	MOVD acc+0(FP), R0
	MOVD a+8(FP), R1
	MOVD b+16(FP), R2
	MOVD p+24(FP), R3
	MOVD pinvNeg+32(FP), R4
	MOVD $64, R5

mac_loop:
	MOVD.P 8(R1), R6
	MOVD.P 8(R2), R7
	MUL    R6, R7, R8
	UMULH  R6, R7, R9
	MUL    R8, R4, R10
	MUL    R10, R3, R11
	UMULH  R10, R3, R12
	ADDS   R11, R8, ZR
	ADC    R12, R9, R8
	SUBS   R3, R8, R9
	CSEL   HS, R9, R8, R8
	MOVD   (R0), R10
	ADD    R8, R10, R10
	SUBS   R3, R10, R11
	CSEL   HS, R11, R10, R10
	MOVD.P R10, 8(R0)
	SUBS   $1, R5, R5
	BNE    mac_loop
	RET
