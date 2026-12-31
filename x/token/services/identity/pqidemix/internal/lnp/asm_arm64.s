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

// func nttForwardArm64(c *[D]int64, roots *[D]uint64, p, pinvNeg, r2 uint64)
// Forward 64-point negacyclic NTT in 64-bit Montgomery domain (branchless).
TEXT ·nttForwardArm64(SB), NOSPLIT, $0-40
	MOVD c+0(FP), R0
	MOVD roots+8(FP), R1
	MOVD p+16(FP), R2
	MOVD pinvNeg+24(FP), R3
	MOVD r2+32(FP), R4

	// Pass 1: convert c[0..63] into Montgomery domain (c[j] * r2 * 2^-64 mod p).
	MOVD R0, R5
	MOVD $64, R6
fwd_mont_loop:
	MOVD   (R5), R7
	MUL    R7, R4, R8
	UMULH  R7, R4, R9
	MUL    R8, R3, R10
	MUL    R10, R2, R11
	UMULH  R10, R2, R12
	ADDS   R11, R8, ZR
	ADC    R12, R9, R8
	SUBS   R2, R8, R9
	CSEL   HS, R9, R8, R8
	MOVD.P R8, 8(R5)
	SUBS   $1, R6, R6
	BNE    fwd_mont_loop

	// Pass 2: 6 Cooley-Tukey stages (length = 32, 16, 8, 4, 2, 1).
	MOVD $32, R5       // length
	MOVD $8, R6        // root byte offset (k=1..63 -> 8..504)
fwd_stage_loop:
	MOVD $0, R7        // start byte offset (0..512)
	LSL  $3, R5, R8    // lenBytes = length * 8
	LSL  $1, R8, R9    // stepBytes = 2 * lenBytes
fwd_block_loop:
	MOVD (R1)(R6), R10 // root = roots[k]
	ADD  $8, R6, R6
	ADD  R7, R0, R11   // &c[start]
	ADD  R8, R11, R12  // &c[start + length]
	MOVD R5, R13       // butterfly count = length
fwd_bfly_loop:
	MOVD  (R11), R14   // u
	MOVD  (R12), R15   // v
	MUL   R10, R15, R16
	UMULH R10, R15, R17
	MUL   R16, R3, R19
	MUL   R19, R2, R20
	UMULH R19, R2, R21
	ADDS  R20, R16, ZR
	ADC   R21, R17, R16
	SUBS  R2, R16, R17
	CSEL  HS, R17, R16, R16 // t = montMul(root, v)

	// c[j] = (u + t) mod p
	ADD    R16, R14, R17
	SUBS   R2, R17, R19
	CSEL   HS, R19, R17, R17
	MOVD.P R17, 8(R11)

	// c[j+length] = (u - t) mod p
	SUBS   R16, R14, R17
	ADD    R2, R17, R19
	CSEL   LO, R19, R17, R17
	MOVD.P R17, 8(R12)

	SUBS $1, R13, R13
	BNE  fwd_bfly_loop

	ADD  R9, R7, R7
	CMP  $512, R7
	BLO  fwd_block_loop

	LSR  $1, R5, R5
	CBNZ R5, fwd_stage_loop
	RET

// func nttInverseScaledArm64(out *[D]uint64, in *[D]int64, negRoots *[D]uint64, p, pinvNeg, scaleConst uint64)
// Inverse 64-point negacyclic NTT with fused Montgomery exit + scaleConst multiply (branchless).
TEXT ·nttInverseScaledArm64(SB), NOSPLIT, $0-48
	MOVD out+0(FP), R0
	MOVD in+8(FP), R1
	MOVD negRoots+16(FP), R2
	MOVD p+24(FP), R3
	MOVD pinvNeg+32(FP), R4
	MOVD scaleConst+40(FP), R22

	// Copy in[0..63] to out[0..63].
	MOVD R0, R5
	MOVD R1, R6
	MOVD $64, R7
inv_copy_loop:
	MOVD.P 8(R6), R8
	MOVD.P R8, 8(R5)
	SUBS   $1, R7, R7
	BNE    inv_copy_loop

	// 6 Gentleman-Sande stages (length = 1, 2, 4, 8, 16, 32).
	MOVD $1, R5        // length
	MOVD $512, R6      // root byte offset (decremented before load: k=63..1)
inv_stage_loop:
	MOVD $0, R7        // start byte offset
	LSL  $3, R5, R8    // lenBytes = length * 8
	LSL  $1, R8, R9    // stepBytes = 2 * lenBytes
inv_block_loop:
	SUB  $8, R6, R6
	MOVD (R2)(R6), R10 // root = negRoots[k]
	ADD  R7, R0, R11   // &out[start]
	ADD  R8, R11, R12  // &out[start + length]
	MOVD R5, R13       // butterfly count = length
inv_bfly_loop:
	MOVD   (R11), R14  // t
	MOVD   (R12), R15  // v

	// out[j] = (t + v) mod p
	ADD    R15, R14, R16
	SUBS   R3, R16, R17
	CSEL   HS, R17, R16, R16
	MOVD.P R16, 8(R11)

	// diff = (t - v) mod p
	SUBS   R15, R14, R16
	ADD    R3, R16, R17
	CSEL   LO, R17, R16, R16

	// out[j+length] = montMul(root, diff)
	MUL    R10, R16, R17
	UMULH  R10, R16, R19
	MUL    R17, R4, R20
	MUL    R20, R3, R21
	UMULH  R20, R3, R23
	ADDS   R21, R17, ZR
	ADC    R23, R19, R17
	SUBS   R3, R17, R19
	CSEL   HS, R19, R17, R17
	MOVD.P R17, 8(R12)

	SUBS $1, R13, R13
	BNE  inv_bfly_loop

	ADD  R9, R7, R7
	CMP  $512, R7
	BLO  inv_block_loop

	LSL  $1, R5, R5
	CMP  $64, R5
	BLO  inv_stage_loop

	// Final scale by scaleConst and leave Montgomery domain.
	MOVD R0, R5
	MOVD $64, R6
inv_scale_loop:
	MOVD   (R5), R7
	MUL    R7, R22, R8
	UMULH  R7, R22, R9
	MUL    R8, R4, R10
	MUL    R10, R3, R11
	UMULH  R10, R3, R12
	ADDS   R11, R8, ZR
	ADC    R12, R9, R8
	SUBS   R3, R8, R9
	CSEL   HS, R9, R8, R8
	MOVD.P R8, 8(R5)
	SUBS   $1, R6, R6
	BNE    inv_scale_loop
	RET
