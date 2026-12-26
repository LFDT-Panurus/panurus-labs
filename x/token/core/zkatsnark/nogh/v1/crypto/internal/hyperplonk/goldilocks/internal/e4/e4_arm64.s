// Copyright IBM Corp. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build arm64 && !purego

#include "textflag.h"

// Goldilocks prime q = 0xffffffff00000001 and qInvNeg = -q^{-1} mod 2^64 = 0xfffffffeffffffff.
// All inputs/outputs are in gnark-crypto/field/goldilocks Montgomery form.

// MONT_MUL computes dst = a * b * R^{-1} mod q, clobbering t1, t2.
// Expects R26 = q, R27 = qInvNeg.
#define MONT_MUL(dst, a, b, t1, t2) \
	MUL   a, b, t1; \
	UMULH a, b, t2; \
	CMP   $0, t1; \
	CINC  NE, t2, t2; \
	MUL   t1, R27, t1; \
	UMULH t1, R26, t1; \
	ADDS  t1, t2, dst; \
	CSET  CS, t2; \
	SUBS  R26, dst, t1; \
	CINC  CS, t2, t2; \
	CMP   $0, t2; \
	CSEL  NE, t1, dst, dst

// MOD_ADD computes dst = (a + b) mod q, clobbering t1, t2. Expects R26 = q.
#define MOD_ADD(dst, a, b, t1, t2) \
	ADDS  a, b, dst; \
	CSET  CS, t2; \
	SUBS  R26, dst, t1; \
	CINC  CS, t2, t2; \
	CMP   $0, t2; \
	CSEL  NE, t1, dst, dst

// MOD_SUB computes dst = (a - b) mod q, clobbering t1. Expects R26 = q.
#define MOD_SUB(dst, a, b, t1) \
	SUBS  b, a, dst; \
	ADD   R26, dst, t1; \
	CSEL  CC, t1, dst, dst

// MUL_BY_7 computes dst = 7 * a mod q (8a - a), clobbering t1, t2, t3. Expects R26 = q.
#define MUL_BY_7(dst, a, t1, t2, t3) \
	MOD_ADD(t3, a, a, t1, t2); \
	MOD_ADD(t3, t3, t3, t1, t2); \
	MOD_ADD(t3, t3, t3, t1, t2); \
	MOD_SUB(dst, t3, a, t1)

// E2_MUL computes (r0, r1) = (a0 + a1*u) * (b0 + b1*u) mod (u^2 - 7).
// Clobbers t1, t2, t3, t4, t5. r0 and r1 must not alias a0, a1, b0, b1.
#define E2_MUL(r0, r1, a0, a1, b0, b1, t1, t2, t3, t4, t5) \
	MONT_MUL(t4, a0, b0, t1, t2); \
	MONT_MUL(t5, a1, b1, t1, t2); \
	MOD_ADD(r0, a0, a1, t1, t2); \
	MOD_ADD(r1, b0, b1, t1, t2); \
	MONT_MUL(r1, r0, r1, t1, t2); \
	MOD_SUB(r1, r1, t4, t1); \
	MOD_SUB(r1, r1, t5, t1); \
	MUL_BY_7(t3, t5, t1, t2, r0); \
	MOD_ADD(r0, t4, t3, t1, t2)

// func e4MulByBaseAsm(z, x *E4, y *fr.Element)
TEXT ·e4MulByBaseAsm(SB), NOSPLIT, $0-24
	MOVD z+0(FP), R0
	MOVD x+8(FP), R1
	MOVD y+16(FP), R2

	MOVD $0xffffffff00000001, R26
	MOVD $0xfffffffeffffffff, R27

	MOVD 0(R2), R7
	MOVD 0(R1), R3
	MOVD 8(R1), R4
	MOVD 16(R1), R5
	MOVD 24(R1), R6

	MONT_MUL(R8, R3, R7, R12, R13)
	MONT_MUL(R9, R4, R7, R12, R13)
	MONT_MUL(R10, R5, R7, R12, R13)
	MONT_MUL(R11, R6, R7, R12, R13)

	MOVD R8, 0(R0)
	MOVD R9, 8(R0)
	MOVD R10, 16(R0)
	MOVD R11, 24(R0)
	RET

// func e4MulAsm(z, x, y *E4)
TEXT ·e4MulAsm(SB), NOSPLIT, $0-24
	MOVD z+0(FP), R0
	MOVD x+8(FP), R1
	MOVD y+16(FP), R2

	MOVD $0xffffffff00000001, R26
	MOVD $0xfffffffeffffffff, R27

	// Load x = (R3, R4, R5, R6), y = (R7, R8, R9, R10)
	MOVD 0(R1), R3
	MOVD 8(R1), R4
	MOVD 16(R1), R5
	MOVD 24(R1), R6

	MOVD 0(R2), R7
	MOVD 8(R2), R8
	MOVD 16(R2), R9
	MOVD 24(R2), R10

	// a = x.B0 * y.B0 -> (R11, R12)
	E2_MUL(R11, R12, R3, R4, R7, R8, R19, R20, R21, R22, R23)
	// b = x.B1 * y.B1 -> (R13, R14)
	E2_MUL(R13, R14, R5, R6, R9, R10, R19, R20, R21, R22, R23)

	// sx = x.B0 + x.B1 -> (R3, R4)
	MOD_ADD(R3, R3, R5, R19, R20)
	MOD_ADD(R4, R4, R6, R19, R20)
	// sy = y.B0 + y.B1 -> (R7, R8)
	MOD_ADD(R7, R7, R9, R19, R20)
	MOD_ADD(R8, R8, R10, R19, R20)

	// c = sx * sy -> (R15, R16)
	E2_MUL(R15, R16, R3, R4, R7, R8, R19, R20, R21, R22, R23)

	// c = c - a - b
	MOD_SUB(R15, R15, R11, R19)
	MOD_SUB(R15, R15, R13, R19)
	MOD_SUB(R16, R16, R12, R19)
	MOD_SUB(R16, R16, R14, R19)

	// z.B0.A0 = a0 + 7*b1, z.B0.A1 = a1 + b0
	MUL_BY_7(R24, R14, R19, R20, R21)
	MOD_ADD(R24, R11, R24, R19, R20)
	MOD_ADD(R25, R12, R13, R19, R20)

	// Store z = (R24, R25, R15, R16)
	MOVD R24, 0(R0)
	MOVD R25, 8(R0)
	MOVD R15, 16(R0)
	MOVD R16, 24(R0)
	RET
