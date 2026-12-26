// Copyright IBM Corp. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// Goldilocks prime q = 0xffffffff00000001 and qInvNeg = -q^{-1} mod 2^64 = 0xfffffffeffffffff.
// All inputs/outputs are in gnark-crypto/field/goldilocks Montgomery form.
// Expects R14 = q, R15 = qInvNeg throughout.

// MONT_MUL computes DX = a * b * R^{-1} mod q, clobbering AX, CX, DX, BX.
#define MONT_MUL(a, b) \
	MOVQ  a, AX; \
	MULQ  b; \
	XORQ  BX, BX; \
	TESTQ AX, AX; \
	SETNE BL; \
	ADDQ  BX, DX; \
	MOVQ  DX, CX; \
	IMULQ R15, AX; \
	MULQ  R14; \
	ADDQ  CX, DX; \
	SETCS AL; \
	MOVQ  DX, CX; \
	SUBQ  R14, CX; \
	SETCC AH; \
	ORB   AH, AL; \
	CMOVQNE CX, DX

// MOD_ADD computes DX = (a + b) mod q, clobbering AX, CX, DX.
#define MOD_ADD(a, b) \
	MOVQ  a, DX; \
	ADDQ  b, DX; \
	SETCS AL; \
	MOVQ  DX, CX; \
	SUBQ  R14, CX; \
	SETCC AH; \
	ORB   AH, AL; \
	CMOVQNE CX, DX

// MOD_SUB computes DX = (a - b) mod q, clobbering CX, DX.
#define MOD_SUB(a, b) \
	MOVQ    a, DX; \
	SUBQ    b, DX; \
	LEAQ    (DX)(R14*1), CX; \
	CMOVQCS CX, DX

// MUL_BY_7 computes DX = 7 * a mod q (8a - a), clobbering AX, CX, DX, BX.
#define MUL_BY_7(a) \
	MOVQ a, BX; \
	MOD_ADD(BX, BX); \
	MOD_ADD(DX, DX); \
	MOD_ADD(DX, DX); \
	MOD_SUB(DX, BX)

// E2_MUL computes (dst0, dst1) = (a0 + a1*u) * (b0 + b1*u) mod (u^2 - 7),
// storing results into dst0, dst1 (may be stack slots or registers R8..R13).
// Clobbers AX, BX, CX, DX, SI, DI.
#define E2_MUL(dst0, dst1, a0, a1, b0, b1) \
	MONT_MUL(a0, b0); \
	MOVQ DX, SI; \
	MONT_MUL(a1, b1); \
	MOVQ DX, DI; \
	MOD_ADD(a0, a1); \
	MOVQ DX, dst0; \
	MOD_ADD(b0, b1); \
	MONT_MUL(dst0, DX); \
	MOD_SUB(DX, SI); \
	MOD_SUB(DX, DI); \
	MOVQ DX, dst1; \
	MUL_BY_7(DI); \
	MOD_ADD(DX, SI); \
	MOVQ DX, dst0

// func e4MulByBaseAsm(z, x *E4, y *fr.Element)
TEXT ·e4MulByBaseAsm(SB), NOSPLIT, $0-24
	MOVQ z+0(FP), R8
	MOVQ x+8(FP), R9
	MOVQ y+16(FP), R10

	MOVQ $0xffffffff00000001, R14
	MOVQ $0xfffffffeffffffff, R15

	MOVQ 0(R10), R11
	MOVQ 0(R9), SI
	MOVQ 8(R9), DI
	MOVQ 16(R9), R12
	MOVQ 24(R9), R13

	MONT_MUL(SI, R11)
	MOVQ DX, 0(R8)
	MONT_MUL(DI, R11)
	MOVQ DX, 8(R8)
	MONT_MUL(R12, R11)
	MOVQ DX, 16(R8)
	MONT_MUL(R13, R11)
	MOVQ DX, 24(R8)
	RET

// func e4MulAsm(z, x, y *E4)
// Stack frame (96 bytes, wiped before RET for secret hygiene):
//   0(SP)..24(SP):  x0, x1, x2, x3
//  32(SP)..56(SP):  y0, y1, y2, y3
//  64(SP)..72(SP):  a0, a1
//  80(SP)..88(SP):  b0, b1
TEXT ·e4MulAsm(SB), NOSPLIT, $96-24
	MOVQ x+8(FP), R8
	MOVQ y+16(FP), R9

	MOVQ $0xffffffff00000001, R14
	MOVQ $0xfffffffeffffffff, R15

	// Snapshot x and y to stack (aliasing-safe for z == x or z == y).
	MOVQ 0(R8), AX
	MOVQ AX, 0(SP)
	MOVQ 8(R8), AX
	MOVQ AX, 8(SP)
	MOVQ 16(R8), AX
	MOVQ AX, 16(SP)
	MOVQ 24(R8), AX
	MOVQ AX, 24(SP)

	MOVQ 0(R9), AX
	MOVQ AX, 32(SP)
	MOVQ 8(R9), AX
	MOVQ AX, 40(SP)
	MOVQ 16(R9), AX
	MOVQ AX, 48(SP)
	MOVQ 24(R9), AX
	MOVQ AX, 56(SP)

	// a = x.B0 * y.B0 -> 64(SP), 72(SP)
	E2_MUL(R10, R11, 0(SP), 8(SP), 32(SP), 40(SP))
	MOVQ R10, 64(SP)
	MOVQ R11, 72(SP)

	// b = x.B1 * y.B1 -> 80(SP), 88(SP)
	E2_MUL(R12, R13, 16(SP), 24(SP), 48(SP), 56(SP))
	MOVQ R12, 80(SP)
	MOVQ R13, 88(SP)

	// sx = x.B0 + x.B1 -> 0(SP), 8(SP); sy = y.B0 + y.B1 -> 32(SP), 40(SP)
	MOD_ADD(0(SP), 16(SP))
	MOVQ DX, 0(SP)
	MOD_ADD(8(SP), 24(SP))
	MOVQ DX, 8(SP)
	MOD_ADD(32(SP), 48(SP))
	MOVQ DX, 32(SP)
	MOD_ADD(40(SP), 56(SP))
	MOVQ DX, 40(SP)

	// c = sx * sy -> R10, R11
	E2_MUL(R10, R11, 0(SP), 8(SP), 32(SP), 40(SP))

	// c = c - a - b
	MOD_SUB(R10, 64(SP))
	MOD_SUB(DX, 80(SP))
	MOVQ DX, R10
	MOD_SUB(R11, 72(SP))
	MOD_SUB(DX, 88(SP))
	MOVQ DX, R11

	// z.B0.A0 = a0 + 7*b1, z.B0.A1 = a1 + b0
	MUL_BY_7(88(SP))
	MOD_ADD(DX, 64(SP))
	MOVQ DX, R12
	MOD_ADD(72(SP), 80(SP))
	MOVQ DX, R13

	MOVQ z+0(FP), R8
	MOVQ R12, 0(R8)
	MOVQ R13, 8(R8)
	MOVQ R10, 16(R8)
	MOVQ R11, 24(R8)

	// Wipe stack frame (secret hygiene).
	XORQ AX, AX
	MOVQ AX, 0(SP)
	MOVQ AX, 8(SP)
	MOVQ AX, 16(SP)
	MOVQ AX, 24(SP)
	MOVQ AX, 32(SP)
	MOVQ AX, 40(SP)
	MOVQ AX, 48(SP)
	MOVQ AX, 56(SP)
	MOVQ AX, 64(SP)
	MOVQ AX, 72(SP)
	MOVQ AX, 80(SP)
	MOVQ AX, 88(SP)
	RET
