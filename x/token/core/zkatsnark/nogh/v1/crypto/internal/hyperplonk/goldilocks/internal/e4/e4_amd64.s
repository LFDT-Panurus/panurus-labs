// Copyright IBM Corp. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// Goldilocks prime q = 0xffffffff00000001 and eps = 2^32 - 1 = 0x00000000ffffffff.
// All inputs/outputs are in gnark-crypto/field/goldilocks Montgomery form (R = 2^64).
// Expects R14 = q, R15 = eps throughout.
//
// Zero stack spills (uses XMM0..XMM9 for aliasing-safe snapshots, wiped before RET),
// zero partial-register AH/AL stalls, and single-MULQ Goldilocks Montgomery reduction
// using R^{-1} = 2^{-64} ≡ -2^{32} (mod q):
//   (hi*2^64 + lo1*2^32 + lo0) * 2^{-64} ≡ (hi + lo1) - (lo0 + lo1)*2^32 (mod q).
// Since hi <= q - 1 = 2^64 - 2^32 and lo1 <= 2^32 - 1, hi + lo1 <= 2^64 - 1 (never wraps!).

// MONT_MUL computes DX = a * b * R^{-1} mod q, clobbering AX, BX, CX, DX.
#define MONT_MUL(a, b) \
	MOVQ    a, AX; \
	MULQ    b; \
	MOVL    AX, BX; \
	SHRQ    $32, AX; \
	ADDQ    AX, BX; \
	ADDQ    AX, DX; \
	MOVQ    DX, CX; \
	SUBQ    R14, CX; \
	CMOVQCC CX, DX; \
	MOVQ    BX, CX; \
	SHLQ    $32, CX; \
	SHRQ    $32, BX; \
	NEGQ    BX; \
	ANDQ    R15, BX; \
	ADDQ    BX, CX; \
	SUBQ    CX, DX; \
	LEAQ    (DX)(R14*1), CX; \
	CMOVQCS CX, DX

// MOD_ADD computes DX = (a + b) mod q, clobbering AX, BX, CX, DX.
#define MOD_ADD(a, b) \
	MOVQ  a, DX; \
	ADDQ  b, DX; \
	SBBQ  BX, BX; \
	MOVQ  DX, CX; \
	SUBQ  R14, CX; \
	SBBQ  AX, AX; \
	NOTQ  AX; \
	ORQ   BX, AX; \
	CMOVQNE CX, DX

// MOD_SUB computes DX = (a - b) mod q, clobbering CX, DX.
#define MOD_SUB(a, b) \
	MOVQ    a, DX; \
	SUBQ    b, DX; \
	LEAQ    (DX)(R14*1), CX; \
	CMOVQCS CX, DX

// MUL_BY_7 computes DX = 7 * a mod q (8a - a), clobbering AX, BX, CX, DX, BP.
#define MUL_BY_7(a) \
	MOVQ a, BP; \
	MOD_ADD(BP, BP); \
	MOD_ADD(DX, DX); \
	MOD_ADD(DX, DX); \
	MOD_SUB(DX, BP)

// E2_MUL computes (dst0, dst1) = (a0 + a1*u) * (b0 + b1*u) mod (u^2 - 7).
// Inputs a0, a1, b0, b1 must be GP registers distinct from AX, BX, CX, DX, BP, SI, DI, dst0, dst1.
// Clobbers AX, BX, CX, DX, BP, SI, DI.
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
	MOVQ $0x00000000ffffffff, R15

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
// Uses XMM0..XMM5 for zero-stack-spill storage (wiped before RET).
// Frame size $8 ensures Go's amd64 prologue saves/restores BP (clobbered by MUL_BY_7).
TEXT ·e4MulAsm(SB), NOSPLIT, $8-24
	MOVQ x+8(FP), AX
	MOVQ y+16(FP), BX

	MOVQ $0xffffffff00000001, R14
	MOVQ $0x00000000ffffffff, R15

	// Load x.B0 = (R8, R9), y.B0 = (R10, R11); snapshot x.B1 in XMM0/XMM1, y.B1 in XMM2/XMM3.
	MOVQ 0(AX), R8
	MOVQ 8(AX), R9
	MOVQ 16(AX), X0
	MOVQ 24(AX), X1
	MOVQ 0(BX), R10
	MOVQ 8(BX), R11
	MOVQ 16(BX), X2
	MOVQ 24(BX), X3

	// a = x.B0 * y.B0 -> (R12, R13), save in (X4, X5)
	E2_MUL(R12, R13, R8, R9, R10, R11)
	MOVQ R12, X4
	MOVQ R13, X5

	// Compute sx = x.B0 + x.B1 and sy = y.B0 + y.B1 into (X6, X7) and (X8, X9)
	MOVQ X0, R12
	MOD_ADD(R8, R12)
	MOVQ DX, X6
	MOVQ X1, R13
	MOD_ADD(R9, R13)
	MOVQ DX, X7

	MOVQ X2, R8
	MOD_ADD(R10, R8)
	MOVQ DX, X8
	MOVQ X3, R9
	MOD_ADD(R11, R9)
	MOVQ DX, X9

	// b = x.B1 * y.B1 -> (R10, R11) using R12=x2, R13=x3, R8=y2, R9=y3
	E2_MUL(R10, R11, R12, R13, R8, R9)
	MOVQ R10, X0
	MOVQ R11, X1

	// c = sx * sy -> (R12, R13)
	MOVQ X6, R8
	MOVQ X7, R9
	MOVQ X8, R10
	MOVQ X9, R11
	E2_MUL(R12, R13, R8, R9, R10, R11)

	// c = c - a - b
	MOVQ X4, R8
	MOVQ X5, R9
	MOVQ X0, R10
	MOVQ X1, R11

	MOD_SUB(R12, R8)
	MOD_SUB(DX, R10)
	MOVQ DX, R12
	MOD_SUB(R13, R9)
	MOD_SUB(DX, R11)
	MOVQ DX, R13

	// z.B0.A0 = a0 + 7*b1, z.B0.A1 = a1 + b0
	MUL_BY_7(R11)
	MOD_ADD(DX, R8)
	MOVQ DX, SI
	MOD_ADD(R9, R10)
	MOVQ DX, DI

	MOVQ z+0(FP), AX
	MOVQ SI, 0(AX)
	MOVQ DI, 8(AX)
	MOVQ R12, 16(AX)
	MOVQ R13, 24(AX)

	// Wipe XMM scratch registers (secret hygiene).
	PXOR X0, X0
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	PXOR X4, X4
	PXOR X5, X5
	PXOR X6, X6
	PXOR X7, X7
	PXOR X8, X8
	PXOR X9, X9
	RET
