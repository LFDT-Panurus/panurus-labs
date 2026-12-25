//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

// BN254 scalar field modulus q = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
// qInvNeg = -q^{-1} mod 2^64 = 0xc2e1f593efffffff
#define QINVNEG 0xc2e1f593efffffff

// MONT_REDUCE_STEP performs (t + m*q) >> 64 where m = T0 * QINVNEG mod 2^64.
// Inputs: T0..T3 = t0..t3, T4 = t4.
// Output: T1..T4 = new t0..t3. Clobbers AX, BX, DX, BP, T0.
#define MONT_REDUCE_STEP(T0, T1, T2, T3, T4) \
	MOVQ  $QINVNEG, DX; \
	IMULQ T0, DX; \
	XORQ  BP, BP; \
	MULXQ ·frModulus+0(SB), AX, BX;  ADCXQ AX, T0; ADOXQ BX, T1; \
	MULXQ ·frModulus+8(SB), AX, BX;  ADCXQ AX, T1; ADOXQ BX, T2; \
	MULXQ ·frModulus+16(SB), AX, BX; ADCXQ AX, T2; ADOXQ BX, T3; \
	MULXQ ·frModulus+24(SB), AX, BX; ADCXQ AX, T3; ADOXQ BX, T4; ADCXQ BP, T4

// CIOS_STEP_0 computes iteration 0: t = (x * y[0] + m*q) >> 64.
// Inputs: XP points to x (< 4q), YP points to y (< q).
// Outputs: R9, R10, R11, CX = new t0..t3. Clobbers AX, BX, DX, BP, R8.
#define CIOS_STEP_0(XP, YP) \
	MOVQ  0(YP), DX; \
	MULXQ 0(XP), R8, R9; \
	MULXQ 8(XP), AX, R10;  ADDQ AX, R9; \
	MULXQ 16(XP), AX, R11; ADCQ AX, R10; \
	MULXQ 24(XP), AX, CX;  ADCQ AX, R11; ADCQ $0, CX; \
	MONT_REDUCE_STEP(R8, R9, R10, R11, CX)

// CIOS_STEP_N computes iteration k (k=1..3): t = (t + x * y[k] + m*q) >> 64.
// Inputs: XP points to x (< 4q), YOFF(YP) = y[k], T0..T3 = t0..t3.
// Outputs: T1..T4 = new t0..t3. Clobbers AX, BX, DX, BP, T0.
#define CIOS_STEP_N(XP, YOFF, YP, T0, T1, T2, T3, T4) \
	MOVQ  YOFF(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, T0; ADOXQ BX, T1; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, T1; ADOXQ BX, T2; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, T2; ADOXQ BX, T3; \
	MULXQ 24(XP), AX, T4; ADCXQ AX, T3; ADOXQ BP, T4; ADCXQ BP, T4; \
	MONT_REDUCE_STEP(T0, T1, T2, T3, T4)

// MONT_MUL_LAZY_MEM computes montMulLazy(*XP, *YP) < 2q into (CX, R8, R9, R10).
// Preserves XP, YP, SI, DI, R12..R15. Clobbers AX, BX, CX, DX, BP, R8..R11.
#define MONT_MUL_LAZY_MEM(XP, YP) \
	CIOS_STEP_0(XP, YP); \
	CIOS_STEP_N(XP, 8, YP, R9, R10, R11, CX, R8); \
	CIOS_STEP_N(XP, 16, YP, R10, R11, CX, R8, R9); \
	CIOS_STEP_N(XP, 24, YP, R11, CX, R8, R9, R10)

// REDUCE_2Q reduces (A0, A1, A2, A3) in [0, 4q) to [0, 2q) in place using T0..T3 as scratch.
#define REDUCE_2Q(A0, A1, A2, A3, T0, T1, T2, T3) \
	MOVQ A0, T0; SUBQ ·frModulus2+0(SB), T0; \
	MOVQ A1, T1; SBBQ ·frModulus2+8(SB), T1; \
	MOVQ A2, T2; SBBQ ·frModulus2+16(SB), T2; \
	MOVQ A3, T3; SBBQ ·frModulus2+24(SB), T3; \
	CMOVQCC T0, A0; \
	CMOVQCC T1, A1; \
	CMOVQCC T2, A2; \
	CMOVQCC T3, A3

// REDUCE_Q reduces (A0, A1, A2, A3) in [0, 2q) to canonical [0, q) in place using T0..T3 as scratch.
#define REDUCE_Q(A0, A1, A2, A3, T0, T1, T2, T3) \
	MOVQ A0, T0; SUBQ ·frModulus+0(SB), T0; \
	MOVQ A1, T1; SBBQ ·frModulus+8(SB), T1; \
	MOVQ A2, T2; SBBQ ·frModulus+16(SB), T2; \
	MOVQ A3, T3; SBBQ ·frModulus+24(SB), T3; \
	CMOVQCC T0, A0; \
	CMOVQCC T1, A1; \
	CMOVQCC T2, A2; \
	CMOVQCC T3, A3

// LAZY_ADD_SUB_SP computes u = (X + Y) mod 2q -> (R8..R11) and d = X - Y + 2q -> DOFF(SP)
// where X is at mem(XP) and Y is at mem(YP), both in [0, 2q).
// Clobbers AX, BX, CX, DX, BP, R8..R11.
#define LAZY_ADD_SUB_SP(XP, YP, DOFF) \
	MOVQ 0(XP), R8;  MOVQ R8, AX;  ADDQ 0(YP), R8; \
	MOVQ 8(XP), R9;  MOVQ R9, BX;  ADCQ 8(YP), R9; \
	MOVQ 16(XP), R10; MOVQ R10, CX; ADCQ 16(YP), R10; \
	MOVQ 24(XP), R11; MOVQ R11, DX; ADCQ 24(YP), R11; \
	SUBQ 0(YP), AX;  SBBQ 8(YP), BX; SBBQ 16(YP), CX; SBBQ 24(YP), DX; \
	ADDQ ·frModulus2+0(SB), AX;  ADCQ ·frModulus2+8(SB), BX; \
	ADCQ ·frModulus2+16(SB), CX; ADCQ ·frModulus2+24(SB), DX; \
	MOVQ AX, (DOFF)(SP); MOVQ BX, (DOFF+8)(SP); MOVQ CX, (DOFF+16)(SP); MOVQ DX, (DOFF+24)(SP); \
	REDUCE_2Q(R8, R9, R10, R11, AX, BX, CX, DX)

// LAZY_ADD_SUB_MOD2Q computes u = (X + Y) mod 2q -> mem(UP) and v = (X - Y) mod 2q -> mem(VP)
// where X is at mem(XP) and Y is at mem(YP), both in [0, 2q). Safe when UP==XP and/or VP==YP.
#define LAZY_ADD_SUB_MOD2Q(XP, YP, UP, VP) \
	MOVQ 0(XP), R8;  MOVQ R8, AX;  ADDQ 0(YP), R8; \
	MOVQ 8(XP), R9;  MOVQ R9, BX;  ADCQ 8(YP), R9; \
	MOVQ 16(XP), R10; MOVQ R10, CX; ADCQ 16(YP), R10; \
	MOVQ 24(XP), R11; MOVQ R11, DX; ADCQ 24(YP), R11; \
	SUBQ 0(YP), AX;  SBBQ 8(YP), BX; SBBQ 16(YP), CX; SBBQ 24(YP), DX; \
	SBBQ R12, R12; \
	/* Store u first (after all loads from XP/YP) so R8..R11 are free for masked 2q. */ \
	MOVQ R8, 0(UP); MOVQ R9, 8(UP); MOVQ R10, 16(UP); MOVQ R11, 24(UP); \
	SUBQ ·frModulus2+0(SB), R8; \
	SBBQ ·frModulus2+8(SB), R9; \
	SBBQ ·frModulus2+16(SB), R10; \
	SBBQ ·frModulus2+24(SB), R11; \
	CMOVQCS 0(UP), R8; \
	CMOVQCS 8(UP), R9; \
	CMOVQCS 16(UP), R10; \
	CMOVQCS 24(UP), R11; \
	MOVQ R8, 0(UP); MOVQ R9, 8(UP); MOVQ R10, 16(UP); MOVQ R11, 24(UP); \
	MOVQ ·frModulus2+0(SB), R8;  ANDQ R12, R8; \
	MOVQ ·frModulus2+8(SB), R9;  ANDQ R12, R9; \
	MOVQ ·frModulus2+16(SB), R10; ANDQ R12, R10; \
	MOVQ ·frModulus2+24(SB), R11; ANDQ R12, R11; \
	ADDQ R8, AX; ADCQ R9, BX; ADCQ R10, CX; ADCQ R11, DX; \
	MOVQ AX, 0(VP); MOVQ BX, 8(VP); MOVQ CX, 16(VP); MOVQ DX, 24(VP)

// func mulVecLazyAsm(dst, src, tw *fr.Element, n int)
TEXT ·mulVecLazyAsm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ tw+16(FP), R14
	MOVQ n+24(FP), R15
	TESTQ R15, R15
	JZ   mulVecDone

mulVecLoop:
	MONT_MUL_LAZY_MEM(SI, R14)
	MOVQ CX, 0(DI)
	MOVQ R8, 8(DI)
	MOVQ R9, 16(DI)
	MOVQ R10, 24(DI)
	ADDQ $32, DI
	ADDQ $32, SI
	ADDQ $32, R14
	DECQ R15
	JNZ  mulVecLoop

mulVecDone:
	RET

// func fromMontLazyAsm(a *fr.Element, n int)
TEXT ·fromMontLazyAsm(SB), NOSPLIT, $0-16
	MOVQ a+0(FP), DI
	MOVQ n+8(FP), R15
	TESTQ R15, R15
	JZ   fromMontDone

fromMontLoop:
	MOVQ 0(DI), R8
	MOVQ 8(DI), R9
	MOVQ 16(DI), R10
	MOVQ 24(DI), R11

	XORQ CX, CX
	MONT_REDUCE_STEP(R8, R9, R10, R11, CX)
	XORQ R8, R8
	MONT_REDUCE_STEP(R9, R10, R11, CX, R8)
	XORQ R9, R9
	MONT_REDUCE_STEP(R10, R11, CX, R8, R9)
	XORQ R10, R10
	MONT_REDUCE_STEP(R11, CX, R8, R9, R10)

	MOVQ CX, 0(DI)
	MOVQ R8, 8(DI)
	MOVQ R9, 16(DI)
	MOVQ R10, 24(DI)

	ADDQ $32, DI
	DECQ R15
	JNZ  fromMontLoop

fromMontDone:
	RET

// RADIX4_BUTTERFLY_GEN performs one general radix-4 DIF butterfly at pointers:
//   DI = &a[i], R13 = strideBytes (q*32), SI = &tw0[i], R14 = &tw1[i]
// Uses 128 bytes of stack scratch at 0(SP)..127(SP):
//   0(SP)  : u0 (32 B)
//   32(SP) : u1 (32 B)
//   64(SP) : u2 (32 B)
//   96(SP) : d  (32 B temp)
// Clobbers AX, BX, CX, DX, BP, R8..R12, R15.
#define RADIX4_BUTTERFLY_GEN() \
	LEAQ (DI)(R13*2), R15; \
	LAZY_ADD_SUB_SP(DI, R15, 96); \
	MOVQ R8, 0(SP); MOVQ R9, 8(SP); MOVQ R10, 16(SP); MOVQ R11, 24(SP); \
	LEAQ 96(SP), R15; \
	MONT_MUL_LAZY_MEM(R15, SI); \
	MOVQ CX, 64(SP); MOVQ R8, 72(SP); MOVQ R9, 80(SP); MOVQ R10, 88(SP); \
	LEAQ (DI)(R13*1), R12; \
	LEAQ (R12)(R13*2), R15; \
	LAZY_ADD_SUB_SP(R12, R15, 96); \
	MOVQ R8, 32(SP); MOVQ R9, 40(SP); MOVQ R10, 48(SP); MOVQ R11, 56(SP); \
	LEAQ 96(SP), R15; \
	LEAQ (SI)(R13*1), R12; \
	MONT_MUL_LAZY_MEM(R15, R12); \
	MOVQ CX, 96(SP); MOVQ R8, 104(SP); MOVQ R9, 112(SP); MOVQ R10, 120(SP); \
	/* Stage 2 pair (u2 at 64(SP), u3 at 96(SP)) -> a[2q], a[3q] */ \
	LEAQ 64(SP), R12; \
	LEAQ 96(SP), R15; \
	LAZY_ADD_SUB_SP(R12, R15, 64); \
	LEAQ (DI)(R13*2), R12; \
	MOVQ R8, 0(R12); MOVQ R9, 8(R12); MOVQ R10, 16(R12); MOVQ R11, 24(R12); \
	LEAQ 64(SP), R15; \
	MONT_MUL_LAZY_MEM(R15, R14); \
	LEAQ (DI)(R13*2), R12; ADDQ R13, R12; \
	MOVQ CX, 0(R12); MOVQ R8, 8(R12); MOVQ R9, 16(R12); MOVQ R10, 24(R12); \
	/* Stage 2 pair (u0 at 0(SP), u1 at 32(SP)) -> a[0], a[q] */ \
	LEAQ 0(SP), R12; \
	LEAQ 32(SP), R15; \
	LAZY_ADD_SUB_SP(R12, R15, 96); \
	MOVQ R8, 0(DI); MOVQ R9, 8(DI); MOVQ R10, 16(DI); MOVQ R11, 24(DI); \
	LEAQ 96(SP), R15; \
	MONT_MUL_LAZY_MEM(R15, R14); \
	LEAQ (DI)(R13*1), R12; \
	MOVQ CX, 0(R12); MOVQ R8, 8(R12); MOVQ R9, 16(R12); MOVQ R10, 24(R12)

// func difStageRadix4LazyRangeAsm(a, tw0, tw1 *fr.Element, strideBytes, start, count int)
TEXT ·difStageRadix4LazyRangeAsm(SB), NOSPLIT, $136-48
	MOVQ count+40(FP), AX
	TESTQ AX, AX
	JZ   difR4Done

	MOVQ a+0(FP), DI
	MOVQ tw0+8(FP), SI
	MOVQ tw1+16(FP), R14
	MOVQ strideBytes+24(FP), R13
	MOVQ start+32(FP), BX

	SHLQ $5, BX
	ADDQ BX, DI
	ADDQ BX, SI
	ADDQ BX, R14
	MOVQ AX, 128(SP) // loop counter

difR4Loop:
	RADIX4_BUTTERFLY_GEN()
	ADDQ $32, DI
	ADDQ $32, SI
	ADDQ $32, R14
	DECQ 128(SP)
	JNZ  difR4Loop

difR4Done:
	RET

// RADIX4_BUTTERFLY_I0 performs the i == 0 radix-4 DIF butterfly where tw0[0] == 1
// and tw1[0] == 1, eliminating 3 of the 4 Montgomery multiplications per block.
// Note: LAZY_ADD_SUB_MOD2Q clobbers R12 (not BP/SI/R14/R15).
#define RADIX4_BUTTERFLY_I0() \
	/* (a[0], a[2q]) with tw0[0] == 1 -> u0 at 0(SP), u2 at 64(SP) */ \
	LEAQ (DI)(R13*2), R15; \
	LEAQ 0(SP), R14; \
	LEAQ 64(SP), SI; \
	LAZY_ADD_SUB_MOD2Q(DI, R15, R14, SI); \
	/* (a[q], a[3q]) with tw0[q] -> u1 at 32(SP), u3 at 96(SP) */ \
	MOVQ tw0+8(FP), SI; \
	LEAQ (DI)(R13*1), R12; \
	LEAQ (R12)(R13*2), R15; \
	LAZY_ADD_SUB_SP(R12, R15, 96); \
	MOVQ R8, 32(SP); MOVQ R9, 40(SP); MOVQ R10, 48(SP); MOVQ R11, 56(SP); \
	LEAQ 96(SP), R15; \
	LEAQ (SI)(R13*1), R12; \
	MONT_MUL_LAZY_MEM(R15, R12); \
	MOVQ CX, 96(SP); MOVQ R8, 104(SP); MOVQ R9, 112(SP); MOVQ R10, 120(SP); \
	/* Stage 2 (u2, u3) with tw1[0] == 1 -> a[2q], a[3q] */ \
	LEAQ 64(SP), BP; \
	LEAQ 96(SP), R15; \
	LEAQ (DI)(R13*2), R14; \
	LEAQ (R14)(R13*1), SI; \
	LAZY_ADD_SUB_MOD2Q(BP, R15, R14, SI); \
	/* Stage 2 (u0, u1) with tw1[0] == 1 -> a[0], a[q] */ \
	LEAQ 0(SP), BP; \
	LEAQ 32(SP), R15; \
	LEAQ (DI)(R13*1), R14; \
	LAZY_ADD_SUB_MOD2Q(BP, R15, DI, R14)

// func difStageRadix4LazyBlocksAsm(a, tw0, tw1 *fr.Element, strideBytes, q, numBlocks int)
TEXT ·difStageRadix4LazyBlocksAsm(SB), NOSPLIT, $152-48
	MOVQ numBlocks+40(FP), AX
	TESTQ AX, AX
	JZ   difR4BlkDone
	MOVQ AX, 136(SP) // outer counter (numBlocks)

	MOVQ a+0(FP), DI
	MOVQ strideBytes+24(FP), R13

difR4BlkOuter:
	MOVQ tw0+8(FP), SI
	MOVQ q+32(FP), AX
	MOVQ AX, 128(SP) // inner counter (q)

	// Peel i == 0 (tw0[0] == 1, tw1[0] == 1): saves 3 of 4 Montgomery muls.
	RADIX4_BUTTERFLY_I0()
	MOVQ tw0+8(FP), SI
	MOVQ tw1+16(FP), R14
	ADDQ $32, DI
	ADDQ $32, SI
	ADDQ $32, R14
	DECQ 128(SP)
	JZ   difR4BlkNext

difR4BlkInner:
	RADIX4_BUTTERFLY_GEN()
	ADDQ $32, DI
	ADDQ $32, SI
	ADDQ $32, R14
	DECQ 128(SP)
	JNZ  difR4BlkInner

difR4BlkNext:
	// DI advanced by strideBytes (q*32); advance by 3*strideBytes to next 4q block.
	LEAQ (DI)(R13*2), DI
	ADDQ R13, DI
	DECQ 136(SP)
	JNZ  difR4BlkOuter

difR4BlkDone:
	RET

// func difStage4LazyAsm(a, tw *fr.Element, n int)
// Applies the m=4 DIF stage to all n/8 consecutive 8-element blocks in a[0..n-1].
TEXT ·difStage4LazyAsm(SB), NOSPLIT, $40-24
	MOVQ a+0(FP), DI
	MOVQ tw+8(FP), R14
	MOVQ n+16(FP), AX
	SHRQ $3, AX
	TESTQ AX, AX
	JZ   difStage4Done
	MOVQ AX, 32(SP)

difStage4Loop:
	// i = 0: (a[0], a[4]) with tw[0] == 1
	LEAQ 128(DI), R15
	LAZY_ADD_SUB_MOD2Q(DI, R15, DI, R15)

	// i = 1: (a[1], a[5]) with tw[1] at 32(R14)
	LEAQ 32(DI), R12
	LEAQ 160(DI), R15
	LAZY_ADD_SUB_SP(R12, R15, 0)
	MOVQ R8, 32(DI); MOVQ R9, 40(DI); MOVQ R10, 48(DI); MOVQ R11, 56(DI)
	LEAQ 0(SP), R12
	LEAQ 32(R14), R15
	MONT_MUL_LAZY_MEM(R12, R15)
	MOVQ CX, 160(DI); MOVQ R8, 168(DI); MOVQ R9, 176(DI); MOVQ R10, 184(DI)

	// i = 2: (a[2], a[6]) with tw[2] at 64(R14)
	LEAQ 64(DI), R12
	LEAQ 192(DI), R15
	LAZY_ADD_SUB_SP(R12, R15, 0)
	MOVQ R8, 64(DI); MOVQ R9, 72(DI); MOVQ R10, 80(DI); MOVQ R11, 88(DI)
	LEAQ 0(SP), R12
	LEAQ 64(R14), R15
	MONT_MUL_LAZY_MEM(R12, R15)
	MOVQ CX, 192(DI); MOVQ R8, 200(DI); MOVQ R9, 208(DI); MOVQ R10, 216(DI)

	// i = 3: (a[3], a[7]) with tw[3] at 96(R14)
	LEAQ 96(DI), R12
	LEAQ 224(DI), R15
	LAZY_ADD_SUB_SP(R12, R15, 0)
	MOVQ R8, 96(DI); MOVQ R9, 104(DI); MOVQ R10, 112(DI); MOVQ R11, 120(DI)
	LEAQ 0(SP), R12
	LEAQ 96(R14), R15
	MONT_MUL_LAZY_MEM(R12, R15)
	MOVQ CX, 224(DI); MOVQ R8, 232(DI); MOVQ R9, 240(DI); MOVQ R10, 248(DI)

	ADDQ $256, DI
	DECQ 32(SP)
	JNZ  difStage4Loop

difStage4Done:
	RET

// LAZY_ADD_SUB_CANON computes canonical [0, q) outputs:
//   *UP = reduceQ((X + Y) mod 2q), *VP = reduceQ((X - Y) mod 2q)
// where X is at mem(XP) and Y is at mem(YP), both in [0, 2q).
#define LAZY_ADD_SUB_CANON(XP, YP, UP, VP) \
	MOVQ 0(XP), R8;  MOVQ R8, AX;  ADDQ 0(YP), R8; \
	MOVQ 8(XP), R9;  MOVQ R9, BX;  ADCQ 8(YP), R9; \
	MOVQ 16(XP), R10; MOVQ R10, CX; ADCQ 16(YP), R10; \
	MOVQ 24(XP), R11; MOVQ R11, DX; ADCQ 24(YP), R11; \
	SUBQ 0(YP), AX;  SBBQ 8(YP), BX; SBBQ 16(YP), CX; SBBQ 24(YP), DX; \
	SBBQ R12, R12; \
	MOVQ R8, 0(UP); MOVQ R9, 8(UP); MOVQ R10, 16(UP); MOVQ R11, 24(UP); \
	SUBQ ·frModulus2+0(SB), R8; SBBQ ·frModulus2+8(SB), R9; \
	SBBQ ·frModulus2+16(SB), R10; SBBQ ·frModulus2+24(SB), R11; \
	CMOVQCS 0(UP), R8; CMOVQCS 8(UP), R9; CMOVQCS 16(UP), R10; CMOVQCS 24(UP), R11; \
	MOVQ R8, 0(UP); MOVQ R9, 8(UP); MOVQ R10, 16(UP); MOVQ R11, 24(UP); \
	SUBQ ·frModulus+0(SB), R8; SBBQ ·frModulus+8(SB), R9; \
	SBBQ ·frModulus+16(SB), R10; SBBQ ·frModulus+24(SB), R11; \
	CMOVQCS 0(UP), R8; CMOVQCS 8(UP), R9; CMOVQCS 16(UP), R10; CMOVQCS 24(UP), R11; \
	MOVQ R8, 0(UP); MOVQ R9, 8(UP); MOVQ R10, 16(UP); MOVQ R11, 24(UP); \
	MOVQ ·frModulus2+0(SB), R8;  ANDQ R12, R8; \
	MOVQ ·frModulus2+8(SB), R9;  ANDQ R12, R9; \
	MOVQ ·frModulus2+16(SB), R10; ANDQ R12, R10; \
	MOVQ ·frModulus2+24(SB), R11; ANDQ R12, R11; \
	ADDQ R8, AX; ADCQ R9, BX; ADCQ R10, CX; ADCQ R11, DX; \
	REDUCE_Q(AX, BX, CX, DX, R8, R9, R10, R11); \
	MOVQ AX, 0(VP); MOVQ BX, 8(VP); MOVQ CX, 16(VP); MOVQ DX, 24(VP)

// func difLastTwoStagesReduceAsm(a, w4 *fr.Element, n int)
// Applies the bottom two DIF stages (m=2 and m=1) to all n/4 consecutive 4-element
// blocks in a[0..n-1] and reduces all outputs to canonical [0, q).
TEXT ·difLastTwoStagesReduceAsm(SB), NOSPLIT, $136-24
	MOVQ a+0(FP), DI
	MOVQ w4+8(FP), R14
	MOVQ n+16(FP), AX
	SHRQ $2, AX
	TESTQ AX, AX
	JZ   difLastDone
	MOVQ AX, 128(SP)

difLastLoop:
	// (a[0], a[2]) -> u0 at 0(SP), u2 at 64(SP) (tw == 1)
	LEAQ 64(DI), R15
	LEAQ 0(SP), R13
	LEAQ 64(SP), SI
	LAZY_ADD_SUB_MOD2Q(DI, R15, R13, SI)

	// (a[1], a[3]) -> u1 at 32(SP), d1 at 96(SP)
	LEAQ 32(DI), R12
	LEAQ 96(DI), R15
	LAZY_ADD_SUB_SP(R12, R15, 96)
	MOVQ R8, 32(SP); MOVQ R9, 40(SP); MOVQ R10, 48(SP); MOVQ R11, 56(SP)

	// u3 = montMulLazy(d1, *w4) -> 96(SP)
	LEAQ 96(SP), R15
	MONT_MUL_LAZY_MEM(R15, R14)
	MOVQ CX, 96(SP); MOVQ R8, 104(SP); MOVQ R9, 112(SP); MOVQ R10, 120(SP)

	// Final stage m=1 + canonical reduce to [0, q):
	// (u0, u1) -> a[0], a[1]
	LEAQ 0(SP), R12
	LEAQ 32(SP), R15
	LEAQ 32(DI), R14 // wait: save R14? Reload w4 from FP instead!
	MOVQ R14, R14
	// Use explicit offsets via stack for u0/u1/u2/u3:
	LAZY_ADD_SUB_CANON(R12, R15, DI, R14)

	// (u2, u3) -> a[2], a[3]
	LEAQ 64(SP), R12
	LEAQ 96(SP), R15
	LEAQ 64(DI), R13
	LEAQ 96(DI), SI
	LAZY_ADD_SUB_CANON(R12, R15, R13, SI)

	MOVQ w4+8(FP), R14
	ADDQ $128, DI
	DECQ 128(SP)
	JNZ  difLastLoop

difLastDone:
	RET

// SUB_MOD_Q computes *DST = (*DST - *SRC) mod q (both canonical [0, q)).
// Clobbers AX, BX, CX, DX, BP, R8..R11.
#define SUB_MOD_Q(DST, SRC) \
	MOVQ 0(DST), AX;  SUBQ 0(SRC), AX; \
	MOVQ 8(DST), BX;  SBBQ 8(SRC), BX; \
	MOVQ 16(DST), CX; SBBQ 16(SRC), CX; \
	MOVQ 24(DST), DX; SBBQ 24(SRC), DX; \
	SBBQ BP, BP; \
	MOVQ ·frModulus+0(SB), R8;  ANDQ BP, R8; \
	MOVQ ·frModulus+8(SB), R9;  ANDQ BP, R9; \
	MOVQ ·frModulus+16(SB), R10; ANDQ BP, R10; \
	MOVQ ·frModulus+24(SB), R11; ANDQ BP, R11; \
	ADDQ R8, AX; ADCQ R9, BX; ADCQ R10, CX; ADCQ R11, DX; \
	MOVQ AX, 0(DST); MOVQ BX, 8(DST); MOVQ CX, 16(DST); MOVQ DX, 24(DST)

// func subVecInPlaceAsm(dst, src *fr.Element, n int)
TEXT ·subVecInPlaceAsm(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), R15
	TESTQ R15, R15
	JZ   subVecDone

	// Keep BN254 modulus q in R11..R14 across the entire loop to avoid 4 memory loads/elem.
	MOVQ ·frModulus+0(SB), R11
	MOVQ ·frModulus+8(SB), R12
	MOVQ ·frModulus+16(SB), R13
	MOVQ ·frModulus+24(SB), R14

subVecLoop:
	MOVQ 0(DI), AX;  SUBQ 0(SI), AX
	MOVQ 8(DI), BX;  SBBQ 8(SI), BX
	MOVQ 16(DI), CX; SBBQ 16(SI), CX
	MOVQ 24(DI), DX; SBBQ 24(SI), DX
	SBBQ BP, BP
	MOVQ R11, R8;  ANDQ BP, R8
	MOVQ R12, R9;  ANDQ BP, R9
	MOVQ R13, R10; ANDQ BP, R10
	ANDQ R14, BP
	ADDQ R8, AX
	ADCQ R9, BX
	ADCQ R10, CX
	ADCQ BP, DX
	MOVQ AX, 0(DI)
	MOVQ BX, 8(DI)
	MOVQ CX, 16(DI)
	MOVQ DX, 24(DI)
	ADDQ $32, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  subVecLoop

subVecDone:
	RET

// SUB_MOD_Q_OFF computes (OFF_D)(DI) = ((OFF_D)(DI) - (OFF_S)(DI)) mod q.
#define SUB_MOD_Q_OFF(OFF_D, OFF_S) \
	MOVQ (OFF_D)(DI), AX;    SUBQ (OFF_S)(DI), AX; \
	MOVQ (OFF_D+8)(DI), BX;  SBBQ (OFF_S+8)(DI), BX; \
	MOVQ (OFF_D+16)(DI), CX; SBBQ (OFF_S+16)(DI), CX; \
	MOVQ (OFF_D+24)(DI), DX; SBBQ (OFF_S+24)(DI), DX; \
	SBBQ BP, BP; \
	MOVQ ·frModulus+0(SB), R8;  ANDQ BP, R8; \
	MOVQ ·frModulus+8(SB), R9;  ANDQ BP, R9; \
	MOVQ ·frModulus+16(SB), R10; ANDQ BP, R10; \
	MOVQ ·frModulus+24(SB), R11; ANDQ BP, R11; \
	ADDQ R8, AX; ADCQ R9, BX; ADCQ R10, CX; ADCQ R11, DX; \
	MOVQ AX, (OFF_D)(DI); MOVQ BX, (OFF_D+8)(DI); MOVQ CX, (OFF_D+16)(DI); MOVQ DX, (OFF_D+24)(DI)

// func subBottom3StagesAsm(a *fr.Element, n int)
// Applies h=4, h=2, h=1 subtraction stages to each 8-element block in a[0..n-1].
TEXT ·subBottom3StagesAsm(SB), NOSPLIT, $0-16
	MOVQ a+0(FP), DI
	MOVQ n+8(FP), R15
	SHRQ $3, R15
	TESTQ R15, R15
	JZ   subBot3Done

subBot3Loop:
	// h = 4: a[4..7] -= a[0..3]
	SUB_MOD_Q_OFF(4*32, 0*32)
	SUB_MOD_Q_OFF(5*32, 1*32)
	SUB_MOD_Q_OFF(6*32, 2*32)
	SUB_MOD_Q_OFF(7*32, 3*32)
	// h = 2: a[2..3] -= a[0..1], a[6..7] -= a[4..5]
	SUB_MOD_Q_OFF(2*32, 0*32)
	SUB_MOD_Q_OFF(3*32, 1*32)
	SUB_MOD_Q_OFF(6*32, 4*32)
	SUB_MOD_Q_OFF(7*32, 5*32)
	// h = 1: a[1]-=a[0], a[3]-=a[2], a[5]-=a[4], a[7]-=a[6]
	SUB_MOD_Q_OFF(1*32, 0*32)
	SUB_MOD_Q_OFF(3*32, 2*32)
	SUB_MOD_Q_OFF(5*32, 4*32)
	SUB_MOD_Q_OFF(7*32, 6*32)

	ADDQ $256, DI
	DECQ R15
	JNZ  subBot3Loop

subBot3Done:
	RET

// func addScaledVecAsm(dst, src, scalar *fr.Element, n int)
// Computes dst[i] = (dst[i] + montMul(src[i], *scalar)) mod q.
TEXT ·addScaledVecAsm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ scalar+16(FP), R14
	MOVQ n+24(FP), R15
	TESTQ R15, R15
	JZ   addScaledDone

addScaledLoop:
	MONT_MUL_LAZY_MEM(SI, R14)
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	ADDQ 0(DI), CX
	ADCQ 8(DI), R8
	ADCQ 16(DI), R9
	ADCQ 24(DI), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI)
	MOVQ R8, 8(DI)
	MOVQ R9, 16(DI)
	MOVQ R10, 24(DI)
	ADDQ $32, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  addScaledLoop

addScaledDone:
	RET

// MUL_512_STORE_SP computes 512-bit (*XP)*(*YP) -> 0(SP)..56(SP).
#define MUL_512_STORE_SP(XP, YP) \
	MOVQ  0(YP), DX; \
	MULXQ 0(XP), R8, R9; \
	MULXQ 8(XP), AX, R10;  ADDQ AX, R9; \
	MULXQ 16(XP), AX, R11; ADCQ AX, R10; \
	MULXQ 24(XP), AX, CX;  ADCQ AX, R11; ADCQ $0, CX; \
	MOVQ  R8, 0(SP); \
	MOVQ  8(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, R9;  ADOXQ BX, R10; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, R10; ADOXQ BX, R11; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 24(XP), AX, R8; ADCXQ AX, CX;  ADOXQ BP, R8; ADCXQ BP, R8; \
	MOVQ  R9, 8(SP); \
	MOVQ  16(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, R10; ADOXQ BX, R11; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, CX;  ADOXQ BX, R8; \
	MULXQ 24(XP), AX, R9; ADCXQ AX, R8;  ADOXQ BP, R9; ADCXQ BP, R9; \
	MOVQ  R10, 16(SP); \
	MOVQ  24(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;   ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 8(XP), AX, BX;   ADCXQ AX, CX;  ADOXQ BX, R8; \
	MULXQ 16(XP), AX, BX;  ADCXQ AX, R8;  ADOXQ BX, R9; \
	MULXQ 24(XP), AX, R10; ADCXQ AX, R9;  ADOXQ BP, R10; ADCXQ BP, R10; \
	MOVQ  R11, 24(SP); MOVQ CX, 32(SP); MOVQ R8, 40(SP); MOVQ R9, 48(SP); MOVQ R10, 56(SP)

// MUL_512_ADD_SP adds 512-bit (*XP)*(*YP) into 0(SP)..56(SP).
#define MUL_512_ADD_SP(XP, YP) \
	MOVQ  0(YP), DX; \
	MULXQ 0(XP), R8, R9; \
	MULXQ 8(XP), AX, R10;  ADDQ AX, R9; \
	MULXQ 16(XP), AX, R11; ADCQ AX, R10; \
	MULXQ 24(XP), AX, CX;  ADCQ AX, R11; ADCQ $0, CX; \
	ADDQ  R8, 0(SP); \
	ADCQ  $0, R9; ADCQ $0, R10; ADCQ $0, R11; ADCQ $0, CX; \
	MOVQ  8(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, R9;  ADOXQ BX, R10; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, R10; ADOXQ BX, R11; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 24(XP), AX, R8; ADCXQ AX, CX;  ADOXQ BP, R8; ADCXQ BP, R8; \
	ADDQ  R9, 8(SP); \
	ADCQ  $0, R10; ADCQ $0, R11; ADCQ $0, CX; ADCQ $0, R8; \
	MOVQ  16(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, R10; ADOXQ BX, R11; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, CX;  ADOXQ BX, R8; \
	MULXQ 24(XP), AX, R9; ADCXQ AX, R8;  ADOXQ BP, R9; ADCXQ BP, R9; \
	ADDQ  R10, 16(SP); \
	ADCQ  $0, R11; ADCQ $0, CX; ADCQ $0, R8; ADCQ $0, R9; \
	MOVQ  24(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;   ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 8(XP), AX, BX;   ADCXQ AX, CX;  ADOXQ BX, R8; \
	MULXQ 16(XP), AX, BX;  ADCXQ AX, R8;  ADOXQ BX, R9; \
	MULXQ 24(XP), AX, R10; ADCXQ AX, R9;  ADOXQ BP, R10; ADCXQ BP, R10; \
	ADDQ  R11, 24(SP); \
	ADCQ  32(SP), CX; \
	ADCQ  40(SP), R8; \
	ADCQ  48(SP), R9; \
	ADCQ  56(SP), R10; \
	MOVQ  CX, 32(SP); MOVQ R8, 40(SP); MOVQ R9, 48(SP); MOVQ R10, 56(SP)

// func addScaledVec2Asm(dst, s0, c0, s1, c1 *fr.Element, n int)
// Computes dst[i] = (dst[i] + montMul(s0[i], *c0) + montMul(s1[i], *c1)) mod q
// using a single shared Montgomery reduction on the 512-bit sum s0*c0 + s1*c1.
TEXT ·addScaledVec2Asm(SB), NOSPLIT, $64-48
	MOVQ dst+0(FP), DI
	MOVQ s0+8(FP), SI
	MOVQ s1+24(FP), R13
	MOVQ n+40(FP), R15
	TESTQ R15, R15
	JZ   addScaled2Done

addScaled2Loop:
	MOVQ c0+16(FP), R14
	MUL_512_STORE_SP(SI, R14)
	MOVQ c1+32(FP), R14
	MUL_512_ADD_SP(R13, R14)

	// Single Montgomery reduction of S_lo + S_hi (S_hi < q since s0*c0+s1*c1 < 2q^2 < q*R).
	MOVQ 0(SP), R8; MOVQ 8(SP), R9; MOVQ 16(SP), R10; MOVQ 24(SP), R11
	XORQ CX, CX
	MONT_REDUCE_STEP(R8, R9, R10, R11, CX)
	XORQ R8, R8
	MONT_REDUCE_STEP(R9, R10, R11, CX, R8)
	XORQ R9, R9
	MONT_REDUCE_STEP(R10, R11, CX, R8, R9)
	XORQ R10, R10
	MONT_REDUCE_STEP(R11, CX, R8, R9, R10)
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	ADDQ 32(SP), CX; ADCQ 40(SP), R8; ADCQ 48(SP), R9; ADCQ 56(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	ADDQ 0(DI), CX;  ADCQ 8(DI), R8;  ADCQ 16(DI), R9;  ADCQ 24(DI), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)

	ADDQ $32, DI
	ADDQ $32, SI
	ADDQ $32, R13
	DECQ R15
	JNZ  addScaled2Loop

addScaled2Done:
	RET

// SUB_AXDX_MOD_Q subtracts the 4-limb fr.Element at (SI) from (AX, BX, CX, DX)
// modulo q (kept in R11..R14), clobbering BP, R8, R9, R10.
#define SUB_AXDX_MOD_Q(SRC) \
	SUBQ 0(SRC), AX; \
	SBBQ 8(SRC), BX; \
	SBBQ 16(SRC), CX; \
	SBBQ 24(SRC), DX; \
	SBBQ BP, BP; \
	MOVQ R11, R8;  ANDQ BP, R8; \
	MOVQ R12, R9;  ANDQ BP, R9; \
	MOVQ R13, R10; ANDQ BP, R10; \
	ANDQ R14, BP; \
	ADDQ R8, AX; \
	ADCQ R9, BX; \
	ADCQ R10, CX; \
	ADCQ BP, DX

// func subVec4InPlaceAsm(q0, q1, q2, q3 *fr.Element, n int)
// Applies two consecutive hypercube-to-monomial passes in a single streaming
// pass over (q0, q1, q2, q3):
//   q2[i] = q2[i] - q0[i]
//   q3[i] = (q3[i] - q1[i]) - q2[i]
//   q1[i] = q1[i] - q0[i]
TEXT ·subVec4InPlaceAsm(SB), NOSPLIT, $40-40
	MOVQ n+32(FP), R15
	TESTQ R15, R15
	JLE  subVec4Done

	SHLQ $5, R15 // byte length = n * 32
	MOVQ R15, 0(SP)
	XORQ R15, R15 // byte offset = 0

	MOVQ ·frModulus+0(SB), R11
	MOVQ ·frModulus+8(SB), R12
	MOVQ ·frModulus+16(SB), R13
	MOVQ ·frModulus+24(SB), R14

subVec4Loop:
	// 1) c2 = q2[i] - q0[i]
	MOVQ q2+16(FP), DI; ADDQ R15, DI
	MOVQ q0+0(FP), SI;  ADDQ R15, SI
	MOVQ 0(DI), AX; MOVQ 8(DI), BX; MOVQ 16(DI), CX; MOVQ 24(DI), DX
	SUB_AXDX_MOD_Q(SI)
	MOVQ AX, 0(DI);  MOVQ BX, 8(DI);  MOVQ CX, 16(DI); MOVQ DX, 24(DI)
	MOVQ AX, 8(SP);  MOVQ BX, 16(SP); MOVQ CX, 24(SP); MOVQ DX, 32(SP)

	// 2) q3[i] = (q3[i] - q1[i]) - c2
	MOVQ q3+24(FP), DI; ADDQ R15, DI
	MOVQ q1+8(FP), SI;  ADDQ R15, SI
	MOVQ 0(DI), AX; MOVQ 8(DI), BX; MOVQ 16(DI), CX; MOVQ 24(DI), DX
	SUB_AXDX_MOD_Q(SI)
	LEAQ 8(SP), SI
	SUB_AXDX_MOD_Q(SI)
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ CX, 16(DI); MOVQ DX, 24(DI)

	// 3) q1[i] = q1[i] - q0[i]
	MOVQ q1+8(FP), DI; ADDQ R15, DI
	MOVQ q0+0(FP), SI; ADDQ R15, SI
	MOVQ 0(DI), AX; MOVQ 8(DI), BX; MOVQ 16(DI), CX; MOVQ 24(DI), DX
	SUB_AXDX_MOD_Q(SI)
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ CX, 16(DI); MOVQ DX, 24(DI)

	ADDQ $32, R15
	CMPQ R15, 0(SP)
	JL   subVec4Loop

	// Wipe c2 temp on stack.
	MOVQ $0, 8(SP)
	MOVQ $0, 16(SP)
	MOVQ $0, 24(SP)
	MOVQ $0, 32(SP)

subVec4Done:
	RET

// func copySub4Asm(c0, c1, c2, c3, t0, t1, t2, t3 *fr.Element, n int)
// Fuses initial table copy with the top two (radix-4) hypercube-to-monomial
// subtraction passes in one streaming pass, eliminating separate memmove.
TEXT ·copySub4Asm(SB), NOSPLIT, $40-72
	MOVQ n+64(FP), R15
	TESTQ R15, R15
	JLE  copySub4Done

	SHLQ $5, R15
	MOVQ R15, 0(SP)
	XORQ R15, R15

	MOVQ ·frModulus+0(SB), R11
	MOVQ ·frModulus+8(SB), R12
	MOVQ ·frModulus+16(SB), R13
	MOVQ ·frModulus+24(SB), R14

copySub4Loop:
	// 1) c0[i] = t0[i]
	MOVQ t0+32(FP), SI; ADDQ R15, SI
	MOVQ c0+0(FP), DI;  ADDQ R15, DI
	MOVQ 0(SI), AX; MOVQ 8(SI), BX; MOVQ 16(SI), CX; MOVQ 24(SI), DX
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ CX, 16(DI); MOVQ DX, 24(DI)

	// 2) c2[i] = t2[i] - t0[i]
	MOVQ t2+48(FP), DI; ADDQ R15, DI
	MOVQ 0(DI), AX; MOVQ 8(DI), BX; MOVQ 16(DI), CX; MOVQ 24(DI), DX
	SUB_AXDX_MOD_Q(SI)
	MOVQ c2+16(FP), DI; ADDQ R15, DI
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ CX, 16(DI); MOVQ DX, 24(DI)
	MOVQ AX, 8(SP); MOVQ BX, 16(SP); MOVQ CX, 24(SP); MOVQ DX, 32(SP)

	// 3) c3[i] = (t3[i] - t1[i]) - c2[i]
	MOVQ t3+56(FP), DI; ADDQ R15, DI
	MOVQ t1+40(FP), SI; ADDQ R15, SI
	MOVQ 0(DI), AX; MOVQ 8(DI), BX; MOVQ 16(DI), CX; MOVQ 24(DI), DX
	SUB_AXDX_MOD_Q(SI)
	LEAQ 8(SP), SI
	SUB_AXDX_MOD_Q(SI)
	MOVQ c3+24(FP), DI; ADDQ R15, DI
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ CX, 16(DI); MOVQ DX, 24(DI)

	// 4) c1[i] = t1[i] - t0[i]
	MOVQ t1+40(FP), DI; ADDQ R15, DI
	MOVQ t0+32(FP), SI; ADDQ R15, SI
	MOVQ 0(DI), AX; MOVQ 8(DI), BX; MOVQ 16(DI), CX; MOVQ 24(DI), DX
	SUB_AXDX_MOD_Q(SI)
	MOVQ c1+8(FP), DI; ADDQ R15, DI
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ CX, 16(DI); MOVQ DX, 24(DI)

	ADDQ $32, R15
	CMPQ R15, 0(SP)
	JL   copySub4Loop

	// Wipe c2 temp on stack.
	MOVQ $0, 8(SP)
	MOVQ $0, 16(SP)
	MOVQ $0, 24(SP)
	MOVQ $0, 32(SP)

copySub4Done:
	RET
