//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

// 8-way AVX-512 IFMA52 BN254 field vector kernels (radix-2^52, 5 limbs/element).
// Requires: AVX-512F + AVX-512IFMA + AVX-512VL (guarded by hasAVX512IFMA in Go).
// Every function executes VZEROUPPER before RET so legacy SSE/SHA-NI never stalls.

// BN254 q in radix-2^52:
//   q0 = 0x0001f593f0000001
//   q1 = 0x0004879b9709143e
//   q2 = 0x000181585d2833e8
//   q3 = 0x000a029b85045b68
//   q4 = 0x000030644e72e131
// qInvNeg52 = -q^{-1} mod 2^52 = 0x0001f593efffffff
DATA q52_0<>+0(SB)/8, $0x0001f593f0000001
GLOBL q52_0<>(SB), RODATA|NOPTR, $8
DATA q52_1<>+0(SB)/8, $0x0004879b9709143e
GLOBL q52_1<>(SB), RODATA|NOPTR, $8
DATA q52_2<>+0(SB)/8, $0x000181585d2833e8
GLOBL q52_2<>(SB), RODATA|NOPTR, $8
DATA q52_3<>+0(SB)/8, $0x000a029b85045b68
GLOBL q52_3<>(SB), RODATA|NOPTR, $8
DATA q52_4<>+0(SB)/8, $0x000030644e72e131
GLOBL q52_4<>(SB), RODATA|NOPTR, $8
DATA qInv52<>+0(SB)/8, $0x0001f593efffffff
GLOBL qInv52<>(SB), RODATA|NOPTR, $8
DATA mask52<>+0(SB)/8, $0x000fffffffffffff
GLOBL mask52<>(SB), RODATA|NOPTR, $8

// Transpose permutation indices for 8 x 4-limb (64-bit) <-> 4 x ZMM.
DATA permLoadEven<>+0(SB)/8, $0
DATA permLoadEven<>+8(SB)/8, $4
DATA permLoadEven<>+16(SB)/8, $1
DATA permLoadEven<>+24(SB)/8, $5
DATA permLoadEven<>+32(SB)/8, $8
DATA permLoadEven<>+40(SB)/8, $12
DATA permLoadEven<>+48(SB)/8, $9
DATA permLoadEven<>+56(SB)/8, $13
GLOBL permLoadEven<>(SB), RODATA|NOPTR, $64

DATA permLoadOdd<>+0(SB)/8, $2
DATA permLoadOdd<>+8(SB)/8, $6
DATA permLoadOdd<>+16(SB)/8, $3
DATA permLoadOdd<>+24(SB)/8, $7
DATA permLoadOdd<>+32(SB)/8, $10
DATA permLoadOdd<>+40(SB)/8, $14
DATA permLoadOdd<>+48(SB)/8, $11
DATA permLoadOdd<>+56(SB)/8, $15
GLOBL permLoadOdd<>(SB), RODATA|NOPTR, $64

DATA permStoreLo<>+0(SB)/8, $0
DATA permStoreLo<>+8(SB)/8, $1
DATA permStoreLo<>+16(SB)/8, $8
DATA permStoreLo<>+24(SB)/8, $9
DATA permStoreLo<>+32(SB)/8, $2
DATA permStoreLo<>+40(SB)/8, $3
DATA permStoreLo<>+48(SB)/8, $10
DATA permStoreLo<>+56(SB)/8, $11
GLOBL permStoreLo<>(SB), RODATA|NOPTR, $64

DATA permStoreHi<>+0(SB)/8, $4
DATA permStoreHi<>+8(SB)/8, $5
DATA permStoreHi<>+16(SB)/8, $12
DATA permStoreHi<>+24(SB)/8, $13
DATA permStoreHi<>+32(SB)/8, $6
DATA permStoreHi<>+40(SB)/8, $7
DATA permStoreHi<>+48(SB)/8, $14
DATA permStoreHi<>+56(SB)/8, $15
GLOBL permStoreHi<>(SB), RODATA|NOPTR, $64

// LOAD8_TO_52 loads 8 contiguous fr.Elements at PTR into 5 radix-2^52 ZMMs
// (L0, L1, L2, L3, L4). Assumes Z31 = mask52, Z29 = permLoadEven, Z30 = permLoadOdd.
// Uses TMP0..TMP3 as scratch ZMMs.
#define LOAD8_TO_52(PTR, L0, L1, L2, L3, L4, TMP0, TMP1, TMP2, TMP3) \
	VMOVDQU64 0(PTR),   L0; \
	VMOVDQU64 64(PTR),  L1; \
	VMOVDQU64 128(PTR), L2; \
	VMOVDQU64 192(PTR), L3; \
	VPUNPCKLQDQ L1, L0, TMP0; \
	VPUNPCKHQDQ L1, L0, TMP1; \
	VPUNPCKLQDQ L3, L2, TMP2; \
	VPUNPCKHQDQ L3, L2, TMP3; \
	VMOVDQA64 TMP0, L0; VPERMT2Q TMP2, Z29, L0; /* W0 */ \
	VMOVDQA64 TMP0, L2; VPERMT2Q TMP2, Z30, L2; /* W2 */ \
	VMOVDQA64 TMP1, L1; VPERMT2Q TMP3, Z29, L1; /* W1 */ \
	VMOVDQA64 TMP1, L3; VPERMT2Q TMP3, Z30, L3; /* W3 */ \
	/* Convert 4x64 (L0..L3) -> 5x52 (L0..L4) */ \
	VPSRLQ $16, L3, L4; \
	VPSLLQ $36, L3, TMP3; VPSRLQ $28, L2, TMP2; VPORQ TMP2, TMP3, L3; VPANDQ Z31, L3, L3; \
	VPSLLQ $24, L2, TMP2; VPSRLQ $40, L1, TMP1; VPORQ TMP1, TMP2, L2; VPANDQ Z31, L2, L2; \
	VPSLLQ $12, L1, TMP1; VPSRLQ $52, L0, TMP0; VPORQ TMP0, TMP1, L1; VPANDQ Z31, L1, L1; \
	VPANDQ Z31, L0, L0

// STORE8_FROM_52 converts 5 radix-2^52 ZMMs (L0..L4, canonical < q) to 4x64 and
// stores 8 contiguous fr.Elements to PTR.
// Uses TMP0..TMP3, S0..S3 as scratch ZMMs.
#define STORE8_FROM_52(PTR, L0, L1, L2, L3, L4, TMP0, TMP1, TMP2, TMP3, S0, S1, S2, S3) \
	VPSLLQ $52, L1, TMP0; VPORQ L0, TMP0, L0; /* W0 */ \
	VPSRLQ $12, L1, TMP1; VPSLLQ $40, L2, TMP2; VPORQ TMP1, TMP2, L1; /* W1 */ \
	VPSRLQ $24, L2, TMP2; VPSLLQ $28, L3, TMP3; VPORQ TMP2, TMP3, L2; /* W2 */ \
	VPSRLQ $36, L3, TMP3; VPSLLQ $16, L4, L4;   VPORQ TMP3, L4, L3;   /* W3 */ \
	VPUNPCKLQDQ L1, L0, TMP0; \
	VPUNPCKHQDQ L1, L0, TMP1; \
	VPUNPCKLQDQ L3, L2, TMP2; \
	VPUNPCKHQDQ L3, L2, TMP3; \
	VMOVDQU64 permStoreLo<>+0(SB), L4; \
	VMOVDQA64 TMP0, S0; VPERMT2Q TMP2, L4, S0; /* [e0, e2] */ \
	VMOVDQA64 TMP1, S1; VPERMT2Q TMP3, L4, S1; /* [e1, e3] */ \
	VMOVDQU64 permStoreHi<>+0(SB), L4; \
	VMOVDQA64 TMP0, S2; VPERMT2Q TMP2, L4, S2; /* [e4, e6] */ \
	VMOVDQA64 TMP1, S3; VPERMT2Q TMP3, L4, S3; /* [e5, e7] */ \
	VSHUFI64X2 $0x44, S1, S0, L0; \
	VSHUFI64X2 $0xee, S1, S0, L1; \
	VSHUFI64X2 $0x44, S3, S2, L2; \
	VSHUFI64X2 $0xee, S3, S2, L3; \
	VMOVDQU64 L0, 0(PTR); \
	VMOVDQU64 L1, 64(PTR); \
	VMOVDQU64 L2, 128(PTR); \
	VMOVDQU64 L3, 192(PTR)

// CARRY_PROP52 propagates carries through 5 limbs (A0..A4), leaving A0..A3 < 2^52.
// Assumes Z31 = mask52. Uses TMP.
#define CARRY_PROP52(A0, A1, A2, A3, A4, TMP) \
	VPSRLQ $52, A0, TMP; VPANDQ Z31, A0, A0; VPADDQ TMP, A1, A1; \
	VPSRLQ $52, A1, TMP; VPANDQ Z31, A1, A1; VPADDQ TMP, A2, A2; \
	VPSRLQ $52, A2, TMP; VPANDQ Z31, A2, A2; VPADDQ TMP, A3, A3; \
	VPSRLQ $52, A3, TMP; VPANDQ Z31, A3, A3; VPADDQ TMP, A4, A4

// REDUCE_Q52 reduces 8 parallel radix-2^52 elements (A0..A4) in [0, 2q) to [0, q).
// Assumes Z24..Z28 = q52_0..q52_4, Z31 = mask52. Uses T0..T4, TMP.
#define REDUCE_Q52(A0, A1, A2, A3, A4, T0, T1, T2, T3, T4, TMP) \
	/* Compute T = A - q with signed 52-bit borrow propagation */ \
	VPSUBQ Z24, A0, T0; VPSRAQ $63, T0, TMP; VPANDQ Z31, T0, T0; \
	VPSUBQ Z25, A1, T1; VPADDQ TMP, T1, T1;  VPSRAQ $63, T1, TMP; VPANDQ Z31, T1, T1; \
	VPSUBQ Z26, A2, T2; VPADDQ TMP, T2, T2;  VPSRAQ $63, T2, TMP; VPANDQ Z31, T2, T2; \
	VPSUBQ Z27, A3, T3; VPADDQ TMP, T3, T3;  VPSRAQ $63, T3, TMP; VPANDQ Z31, T3, T3; \
	VPSUBQ Z28, A4, T4; VPADDQ TMP, T4, T4; \
	/* K1 = lanes where T4 >= 0 (no borrow, i.e., A >= q): sign bit of T4 == 0 */ \
	VPXORQ TMP, TMP, TMP; \
	VPCMPQ $5, TMP, T4, K1; /* $5 = NLT (>= signed) */ \
	VMOVDQA64 T0, K1, A0; \
	VMOVDQA64 T1, K1, A1; \
	VMOVDQA64 T2, K1, A2; \
	VMOVDQA64 T3, K1, A3; \
	VMOVDQA64 T4, K1, A4

// IFMA_CIOS_STEP performs one radix-2^52 CIOS step:
//   T = (T + A * BI + m * q) >> 52
// Inputs: A0..A4 (52-bit), BI (52-bit), T0..T4 (accum), T5 (must be 0 on entry).
// Output: T1..T5 = new T0..T4 (T0 becomes 0).
// Assumes Z23 = qInv52, Z24..Z28 = q52_0..q52_4, Z31 = mask52. Uses M.
#define IFMA_CIOS_STEP(A0, A1, A2, A3, A4, BI, T0, T1, T2, T3, T4, T5, M) \
	VPMADD52LUQ A0, BI, T0; VPMADD52HUQ A0, BI, T1; \
	VPMADD52LUQ A1, BI, T1; VPMADD52HUQ A1, BI, T2; \
	VPMADD52LUQ A2, BI, T2; VPMADD52HUQ A2, BI, T3; \
	VPMADD52LUQ A3, BI, T3; VPMADD52HUQ A3, BI, T4; \
	VPMADD52LUQ A4, BI, T4; VPMADD52HUQ A4, BI, T5; \
	VPXORQ M, M, M; \
	VPMADD52LUQ T0, Z23, M; /* M = (T0 * qInv52) mod 2^52 */ \
	VPMADD52LUQ Z24, M, T0; VPMADD52HUQ Z24, M, T1; \
	VPMADD52LUQ Z25, M, T1; VPMADD52HUQ Z25, M, T2; \
	VPMADD52LUQ Z26, M, T2; VPMADD52HUQ Z26, M, T3; \
	VPMADD52LUQ Z27, M, T3; VPMADD52HUQ Z27, M, T4; \
	VPMADD52LUQ Z28, M, T4; VPMADD52HUQ Z28, M, T5; \
	VPSRLQ $52, T0, T0; VPADDQ T0, T1, T1; VPXORQ T0, T0, T0

// func foldIFMAAsm(lo, hi, r *fr.Element, n int)
// Computes lo[i] = lo[i] + (hi[i] - lo[i]) * r for 0 <= i < n (n >= 8, processes
// floor(n/8)*8 elements in 8-way AVX-512 IFMA52; caller handles tail < 8).
//
// Register allocation:
//   Z0..Z4   : A = d = (hi - lo + q) in radix-2^52
//   Z5..Z9   : B = 16*r broadcast in radix-2^52 (constant across loop!)
//   Z10..Z15 : T0..T5 CIOS accumulator
//   Z16..Z20 : lo in radix-2^52 (preserved across CIOS)
//   Z21, Z22 : scratch (M, TMP)
//   Z23      : qInv52
//   Z24..Z28 : q52_0..q52_4
//   Z29      : permLoadEven
//   Z30      : permLoadOdd
//   Z31      : mask52
TEXT ·foldIFMAAsm(SB), NOSPLIT, $0-32
	MOVQ lo+0(FP), DI
	MOVQ hi+8(FP), SI
	MOVQ r+16(FP), R14
	MOVQ n+24(FP), R15
	SHRQ $3, R15
	TESTQ R15, R15
	JZ   foldIFMADone

	// Load constants
	VPBROADCASTQ qInv52<>+0(SB), Z23
	VPBROADCASTQ q52_0<>+0(SB), Z24
	VPBROADCASTQ q52_1<>+0(SB), Z25
	VPBROADCASTQ q52_2<>+0(SB), Z26
	VPBROADCASTQ q52_3<>+0(SB), Z27
	VPBROADCASTQ q52_4<>+0(SB), Z28
	VMOVDQU64    permLoadEven<>+0(SB), Z29
	VMOVDQU64    permLoadOdd<>+0(SB), Z30
	VPBROADCASTQ mask52<>+0(SB), Z31

	// Convert scalar *r to 5x52-bit limbs, then shift left by 4 bits (16*r < 16*q < 2^258 < 2^260).
	MOVQ 0(R14), AX
	MOVQ 8(R14), BX
	MOVQ 16(R14), CX
	MOVQ 24(R14), DX
	MOVQ $0x000fffffffffffff, R12
	MOVQ AX, R8;  ANDQ R12, R8                                           // b0
	MOVQ BX, R9;  SHLQ $12, R9;  SHRQ $52, AX; ORQ AX, R9; ANDQ R12, R9  // b1
	MOVQ CX, R10; SHLQ $24, R10; SHRQ $40, BX; ORQ BX, R10; ANDQ R12, R10 // b2
	MOVQ DX, R11; SHLQ $36, R11; SHRQ $28, CX; ORQ CX, R11; ANDQ R12, R11 // b3
	SHRQ $16, DX                                                          // b4 (< 2^46)
	// Multiply (R8, R9, R10, R11, DX) by 16 in radix-2^52:
	SHLQ $4, DX;  MOVQ R11, AX; SHRQ $48, AX; ORQ AX, DX;                 VPBROADCASTQ DX, Z9  // 16*r limb 4 (< 2^50)
	SHLQ $4, R11; MOVQ R10, AX; SHRQ $48, AX; ORQ AX, R11; ANDQ R12, R11; VPBROADCASTQ R11, Z8 // 16*r limb 3
	SHLQ $4, R10; MOVQ R9, AX;  SHRQ $48, AX; ORQ AX, R10; ANDQ R12, R10; VPBROADCASTQ R10, Z7 // 16*r limb 2
	SHLQ $4, R9;  MOVQ R8, AX;  SHRQ $48, AX; ORQ AX, R9;  ANDQ R12, R9;  VPBROADCASTQ R9, Z6  // 16*r limb 1
	SHLQ $4, R8;  ANDQ R12, R8;                                           VPBROADCASTQ R8, Z5  // 16*r limb 0

foldIFMALoop:
	// Load 8 lo elements -> Z16..Z20
	LOAD8_TO_52(DI, Z16, Z17, Z18, Z19, Z20, Z10, Z11, Z12, Z13)
	// Load 8 hi elements -> Z0..Z4
	LOAD8_TO_52(SI, Z0, Z1, Z2, Z3, Z4, Z10, Z11, Z12, Z13)

	// Compute A = d = hi - lo + q (always in [1, 2q-1], 52-bit limbs!)
	// Using signed borrow propagation: hi + q - lo is always >= 0!
	VPADDQ Z24, Z0, Z0; VPSUBQ Z16, Z0, Z0
	VPADDQ Z25, Z1, Z1; VPSUBQ Z17, Z1, Z1
	VPADDQ Z26, Z2, Z2; VPSUBQ Z18, Z2, Z2
	VPADDQ Z27, Z3, Z3; VPSUBQ Z19, Z3, Z3
	VPADDQ Z28, Z4, Z4; VPSUBQ Z20, Z4, Z4
	// Signed arithmetic shift right by 52 propagates both borrows (-1) and carries (+1)!
	VPSRAQ $52, Z0, Z22; VPANDQ Z31, Z0, Z0; VPADDQ Z22, Z1, Z1
	VPSRAQ $52, Z1, Z22; VPANDQ Z31, Z1, Z1; VPADDQ Z22, Z2, Z2
	VPSRAQ $52, Z2, Z22; VPANDQ Z31, Z2, Z2; VPADDQ Z22, Z3, Z3
	VPSRAQ $52, Z3, Z22; VPANDQ Z31, Z3, Z3; VPADDQ Z22, Z4, Z4

	// 5-step radix-2^52 CIOS: T = montMul52(A, 16*r) in [0, 2q) -> (Z15, Z10, Z11, Z12, Z13)
	VPXORQ Z10, Z10, Z10
	VPXORQ Z11, Z11, Z11
	VPXORQ Z12, Z12, Z12
	VPXORQ Z13, Z13, Z13
	VPXORQ Z14, Z14, Z14
	VPXORQ Z15, Z15, Z15
	IFMA_CIOS_STEP(Z0, Z1, Z2, Z3, Z4, Z5, Z10, Z11, Z12, Z13, Z14, Z15, Z21)
	IFMA_CIOS_STEP(Z0, Z1, Z2, Z3, Z4, Z6, Z11, Z12, Z13, Z14, Z15, Z10, Z21)
	IFMA_CIOS_STEP(Z0, Z1, Z2, Z3, Z4, Z7, Z12, Z13, Z14, Z15, Z10, Z11, Z21)
	IFMA_CIOS_STEP(Z0, Z1, Z2, Z3, Z4, Z8, Z13, Z14, Z15, Z10, Z11, Z12, Z21)
	IFMA_CIOS_STEP(Z0, Z1, Z2, Z3, Z4, Z9, Z14, Z15, Z10, Z11, Z12, Z13, Z21)
	// Result limbs are in (Z15, Z10, Z11, Z12, Z13) with carries unpropagated.
	CARRY_PROP52(Z15, Z10, Z11, Z12, Z13, Z22)
	REDUCE_Q52(Z15, Z10, Z11, Z12, Z13, Z0, Z1, Z2, Z3, Z4, Z22)

	// lo += prod, carry-propagate, reduce mod q
	VPADDQ Z15, Z16, Z16
	VPADDQ Z10, Z17, Z17
	VPADDQ Z11, Z18, Z18
	VPADDQ Z12, Z19, Z19
	VPADDQ Z13, Z20, Z20
	CARRY_PROP52(Z16, Z17, Z18, Z19, Z20, Z22)
	REDUCE_Q52(Z16, Z17, Z18, Z19, Z20, Z0, Z1, Z2, Z3, Z4, Z22)

	// Store 8 canonical elements back to DI
	STORE8_FROM_52(DI, Z16, Z17, Z18, Z19, Z20, Z0, Z1, Z2, Z3, Z10, Z11, Z12, Z13)

	ADDQ $256, DI
	ADDQ $256, SI
	DECQ R15
	JNZ  foldIFMALoop

foldIFMADone:
	VZEROUPPER
	RET
