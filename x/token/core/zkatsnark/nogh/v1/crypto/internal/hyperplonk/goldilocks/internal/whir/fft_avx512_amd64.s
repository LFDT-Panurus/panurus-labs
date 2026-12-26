// Copyright IBM Corp. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// 8-wide AVX-512F Goldilocks (q = 2^64 - 2^32 + 1) vector & FFT kernels.
// All inputs/outputs are in gnark-crypto/field/goldilocks Montgomery form (R = 2^64).
//
// Register convention across all kernels:
//   Z28 = broadcast(q)    = 0xffffffff00000001
//   Z29 = broadcast(eps)  = 0x00000000ffffffff
//   Z30 = broadcast(2^32) = 0x0000000100000000

#define LOAD_CONSTS \
	MOVQ         $0xffffffff00000001, AX; \
	VPBROADCASTQ AX, Z28; \
	MOVQ         $0x00000000ffffffff, AX; \
	VPBROADCASTQ AX, Z29; \
	MOVQ         $0x0000000100000000, AX; \
	VPBROADCASTQ AX, Z30

// VADD_MOD computes dst = (a + b) mod q. dst must not alias a.
#define VADD_MOD(dst, a, b) \
	VPADDQ  b, a, dst; \
	VPCMPUQ $1, a, dst, K1; \
	VPADDQ  Z29, dst, K1, dst; \
	VPCMPUQ $5, Z28, dst, K2; \
	VPSUBQ  Z28, dst, K2, dst

// VSUB_MOD computes dst = (a - b) mod q. dst may alias a or b.
#define VSUB_MOD(dst, a, b) \
	VPCMPUQ $1, b, a, K1; \
	VPSUBQ  b, a, dst; \
	VPADDQ  Z28, dst, K1, dst

// VMONT_MUL computes dst = a * b * 2^{-64} mod q for 8 lanes in parallel.
// Clobbers Z10..Z19, K1. Inputs a, b must not be in Z10..Z19.
#define VMONT_MUL(dst, a, b) \
	VPSRLQ   $32, a, Z10; \
	VPSRLQ   $32, b, Z11; \
	VPMULUDQ b, a, Z12; \
	VPMULUDQ Z11, Z10, Z13; \
	VPMULUDQ Z11, a, Z14; \
	VPMULUDQ b, Z10, Z15; \
	VPSRLQ   $32, Z12, Z16; \
	VPADDQ   Z14, Z16, Z16; \
	VPANDQ   Z29, Z16, Z17; \
	VPSRLQ   $32, Z16, Z16; \
	VPADDQ   Z15, Z17, Z17; \
	VPSRLQ   $32, Z17, Z18; \
	VPADDQ   Z16, Z13, Z13; \
	VPADDQ   Z18, Z13, Z13; \
	VPANDQ   Z29, Z17, Z17; \
	VPANDQ   Z29, Z12, Z12; \
	VPADDQ   Z17, Z13, Z13; \
	VPCMPUQ  $5, Z28, Z13, K1; \
	VPSUBQ   Z28, Z13, K1, Z13; \
	VPADDQ   Z17, Z12, Z12; \
	VPSLLQ   $32, Z12, Z19; \
	VPCMPUQ  $5, Z30, Z12, K1; \
	VPADDQ   Z29, Z19, K1, Z19; \
	VPCMPUQ  $1, Z19, Z13, K1; \
	VPSUBQ   Z19, Z13, dst; \
	VPADDQ   Z28, dst, K1, dst

// Note on VMONT_MUL above:
// Z12 initially = p0 = a0*b0, so lo0 = Z12 & eps.
// Z17 = (p0_hi + a0*b1)_lo + a1*b0, so lo1 = Z17 & eps!
// Therefore we don't even need to reassemble full 64-bit lo = lo0 | (lo1<<32);
// Z12 = lo0 and Z17 = lo1 directly!

// func difFFTBaseStageAVX512Asm(uPtr, vPtr, twPtr *uint64, count int)
// Processes count butterflies (count must be a multiple of 8):
//   u[j], v[j] = u[j] + v[j], (u[j] - v[j]) * tw[j]
TEXT ·difFFTBaseStageAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ uPtr+0(FP), DI
	MOVQ vPtr+8(FP), SI
	MOVQ twPtr+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $3, CX
	JZ   done_base

	LOAD_CONSTS

loop_base:
	VMOVDQU64 (DI), Z0
	VMOVDQU64 (SI), Z1
	VMOVDQU64 (DX), Z2

	VADD_MOD(Z3, Z0, Z1)
	VSUB_MOD(Z4, Z0, Z1)
	VMONT_MUL(Z5, Z4, Z2)

	VMOVDQU64 Z3, (DI)
	VMOVDQU64 Z5, (SI)

	ADDQ $64, DI
	ADDQ $64, SI
	ADDQ $64, DX
	DECQ CX
	JNZ  loop_base

	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VPXORQ Z2, Z2, Z2
	VPXORQ Z3, Z3, Z3
	VPXORQ Z4, Z4, Z4
	VPXORQ Z5, Z5, Z5
	VPXORQ Z10, Z10, Z10
	VPXORQ Z11, Z11, Z11
	VPXORQ Z12, Z12, Z12
	VPXORQ Z13, Z13, Z13
	VPXORQ Z14, Z14, Z14
	VPXORQ Z15, Z15, Z15
	VPXORQ Z16, Z16, Z16
	VPXORQ Z17, Z17, Z17
	VPXORQ Z18, Z18, Z18
	VPXORQ Z19, Z19, Z19
	VZEROUPPER

done_base:
	RET

// func difFFTE4StageAVX512Asm(uPtr, vPtr, twPtr *uint64, count int)
// Processes count E4 butterflies (count must be a multiple of 2, 1 E4 = 4 uint64s = 32 bytes):
//   u[j], v[j] = u[j] + v[j], (u[j] - v[j]) * tw[j]
// Loads 2 E4 elements (8 uint64s) per ZMM, broadcasting tw[j] to lanes 0..3 and tw[j+1] to lanes 4..7.
TEXT ·difFFTE4StageAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ uPtr+0(FP), DI
	MOVQ vPtr+8(FP), SI
	MOVQ twPtr+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $1, CX
	JZ   done_e4

	LOAD_CONSTS

loop_e4:
	VMOVDQU64     (DI), Z0
	VMOVDQU64     (SI), Z1
	VPBROADCASTQ  (DX), Y2
	VPBROADCASTQ  8(DX), Y3
	VINSERTI64X4  $1, Y3, Z2, Z2

	VADD_MOD(Z4, Z0, Z1)
	VSUB_MOD(Z5, Z0, Z1)
	VMONT_MUL(Z6, Z5, Z2)

	VMOVDQU64 Z4, (DI)
	VMOVDQU64 Z6, (SI)

	ADDQ $64, DI
	ADDQ $64, SI
	ADDQ $16, DX
	DECQ CX
	JNZ  loop_e4

	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VPXORQ Z2, Z2, Z2
	VPXORQ Z3, Z3, Z3
	VPXORQ Z4, Z4, Z4
	VPXORQ Z5, Z5, Z5
	VPXORQ Z6, Z6, Z6
	VPXORQ Z10, Z10, Z10
	VPXORQ Z11, Z11, Z11
	VPXORQ Z12, Z12, Z12
	VPXORQ Z13, Z13, Z13
	VPXORQ Z14, Z14, Z14
	VPXORQ Z15, Z15, Z15
	VPXORQ Z16, Z16, Z16
	VPXORQ Z17, Z17, Z17
	VPXORQ Z18, Z18, Z18
	VPXORQ Z19, Z19, Z19
	VZEROUPPER

done_e4:
	RET

// func subVecBaseAVX512Asm(dst, src *uint64, count int)
// Computes dst[i] = (dst[i] - src[i]) mod q for count uint64s (multiple of 8).
TEXT ·subVecBaseAVX512Asm(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ count+16(FP), CX
	SHRQ $3, CX
	JZ   done_sub

	MOVQ         $0xffffffff00000001, AX
	VPBROADCASTQ AX, Z28

loop_sub:
	VMOVDQU64 (DI), Z0
	VMOVDQU64 (SI), Z1
	VSUB_MOD(Z0, Z0, Z1)
	VMOVDQU64 Z0, (DI)

	ADDQ $64, DI
	ADDQ $64, SI
	DECQ CX
	JNZ  loop_sub

	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VZEROUPPER

done_sub:
	RET
