// Copyright IBM Corp. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// 8-wide AVX-512F Goldilocks gvec kernels (2 E4 elements = 8 uint64s per ZMM).
// All inputs/outputs are in gnark-crypto/field/goldilocks Montgomery form (R = 2^64).
//
// Register convention:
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

// VSUB_MOD computes dst = (a - b) mod q.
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

#define WIPE_ZMM \
	VPXORQ Z0, Z0, Z0; \
	VPXORQ Z1, Z1, Z1; \
	VPXORQ Z2, Z2, Z2; \
	VPXORQ Z3, Z3, Z3; \
	VPXORQ Z4, Z4, Z4; \
	VPXORQ Z5, Z5, Z5; \
	VPXORQ Z6, Z6, Z6; \
	VPXORQ Z7, Z7, Z7; \
	VPXORQ Z8, Z8, Z8; \
	VPXORQ Z9, Z9, Z9; \
	VPXORQ Z10, Z10, Z10; \
	VPXORQ Z11, Z11, Z11; \
	VPXORQ Z12, Z12, Z12; \
	VPXORQ Z13, Z13, Z13; \
	VPXORQ Z14, Z14, Z14; \
	VPXORQ Z15, Z15, Z15; \
	VPXORQ Z16, Z16, Z16; \
	VPXORQ Z17, Z17, Z17; \
	VPXORQ Z18, Z18, Z18; \
	VPXORQ Z19, Z19, Z19; \
	VPXORQ Z20, Z20, Z20; \
	VPXORQ Z21, Z21, Z21; \
	VPXORQ Z22, Z22, Z22; \
	VPXORQ Z23, Z23, Z23; \
	VPXORQ Z24, Z24, Z24; \
	VPXORQ Z25, Z25, Z25; \
	VPXORQ Z26, Z26, Z26; \
	VPXORQ Z27, Z27, Z27; \
	VZEROUPPER

// VMUL_BY_7 computes dst = 7*a mod q (clobbers Z10, Z11, K1, K2; a not in Z10, Z11).
#define VMUL_BY_7(dst, a) \
	VADD_MOD(Z10, a, a); \
	VADD_MOD(Z11, Z10, Z10); \
	VADD_MOD(Z10, Z11, Z11); \
	VSUB_MOD(dst, Z10, a)

// VE2_MUL computes (d0, d1) = (a0, a1) * (b0, b1) in F_{p^2}[u]/(u^2-7).
// d0, d1 must not alias a0, a1, b0, b1; clobbers Z8..Z19, K1, K2.
#define VE2_MUL(d0, d1, a0, a1, b0, b1) \
	VMONT_MUL(d0, a0, b0); \
	VMONT_MUL(d1, a1, b1); \
	VADD_MOD(Z8, a0, a1); \
	VADD_MOD(Z9, b0, b1); \
	VMONT_MUL(Z8, Z8, Z9); \
	VSUB_MOD(Z8, Z8, d0); \
	VSUB_MOD(Z8, Z8, d1); \
	VMUL_BY_7(Z9, d1); \
	VADD_MOD(d0, Z9, d0); \
	VMOVDQA64 Z8, d1

// VE4_MUL_INPLACE computes (Z4..Z7) = (Z4..Z7) * (Z24..Z27) in F_{p^4}.
// Preserves Z0..Z3 and Z24..Z30; clobbers Z8..Z23, K1, K2.
#define VE4_MUL_INPLACE \
	VE2_MUL(Z20, Z21, Z4, Z5, Z24, Z25); \
	VE2_MUL(Z22, Z23, Z6, Z7, Z26, Z27); \
	VADD_MOD(Z4, Z6, Z4); \
	VADD_MOD(Z5, Z7, Z5); \
	VADD_MOD(Z6, Z24, Z26); \
	VADD_MOD(Z7, Z25, Z27); \
	VADD_MOD(Z8, Z4, Z5); \
	VADD_MOD(Z9, Z6, Z7); \
	VMONT_MUL(Z4, Z4, Z6); \
	VMONT_MUL(Z5, Z5, Z7); \
	VMONT_MUL(Z7, Z8, Z9); \
	VSUB_MOD(Z7, Z7, Z4); \
	VSUB_MOD(Z7, Z7, Z5); \
	VMUL_BY_7(Z8, Z5); \
	VADD_MOD(Z6, Z8, Z4); \
	VSUB_MOD(Z6, Z6, Z20); \
	VSUB_MOD(Z6, Z6, Z22); \
	VSUB_MOD(Z7, Z7, Z21); \
	VSUB_MOD(Z7, Z7, Z23); \
	VMUL_BY_7(Z8, Z23); \
	VADD_MOD(Z4, Z8, Z20); \
	VADD_MOD(Z5, Z21, Z22)

// TRANSPOSE_4X8 converts 4 AoS ZMMs (r0=[e0,e1], r1=[e2,e3], r2=[e4,e5], r3=[e6,e7])
// into 4 SoA ZMMs (o0=all .0, o1=all .1, o2=all .2, o3=all .3) in permutation [0,2,1,3,4,6,5,7].
// Clobbers Z10..Z13.
#define TRANSPOSE_4X8(r0, r1, r2, r3, o0, o1, o2, o3) \
	VPUNPCKLQDQ r1, r0, Z10; \
	VPUNPCKHQDQ r1, r0, Z11; \
	VPUNPCKLQDQ r3, r2, Z12; \
	VPUNPCKHQDQ r3, r2, Z13; \
	VSHUFI64X2  $0x88, Z12, Z10, o0; \
	VSHUFI64X2  $0xDD, Z12, Z10, o2; \
	VSHUFI64X2  $0x88, Z13, Z11, o1; \
	VSHUFI64X2  $0xDD, Z13, Z11, o3

// UNTRANSPOSE_4X8 is the exact inverse of TRANSPOSE_4X8, storing 8 E4s to (ptr).
// Clobbers Z10..Z17.
#define UNTRANSPOSE_4X8_STORE(i0, i1, i2, i3, ptr) \
	VPUNPCKLQDQ i1, i0, Z10; \
	VPUNPCKHQDQ i1, i0, Z11; \
	VPUNPCKLQDQ i3, i2, Z12; \
	VPUNPCKHQDQ i3, i2, Z13; \
	VSHUFI64X2  $0x44, Z12, Z10, Z14; \
	VSHUFI64X2  $0xEE, Z12, Z10, Z15; \
	VSHUFI64X2  $0x44, Z13, Z11, Z16; \
	VSHUFI64X2  $0xEE, Z13, Z11, Z17; \
	VSHUFI64X2  $0xD8, Z14, Z14, Z14; \
	VSHUFI64X2  $0xD8, Z15, Z15, Z15; \
	VSHUFI64X2  $0xD8, Z16, Z16, Z16; \
	VSHUFI64X2  $0xD8, Z17, Z17, Z17; \
	VMOVDQU64   Z14, (ptr); \
	VMOVDQU64   Z16, 64(ptr); \
	VMOVDQU64   Z15, 128(ptr); \
	VMOVDQU64   Z17, 192(ptr)

// func addScaledBaseAVX512Asm(dst, src, scale *uint64, count int)
// Computes dst[i] += scale * src[i] for count E4 elements (count must be even).
TEXT ·addScaledBaseAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ scale+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $1, CX
	JZ   done_asb

	LOAD_CONSTS
	VMOVDQU64    (DX), Y20
	VINSERTI64X4 $1, Y20, Z20, Z20

loop_asb:
	VMOVDQU64    (DI), Z0
	VPBROADCASTQ (SI), Y1
	VPBROADCASTQ 8(SI), Y2
	VINSERTI64X4 $1, Y2, Z1, Z1

	VMONT_MUL(Z3, Z20, Z1)
	VADD_MOD(Z4, Z0, Z3)
	VMOVDQU64    Z4, (DI)

	ADDQ $64, DI
	ADDQ $16, SI
	DECQ CX
	JNZ  loop_asb

	WIPE_ZMM

done_asb:
	RET

// func innerProdBaseExtAVX512Asm(a, b, out *uint64, count int)
// Computes *out = Σ_{i=0}^{count-1} b[i] * a[i] (a ∈ F_p, b ∈ E4, count even).
TEXT ·innerProdBaseExtAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ a+0(FP), DI
	MOVQ b+8(FP), SI
	MOVQ out+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $1, CX
	JZ   done_ip

	LOAD_CONSTS
	VPXORQ Z20, Z20, Z20

loop_ip:
	VPBROADCASTQ (DI), Y1
	VPBROADCASTQ 8(DI), Y2
	VINSERTI64X4 $1, Y2, Z1, Z1
	VMOVDQU64    (SI), Z0

	VMONT_MUL(Z3, Z0, Z1)
	VADD_MOD(Z4, Z20, Z3)
	VMOVDQA64    Z4, Z20

	ADDQ $16, DI
	ADDQ $64, SI
	DECQ CX
	JNZ  loop_ip

	// Reduce 2 E4 lanes (low 256 + high 256) into low 256 of Z4.
	VEXTRACTI64X4 $1, Z20, Y1
	VADD_MOD(Z4, Z20, Z1)
	VMOVDQU64     Y4, (DX)

	WIPE_ZMM

done_ip:
	RET

// func foldBaseAVX512Asm(dst, src, r *uint64, count int)
// Computes dst[i] = src[2i] + r * (src[2i+1] - src[2i]) for count E4 elements (count even).
TEXT ·foldBaseAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ r+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $1, CX
	JZ   done_fb

	LOAD_CONSTS
	VMOVDQU64    (DX), Y20
	VINSERTI64X4 $1, Y20, Z20, Z20
	MOVQ         $0x11, AX
	KMOVQ        AX, K3

loop_fb:
	VPBROADCASTQ (SI), Y0
	VPBROADCASTQ 16(SI), Y2
	VINSERTI64X4 $1, Y2, Z0, Z0

	VPBROADCASTQ 8(SI), Y1
	VPBROADCASTQ 24(SI), Y2
	VINSERTI64X4 $1, Y2, Z1, Z1

	VSUB_MOD(Z2, Z1, Z0)
	VMONT_MUL(Z3, Z20, Z2)

	VPXORQ    Z5, Z5, Z5
	VPADDQ    Z0, Z5, K3, Z5
	VADD_MOD(Z4, Z3, Z5)
	VMOVDQU64 Z4, (DI)

	ADDQ $64, DI
	ADDQ $32, SI
	DECQ CX
	JNZ  loop_fb

	WIPE_ZMM

done_fb:
	RET

// HSUM_8_STORE horizontally sums 8 canonical Goldilocks lanes of src mod q and
// stores the single uint64 result to dstMem. Clobbers Z10..Z12, K1, K2.
#define HSUM_8_STORE(src, dstMem) \
	VEXTRACTI64X4 $1, src, Y10; \
	VADD_MOD(Z11, src, Z10); \
	VPERMQ        $0xEE, Y11, Y10; \
	VADD_MOD(Z12, Z11, Z10); \
	VPERMQ        $0x55, Y12, Y10; \
	VADD_MOD(Z11, Z12, Z10); \
	VMOVQ         X11, dstMem

// func foldE4AVX512Asm(dst, src, r *uint64, count int)
// Computes dst[i] = src[2i] + r * (src[2i+1] - src[2i]) for count E4 elements
// (count must be a multiple of 8). dst may alias src[:count] safely because
// each iteration reads 16 E4s (512B) before writing 8 E4s (256B) to dst.
TEXT ·foldE4AVX512Asm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ r+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $3, CX
	JZ   done_fe4

	LOAD_CONSTS
	VPBROADCASTQ (DX), Z24
	VPBROADCASTQ 8(DX), Z25
	VPBROADCASTQ 16(DX), Z26
	VPBROADCASTQ 24(DX), Z27

loop_fe4:
	// Load 8 even E4s (lo) into Z0..Z3 (2 per ZMM) and 8 odd E4s (hi) into Z4..Z7.
	VMOVDQU64    (SI), Y0
	VINSERTI64X4 $1, 64(SI), Z0, Z0
	VMOVDQU64    128(SI), Y1
	VINSERTI64X4 $1, 192(SI), Z1, Z1
	VMOVDQU64    256(SI), Y2
	VINSERTI64X4 $1, 320(SI), Z2, Z2
	VMOVDQU64    384(SI), Y3
	VINSERTI64X4 $1, 448(SI), Z3, Z3

	VMOVDQU64    32(SI), Y4
	VINSERTI64X4 $1, 96(SI), Z4, Z4
	VMOVDQU64    160(SI), Y5
	VINSERTI64X4 $1, 224(SI), Z5, Z5
	VMOVDQU64    288(SI), Y6
	VINSERTI64X4 $1, 352(SI), Z6, Z6
	VMOVDQU64    416(SI), Y7
	VINSERTI64X4 $1, 480(SI), Z7, Z7

	TRANSPOSE_4X8(Z0, Z1, Z2, Z3, Z0, Z1, Z2, Z3)
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, Z4, Z5, Z6, Z7)

	VSUB_MOD(Z4, Z4, Z0)
	VSUB_MOD(Z5, Z5, Z1)
	VSUB_MOD(Z6, Z6, Z2)
	VSUB_MOD(Z7, Z7, Z3)

	VE4_MUL_INPLACE

	VADD_MOD(Z0, Z4, Z0)
	VADD_MOD(Z1, Z5, Z1)
	VADD_MOD(Z2, Z6, Z2)
	VADD_MOD(Z3, Z7, Z3)

	UNTRANSPOSE_4X8_STORE(Z0, Z1, Z2, Z3, DI)

	ADDQ $256, DI
	ADDQ $512, SI
	DECQ CX
	JNZ  loop_fe4

	WIPE_ZMM

done_fe4:
	RET

// func addScaledE4AVX512Asm(dst, src, scale *uint64, count int)
// Computes dst[i] += scale * src[i] for count E4 elements (multiple of 8).
TEXT ·addScaledE4AVX512Asm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ scale+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $3, CX
	JZ   done_ase4

	LOAD_CONSTS
	VPBROADCASTQ (DX), Z24
	VPBROADCASTQ 8(DX), Z25
	VPBROADCASTQ 16(DX), Z26
	VPBROADCASTQ 24(DX), Z27

loop_ase4:
	VMOVDQU64 (SI), Z4
	VMOVDQU64 64(SI), Z5
	VMOVDQU64 128(SI), Z6
	VMOVDQU64 192(SI), Z7
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, Z4, Z5, Z6, Z7)

	VE4_MUL_INPLACE

	VMOVDQU64 (DI), Z0
	VMOVDQU64 64(DI), Z1
	VMOVDQU64 128(DI), Z2
	VMOVDQU64 192(DI), Z3
	TRANSPOSE_4X8(Z0, Z1, Z2, Z3, Z0, Z1, Z2, Z3)

	VADD_MOD(Z0, Z4, Z0)
	VADD_MOD(Z1, Z5, Z1)
	VADD_MOD(Z2, Z6, Z2)
	VADD_MOD(Z3, Z7, Z3)

	UNTRANSPOSE_4X8_STORE(Z0, Z1, Z2, Z3, DI)

	ADDQ $256, DI
	ADDQ $256, SI
	DECQ CX
	JNZ  loop_ase4

	WIPE_ZMM

done_ase4:
	RET

// func innerProdE4AVX512Asm(a, b, out *uint64, count int)
// Computes *out = Σ_{i=0}^{count-1} a[i] * b[i] (count multiple of 8).
TEXT ·innerProdE4AVX512Asm(SB), NOSPLIT, $0-32
	MOVQ a+0(FP), DI
	MOVQ b+8(FP), SI
	MOVQ out+16(FP), DX
	MOVQ count+24(FP), CX
	SHRQ $3, CX
	JZ   done_ipe4

	LOAD_CONSTS
	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VPXORQ Z2, Z2, Z2
	VPXORQ Z3, Z3, Z3

loop_ipe4:
	VMOVDQU64 (DI), Z4
	VMOVDQU64 64(DI), Z5
	VMOVDQU64 128(DI), Z6
	VMOVDQU64 192(DI), Z7
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, Z4, Z5, Z6, Z7)

	VMOVDQU64 (SI), Z24
	VMOVDQU64 64(SI), Z25
	VMOVDQU64 128(SI), Z26
	VMOVDQU64 192(SI), Z27
	TRANSPOSE_4X8(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27)

	VE4_MUL_INPLACE

	VADD_MOD(Z0, Z4, Z0)
	VADD_MOD(Z1, Z5, Z1)
	VADD_MOD(Z2, Z6, Z2)
	VADD_MOD(Z3, Z7, Z3)

	ADDQ $256, DI
	ADDQ $256, SI
	DECQ CX
	JNZ  loop_ipe4

	HSUM_8_STORE(Z0, (DX))
	HSUM_8_STORE(Z1, 8(DX))
	HSUM_8_STORE(Z2, 16(DX))
	HSUM_8_STORE(Z3, 24(DX))

	WIPE_ZMM

done_ipe4:
	RET

// LOAD_8_EVEN loads 8 even E4 elements src[0], src[2], ..., src[14] from (ptr)
// and transposes them into SoA ZMMs (o0, o1, o2, o3). Clobbers Z10..Z13.
#define LOAD_8_EVEN(ptr, o0, o1, o2, o3) \
	VMOVDQU64    (ptr), Y0; \
	VINSERTI64X4 $1, 64(ptr), Z0, Z0; \
	VMOVDQU64    128(ptr), Y1; \
	VINSERTI64X4 $1, 192(ptr), Z1, Z1; \
	VMOVDQU64    256(ptr), Y2; \
	VINSERTI64X4 $1, 320(ptr), Z2, Z2; \
	VMOVDQU64    384(ptr), Y3; \
	VINSERTI64X4 $1, 448(ptr), Z3, Z3; \
	TRANSPOSE_4X8(Z0, Z1, Z2, Z3, o0, o1, o2, o3)

// LOAD_8_ODD loads 8 odd E4 elements src[1], src[3], ..., src[15] from (ptr)
// and transposes them into SoA ZMMs (o0, o1, o2, o3). Clobbers Z10..Z13.
#define LOAD_8_ODD(ptr, o0, o1, o2, o3) \
	VMOVDQU64    32(ptr), Y4; \
	VINSERTI64X4 $1, 96(ptr), Z4, Z4; \
	VMOVDQU64    160(ptr), Y5; \
	VINSERTI64X4 $1, 224(ptr), Z5, Z5; \
	VMOVDQU64    288(ptr), Y6; \
	VINSERTI64X4 $1, 352(ptr), Z6, Z6; \
	VMOVDQU64    416(ptr), Y7; \
	VINSERTI64X4 $1, 480(ptr), Z7, Z7; \
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, o0, o1, o2, o3)

// EXTRAP2 computes d = 2*x1 - x0 for 4 SoA limbs. Clobbers Z10, K1, K2.
#define EXTRAP2(d0, d1, d2, d3, x1_0, x1_1, x1_2, x1_3, x0_0, x0_1, x0_2, x0_3) \
	VADD_MOD(Z10, x1_0, x1_0); VSUB_MOD(d0, Z10, x0_0); \
	VADD_MOD(Z10, x1_1, x1_1); VSUB_MOD(d1, Z10, x0_1); \
	VADD_MOD(Z10, x1_2, x1_2); VSUB_MOD(d2, Z10, x0_2); \
	VADD_MOD(Z10, x1_3, x1_3); VSUB_MOD(d3, Z10, x0_3)

// func productEval12AVX512Asm(f, w, outS1, outS2 *uint64, count int)
// Computes s1 = Σ f[2i+1]*w[2i+1], s2 = Σ (2*f[2i+1]-f[2i])*(2*w[2i+1]-w[2i])
// for count pairs (count must be a multiple of 8).
TEXT ·productEval12AVX512Asm(SB), NOSPLIT, $512-40
	MOVQ f+0(FP), DI
	MOVQ w+8(FP), SI
	MOVQ outS1+16(FP), R8
	MOVQ outS2+24(FP), R9
	MOVQ count+32(FP), CX
	SHRQ $3, CX
	JZ   done_pe12

	LOAD_CONSTS
	VPXORQ    Z0, Z0, Z0
	VMOVDQU64 Z0, 0(SP)
	VMOVDQU64 Z0, 64(SP)
	VMOVDQU64 Z0, 128(SP)
	VMOVDQU64 Z0, 192(SP)
	VMOVDQU64 Z0, 256(SP)
	VMOVDQU64 Z0, 320(SP)
	VMOVDQU64 Z0, 384(SP)
	VMOVDQU64 Z0, 448(SP)

loop_pe12:
	// f0 -> Z0..Z3, f1 -> Z4..Z7, f2 = 2*f1 - f0 -> Z0..Z3
	LOAD_8_EVEN(DI, Z0, Z1, Z2, Z3)
	LOAD_8_ODD(DI, Z4, Z5, Z6, Z7)
	EXTRAP2(Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z3)

	// w1 -> Z24..Z27
	VMOVDQU64    32(SI), Y24
	VINSERTI64X4 $1, 96(SI), Z24, Z24
	VMOVDQU64    160(SI), Y25
	VINSERTI64X4 $1, 224(SI), Z25, Z25
	VMOVDQU64    288(SI), Y26
	VINSERTI64X4 $1, 352(SI), Z26, Z26
	VMOVDQU64    416(SI), Y27
	VINSERTI64X4 $1, 480(SI), Z27, Z27
	TRANSPOSE_4X8(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27)

	// s1 += f1 * w1
	VE4_MUL_INPLACE
	VMOVDQU64 0(SP), Z10;   VADD_MOD(Z10, Z4, Z10); VMOVDQU64 Z10, 0(SP)
	VMOVDQU64 64(SP), Z10;  VADD_MOD(Z10, Z5, Z10); VMOVDQU64 Z10, 64(SP)
	VMOVDQU64 128(SP), Z10; VADD_MOD(Z10, Z6, Z10); VMOVDQU64 Z10, 128(SP)
	VMOVDQU64 192(SP), Z10; VADD_MOD(Z10, Z7, Z10); VMOVDQU64 Z10, 192(SP)

	// w0 -> Z4..Z7, w2 = 2*w1 - w0 -> Z24..Z27
	VMOVDQU64    (SI), Y4
	VINSERTI64X4 $1, 64(SI), Z4, Z4
	VMOVDQU64    128(SI), Y5
	VINSERTI64X4 $1, 192(SI), Z5, Z5
	VMOVDQU64    256(SI), Y6
	VINSERTI64X4 $1, 320(SI), Z6, Z6
	VMOVDQU64    384(SI), Y7
	VINSERTI64X4 $1, 448(SI), Z7, Z7
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, Z4, Z5, Z6, Z7)
	EXTRAP2(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27, Z4, Z5, Z6, Z7)

	// s2 += f2 * w2
	VMOVDQA64 Z0, Z4
	VMOVDQA64 Z1, Z5
	VMOVDQA64 Z2, Z6
	VMOVDQA64 Z3, Z7
	VE4_MUL_INPLACE
	VMOVDQU64 256(SP), Z10; VADD_MOD(Z10, Z4, Z10); VMOVDQU64 Z10, 256(SP)
	VMOVDQU64 320(SP), Z10; VADD_MOD(Z10, Z5, Z10); VMOVDQU64 Z10, 320(SP)
	VMOVDQU64 384(SP), Z10; VADD_MOD(Z10, Z6, Z10); VMOVDQU64 Z10, 384(SP)
	VMOVDQU64 448(SP), Z10; VADD_MOD(Z10, Z7, Z10); VMOVDQU64 Z10, 448(SP)

	ADDQ $512, DI
	ADDQ $512, SI
	DECQ CX
	JNZ  loop_pe12

	VMOVDQU64 0(SP), Z0;   HSUM_8_STORE(Z0, (R8))
	VMOVDQU64 64(SP), Z1;  HSUM_8_STORE(Z1, 8(R8))
	VMOVDQU64 128(SP), Z2; HSUM_8_STORE(Z2, 16(R8))
	VMOVDQU64 192(SP), Z3; HSUM_8_STORE(Z3, 24(R8))

	VMOVDQU64 256(SP), Z0; HSUM_8_STORE(Z0, (R9))
	VMOVDQU64 320(SP), Z1; HSUM_8_STORE(Z1, 8(R9))
	VMOVDQU64 384(SP), Z2; HSUM_8_STORE(Z2, 16(R9))
	VMOVDQU64 448(SP), Z3; HSUM_8_STORE(Z3, 24(R9))

	VPXORQ    Z0, Z0, Z0
	VMOVDQU64 Z0, 0(SP)
	VMOVDQU64 Z0, 64(SP)
	VMOVDQU64 Z0, 128(SP)
	VMOVDQU64 Z0, 192(SP)
	VMOVDQU64 Z0, 256(SP)
	VMOVDQU64 Z0, 320(SP)
	VMOVDQU64 Z0, 384(SP)
	VMOVDQU64 Z0, 448(SP)
	WIPE_ZMM

done_pe12:
	RET

// func layerGruenEvalAVX512Asm(l1, r1, l2, r2, eq, lam, outT1, outT2 *uint64, count int)
// Computes t1, t2 for Σ_{j=0}^{count-1} eq[j] * (L1*R1 + lam*L2*R2) at X=1,2
// (count must be a multiple of 8).
// Stack layout (1536 bytes, wiped before RET):
//   0..255:    lt1[0..3]
//   256..511:  lt2[0..3]
//   512..767:  ej[0..3]
//   768..1023: p1[0..3]
//   1024..1279: p2[0..3]
//   1280..1535: lam[0..3]
TEXT ·layerGruenEvalAVX512Asm(SB), 0, $1536-72
	MOVQ l1+0(FP), R8
	MOVQ r1+8(FP), R9
	MOVQ l2+16(FP), R10
	MOVQ r2+24(FP), R11
	MOVQ eq+32(FP), R12
	MOVQ count+64(FP), CX
	SHRQ $3, CX
	JZ   done_lge

	LOAD_CONSTS
	MOVQ         lam+40(FP), AX
	VPBROADCASTQ (AX), Z0;   VMOVDQU64 Z0, 1280(SP)
	VPBROADCASTQ 8(AX), Z0;  VMOVDQU64 Z0, 1344(SP)
	VPBROADCASTQ 16(AX), Z0; VMOVDQU64 Z0, 1408(SP)
	VPBROADCASTQ 24(AX), Z0; VMOVDQU64 Z0, 1472(SP)

	VPXORQ    Z0, Z0, Z0
	VMOVDQU64 Z0, 0(SP)
	VMOVDQU64 Z0, 64(SP)
	VMOVDQU64 Z0, 128(SP)
	VMOVDQU64 Z0, 192(SP)
	VMOVDQU64 Z0, 256(SP)
	VMOVDQU64 Z0, 320(SP)
	VMOVDQU64 Z0, 384(SP)
	VMOVDQU64 Z0, 448(SP)

loop_lge:
	// 1. Load & transpose 8 eq[j] -> 512(SP)..767(SP)
	VMOVDQU64 (R12), Z4
	VMOVDQU64 64(R12), Z5
	VMOVDQU64 128(R12), Z6
	VMOVDQU64 192(R12), Z7
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, Z4, Z5, Z6, Z7)
	VMOVDQU64 Z4, 512(SP)
	VMOVDQU64 Z5, 576(SP)
	VMOVDQU64 Z6, 640(SP)
	VMOVDQU64 Z7, 704(SP)

	// 2. Term A: l1 (R8), r1 (R9)
	LOAD_8_EVEN(R8, Z0, Z1, Z2, Z3)
	LOAD_8_ODD(R8, Z4, Z5, Z6, Z7)
	EXTRAP2(Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z3) // Z0..Z3 = l1e

	VMOVDQU64    32(R9), Y24
	VINSERTI64X4 $1, 96(R9), Z24, Z24
	VMOVDQU64    160(R9), Y25
	VINSERTI64X4 $1, 224(R9), Z25, Z25
	VMOVDQU64    288(R9), Y26
	VINSERTI64X4 $1, 352(R9), Z26, Z26
	VMOVDQU64    416(R9), Y27
	VINSERTI64X4 $1, 480(R9), Z27, Z27
	TRANSPOSE_4X8(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27) // Z24..Z27 = b1

	// p1 = a1 * b1 -> 768(SP)
	VE4_MUL_INPLACE
	VMOVDQU64 Z4, 768(SP)
	VMOVDQU64 Z5, 832(SP)
	VMOVDQU64 Z6, 896(SP)
	VMOVDQU64 Z7, 960(SP)

	// b0 -> Z4..Z7, r1e = 2*b1 - b0 -> Z24..Z27
	VMOVDQU64    (R9), Y4
	VINSERTI64X4 $1, 64(R9), Z4, Z4
	VMOVDQU64    128(R9), Y5
	VINSERTI64X4 $1, 192(R9), Z5, Z5
	VMOVDQU64    256(R9), Y6
	VINSERTI64X4 $1, 320(R9), Z6, Z6
	VMOVDQU64    384(R9), Y7
	VINSERTI64X4 $1, 448(R9), Z7, Z7
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, Z4, Z5, Z6, Z7)
	EXTRAP2(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27, Z4, Z5, Z6, Z7)

	// p2 = l1e * r1e -> 1024(SP)
	VMOVDQA64 Z0, Z4
	VMOVDQA64 Z1, Z5
	VMOVDQA64 Z2, Z6
	VMOVDQA64 Z3, Z7
	VE4_MUL_INPLACE
	VMOVDQU64 Z4, 1024(SP)
	VMOVDQU64 Z5, 1088(SP)
	VMOVDQU64 Z6, 1152(SP)
	VMOVDQU64 Z7, 1216(SP)

	// 3. Term B: l2 (R10), r2 (R11)
	LOAD_8_EVEN(R10, Z0, Z1, Z2, Z3)
	LOAD_8_ODD(R10, Z4, Z5, Z6, Z7)
	EXTRAP2(Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z3) // Z0..Z3 = l2e

	VMOVDQU64    32(R11), Y24
	VINSERTI64X4 $1, 96(R11), Z24, Z24
	VMOVDQU64    160(R11), Y25
	VINSERTI64X4 $1, 224(R11), Z25, Z25
	VMOVDQU64    288(R11), Y26
	VINSERTI64X4 $1, 352(R11), Z26, Z26
	VMOVDQU64    416(R11), Y27
	VINSERTI64X4 $1, 480(R11), Z27, Z27
	TRANSPOSE_4X8(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27) // Z24..Z27 = d1

	// q1 = c1 * d1
	VE4_MUL_INPLACE

	// Load d0 -> compute r2e = 2*d1 - d0 into 1024? No, save q1? Better: finish t1 right now!
	// Wait: we need d1 (Z24..Z27) for r2e before overwriting Z24..Z27!
	// Compute r2e now into Z0..Z3? No, Z0..Z3 holds l2e!
	// Multiply q1 (Z4..Z7) by lam? We'll overwrite Z24..Z27 if we load lam into Z24..Z27.
	// So compute q1*lam AFTER saving d1? Even simpler: compute r2e into Z24..Z27 AFTER q1!
	// Save q1 (Z4..Z7) into 768? No, 768 has p1!
	// Compute q1*lam FIRST: save d1? No, just load d0 into Z10..Z13? No, Z4..Z7 is q1!
	// Wait: 512..767=ej, 768..1023=p1, 1024..1279=p2, 1280..1535=lam.
	// First finish q1*lam + p1 -> *ej -> lt1: just re-load d1 when computing r2e (it's in L1D cache!).
	VMOVDQU64 1280(SP), Z24
	VMOVDQU64 1344(SP), Z25
	VMOVDQU64 1408(SP), Z26
	VMOVDQU64 1472(SP), Z27
	VE4_MUL_INPLACE // Z4..Z7 = lam * q1

	VMOVDQU64 768(SP), Z10; VADD_MOD(Z4, Z10, Z4)
	VMOVDQU64 832(SP), Z10; VADD_MOD(Z5, Z10, Z5)
	VMOVDQU64 896(SP), Z10; VADD_MOD(Z6, Z10, Z6)
	VMOVDQU64 960(SP), Z10; VADD_MOD(Z7, Z10, Z7)

	VMOVDQU64 512(SP), Z24
	VMOVDQU64 576(SP), Z25
	VMOVDQU64 640(SP), Z26
	VMOVDQU64 704(SP), Z27
	VE4_MUL_INPLACE // Z4..Z7 = (p1 + lam*q1) * ej

	VMOVDQU64 0(SP), Z10;   VADD_MOD(Z10, Z4, Z10); VMOVDQU64 Z10, 0(SP)
	VMOVDQU64 64(SP), Z10;  VADD_MOD(Z10, Z5, Z10); VMOVDQU64 Z10, 64(SP)
	VMOVDQU64 128(SP), Z10; VADD_MOD(Z10, Z6, Z10); VMOVDQU64 Z10, 128(SP)
	VMOVDQU64 192(SP), Z10; VADD_MOD(Z10, Z7, Z10); VMOVDQU64 Z10, 192(SP)

	// Now compute r2e = 2*d1 - d0 into Z24..Z27 (d0, d1 are L1-hot in (R11))
	VMOVDQU64    32(R11), Y24
	VINSERTI64X4 $1, 96(R11), Z24, Z24
	VMOVDQU64    160(R11), Y25
	VINSERTI64X4 $1, 224(R11), Z25, Z25
	VMOVDQU64    288(R11), Y26
	VINSERTI64X4 $1, 352(R11), Z26, Z26
	VMOVDQU64    416(R11), Y27
	VINSERTI64X4 $1, 480(R11), Z27, Z27
	TRANSPOSE_4X8(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27)

	VMOVDQU64    (R11), Y4
	VINSERTI64X4 $1, 64(R11), Z4, Z4
	VMOVDQU64    128(R11), Y5
	VINSERTI64X4 $1, 192(R11), Z5, Z5
	VMOVDQU64    256(R11), Y6
	VINSERTI64X4 $1, 320(R11), Z6, Z6
	VMOVDQU64    384(R11), Y7
	VINSERTI64X4 $1, 448(R11), Z7, Z7
	TRANSPOSE_4X8(Z4, Z5, Z6, Z7, Z4, Z5, Z6, Z7)
	EXTRAP2(Z24, Z25, Z26, Z27, Z24, Z25, Z26, Z27, Z4, Z5, Z6, Z7)

	// q2 = l2e * r2e
	VMOVDQA64 Z0, Z4
	VMOVDQA64 Z1, Z5
	VMOVDQA64 Z2, Z6
	VMOVDQA64 Z3, Z7
	VE4_MUL_INPLACE

	VMOVDQU64 1280(SP), Z24
	VMOVDQU64 1344(SP), Z25
	VMOVDQU64 1408(SP), Z26
	VMOVDQU64 1472(SP), Z27
	VE4_MUL_INPLACE // Z4..Z7 = lam * q2

	VMOVDQU64 1024(SP), Z10; VADD_MOD(Z4, Z10, Z4)
	VMOVDQU64 1088(SP), Z10; VADD_MOD(Z5, Z10, Z5)
	VMOVDQU64 1152(SP), Z10; VADD_MOD(Z6, Z10, Z6)
	VMOVDQU64 1216(SP), Z10; VADD_MOD(Z7, Z10, Z7)

	VMOVDQU64 512(SP), Z24
	VMOVDQU64 576(SP), Z25
	VMOVDQU64 640(SP), Z26
	VMOVDQU64 704(SP), Z27
	VE4_MUL_INPLACE // Z4..Z7 = (p2 + lam*q2) * ej

	VMOVDQU64 256(SP), Z10; VADD_MOD(Z10, Z4, Z10); VMOVDQU64 Z10, 256(SP)
	VMOVDQU64 320(SP), Z10; VADD_MOD(Z10, Z5, Z10); VMOVDQU64 Z10, 320(SP)
	VMOVDQU64 384(SP), Z10; VADD_MOD(Z10, Z6, Z10); VMOVDQU64 Z10, 384(SP)
	VMOVDQU64 448(SP), Z10; VADD_MOD(Z10, Z7, Z10); VMOVDQU64 Z10, 448(SP)

	ADDQ $512, R8
	ADDQ $512, R9
	ADDQ $512, R10
	ADDQ $512, R11
	ADDQ $256, R12
	DECQ CX
	JNZ  loop_lge

	MOVQ outT1+48(FP), R8
	MOVQ outT2+56(FP), R9
	VMOVDQU64 0(SP), Z0;   HSUM_8_STORE(Z0, (R8))
	VMOVDQU64 64(SP), Z1;  HSUM_8_STORE(Z1, 8(R8))
	VMOVDQU64 128(SP), Z2; HSUM_8_STORE(Z2, 16(R8))
	VMOVDQU64 192(SP), Z3; HSUM_8_STORE(Z3, 24(R8))

	VMOVDQU64 256(SP), Z0; HSUM_8_STORE(Z0, (R9))
	VMOVDQU64 320(SP), Z1; HSUM_8_STORE(Z1, 8(R9))
	VMOVDQU64 384(SP), Z2; HSUM_8_STORE(Z2, 16(R9))
	VMOVDQU64 448(SP), Z3; HSUM_8_STORE(Z3, 24(R9))

	// Wipe entire 1536-byte stack frame.
	VPXORQ Z0, Z0, Z0
	MOVQ   $0, AX
wipe_lge:
	VMOVDQU64 Z0, (SP)(AX*1)
	ADDQ      $64, AX
	CMPQ      AX, $1536
	JL        wipe_lge
	WIPE_ZMM

done_lge:
	RET
