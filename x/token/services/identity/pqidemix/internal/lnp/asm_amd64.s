//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

// Registers reserved across MONTMUL52 / CT_BFLY / GS_BFLY macros:
//   Z28 = broadcast(p)
//   Z29 = broadcast(pinvNeg52)
//   Z24, Z25, Z26, Z27 = scratch registers

// MONTMUL52(A, B, DST) computes DST = (A * B * 2^-52) mod p in [0, p)
// for 8 lanes in [0, p), p < 2^50, using AVX-512IFMA.
// Clobbers Z24, Z25, Z26, Z27. DST may alias A or B.
#define MONTMUL52(A, B, DST) \
	VPXORQ      Z24, Z24, Z24 \
	VPXORQ      Z25, Z25, Z25 \
	VPMADD52LUQ A, B, Z24 \
	VPMADD52HUQ A, B, Z25 \
	VPXORQ      Z26, Z26, Z26 \
	VPMADD52LUQ Z24, Z29, Z26 \
	VPMADD52LUQ Z26, Z28, Z24 \
	VPSRLQ      $52, Z24, Z24 \
	VPADDQ      Z24, Z25, Z25 \
	VPMADD52HUQ Z26, Z28, Z25 \
	VPSUBQ      Z28, Z25, Z27 \
	VPMINUQ     Z27, Z25, DST

// CT_BFLY(U, V, ROOT) computes Cooley-Tukey butterfly in place:
//   T = montMul52(ROOT, V)
//   U' = (U + T) mod p
//   V' = (U - T) mod p
// Clobbers Z23, Z24, Z25, Z26, Z27.
#define CT_BFLY(U, V, ROOT) \
	MONTMUL52(ROOT, V, Z23) \
	VPADDQ  Z23, U, Z24 \
	VPSUBQ  Z28, Z24, Z25 \
	VPSUBQ  Z23, U, Z26 \
	VPADDQ  Z28, Z26, Z27 \
	VPMINUQ Z25, Z24, U \
	VPMINUQ Z27, Z26, V

// GS_BFLY(U, V, NEGROOT) computes Gentleman-Sande butterfly in place:
//   U' = (U + V) mod p
//   V' = montMul52(NEGROOT, (U - V) mod p)
// Clobbers Z23, Z24, Z25, Z26, Z27.
#define GS_BFLY(U, V, NEGROOT) \
	VPADDQ  V, U, Z24 \
	VPSUBQ  Z28, Z24, Z25 \
	VPSUBQ  V, U, Z26 \
	VPADDQ  Z28, Z26, Z27 \
	VPMINUQ Z25, Z24, U \
	VPMINUQ Z27, Z26, Z23 \
	MONTMUL52(NEGROOT, Z23, V)

// TRANSPOSE8X8 transposes the 8x8 matrix of uint64 in Z0..Z7 in place.
// Clobbers Z8..Z23.
#define TRANSPOSE8X8 \
	VPUNPCKLQDQ Z1, Z0, Z8 \
	VPUNPCKHQDQ Z1, Z0, Z9 \
	VPUNPCKLQDQ Z3, Z2, Z10 \
	VPUNPCKHQDQ Z3, Z2, Z11 \
	VPUNPCKLQDQ Z5, Z4, Z12 \
	VPUNPCKHQDQ Z5, Z4, Z13 \
	VPUNPCKLQDQ Z7, Z6, Z14 \
	VPUNPCKHQDQ Z7, Z6, Z15 \
	VSHUFI64X2  $0x88, Z10, Z8, Z16 \
	VSHUFI64X2  $0xDD, Z10, Z8, Z18 \
	VSHUFI64X2  $0x88, Z14, Z12, Z20 \
	VSHUFI64X2  $0xDD, Z14, Z12, Z22 \
	VSHUFI64X2  $0x88, Z11, Z9, Z17 \
	VSHUFI64X2  $0xDD, Z11, Z9, Z19 \
	VSHUFI64X2  $0x88, Z15, Z13, Z21 \
	VSHUFI64X2  $0xDD, Z15, Z13, Z23 \
	VSHUFI64X2  $0x88, Z20, Z16, Z0 \
	VSHUFI64X2  $0xDD, Z20, Z16, Z4 \
	VSHUFI64X2  $0x88, Z22, Z18, Z2 \
	VSHUFI64X2  $0xDD, Z22, Z18, Z6 \
	VSHUFI64X2  $0x88, Z21, Z17, Z1 \
	VSHUFI64X2  $0xDD, Z21, Z17, Z5 \
	VSHUFI64X2  $0x88, Z23, Z19, Z3 \
	VSHUFI64X2  $0xDD, Z23, Z19, Z7

// func crtPolyMACIFMA(acc, a, b *[D]int64, p, pinvNeg52 uint64)
TEXT ·crtPolyMACIFMA(SB), NOSPLIT, $0-40
	MOVQ acc+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX

	VPBROADCASTQ p+24(FP), Z28
	VPBROADCASTQ pinvNeg52+32(FP), Z29

	XORQ CX, CX

mac_loop:
	VMOVDQU64 (SI)(CX*1), Z0
	VMOVDQU64 (DX)(CX*1), Z1
	VMOVDQU64 (DI)(CX*1), Z2

	MONTMUL52(Z0, Z1, Z3)

	VPADDQ    Z3, Z2, Z4
	VPSUBQ    Z28, Z4, Z5
	VPMINUQ   Z5, Z4, Z4
	VMOVDQU64 Z4, (DI)(CX*1)

	ADDQ $64, CX
	CMPQ CX, $512
	JL   mac_loop

	VZEROUPPER
	RET

// func nttForwardIFMA(c *[D]int64, tbl *nttFwdTable52)
TEXT ·nttForwardIFMA(SB), NOSPLIT, $0-16
	MOVQ c+0(FP), DI
	MOVQ tbl+8(FP), SI

	VPBROADCASTQ 0(SI), Z28   // p
	VPBROADCASTQ 8(SI), Z29   // pinvNeg52
	VPBROADCASTQ 16(SI), Z30  // R2_52

	// Load 64 coefficients into Z0..Z7 and convert to 52-bit Montgomery domain.
	VMOVDQU64 0(DI), Z0
	VMOVDQU64 64(DI), Z1
	VMOVDQU64 128(DI), Z2
	VMOVDQU64 192(DI), Z3
	VMOVDQU64 256(DI), Z4
	VMOVDQU64 320(DI), Z5
	VMOVDQU64 384(DI), Z6
	VMOVDQU64 448(DI), Z7

	MONTMUL52(Z0, Z30, Z0)
	MONTMUL52(Z1, Z30, Z1)
	MONTMUL52(Z2, Z30, Z2)
	MONTMUL52(Z3, Z30, Z3)
	MONTMUL52(Z4, Z30, Z4)
	MONTMUL52(Z5, Z30, Z5)
	MONTMUL52(Z6, Z30, Z6)
	MONTMUL52(Z7, Z30, Z7)

	// Stage 1 (length = 32): S1 at offset 24
	VPBROADCASTQ 24(SI), Z30
	CT_BFLY(Z0, Z4, Z30)
	CT_BFLY(Z1, Z5, Z30)
	CT_BFLY(Z2, Z6, Z30)
	CT_BFLY(Z3, Z7, Z30)

	// Stage 2 (length = 16): S2[0..1] at offset 32, 40
	VPBROADCASTQ 32(SI), Z30
	CT_BFLY(Z0, Z2, Z30)
	CT_BFLY(Z1, Z3, Z30)
	VPBROADCASTQ 40(SI), Z30
	CT_BFLY(Z4, Z6, Z30)
	CT_BFLY(Z5, Z7, Z30)

	// Stage 3 (length = 8): S3[0..3] at offset 48, 56, 64, 72
	VPBROADCASTQ 48(SI), Z30
	CT_BFLY(Z0, Z1, Z30)
	VPBROADCASTQ 56(SI), Z30
	CT_BFLY(Z2, Z3, Z30)
	VPBROADCASTQ 64(SI), Z30
	CT_BFLY(Z4, Z5, Z30)
	VPBROADCASTQ 72(SI), Z30
	CT_BFLY(Z6, Z7, Z30)

	// 8x8 Transpose Z0..Z7
	TRANSPOSE8X8

	// Stage 4 (length = 4): S4 at offset 80
	VMOVDQU64 80(SI), Z30
	CT_BFLY(Z0, Z4, Z30)
	CT_BFLY(Z1, Z5, Z30)
	CT_BFLY(Z2, Z6, Z30)
	CT_BFLY(Z3, Z7, Z30)

	// Stage 5 (length = 2): S5a at offset 144, S5b at offset 208
	VMOVDQU64 144(SI), Z30
	CT_BFLY(Z0, Z2, Z30)
	CT_BFLY(Z1, Z3, Z30)
	VMOVDQU64 208(SI), Z30
	CT_BFLY(Z4, Z6, Z30)
	CT_BFLY(Z5, Z7, Z30)

	// Stage 6 (length = 1): S6a..S6d at offsets 272, 336, 400, 464
	VMOVDQU64 272(SI), Z30
	CT_BFLY(Z0, Z1, Z30)
	VMOVDQU64 336(SI), Z30
	CT_BFLY(Z2, Z3, Z30)
	VMOVDQU64 400(SI), Z30
	CT_BFLY(Z4, Z5, Z30)
	VMOVDQU64 464(SI), Z30
	CT_BFLY(Z6, Z7, Z30)

	// Store in transposed order (pointwise CRT ops are permutation-invariant).
	VMOVDQU64 Z0, 0(DI)
	VMOVDQU64 Z1, 64(DI)
	VMOVDQU64 Z2, 128(DI)
	VMOVDQU64 Z3, 192(DI)
	VMOVDQU64 Z4, 256(DI)
	VMOVDQU64 Z5, 320(DI)
	VMOVDQU64 Z6, 384(DI)
	VMOVDQU64 Z7, 448(DI)

	VZEROUPPER
	RET

// func nttInverseScaledIFMA(out *[D]uint64, in *[D]int64, tbl *nttInvTable52, scaleConst uint64)
TEXT ·nttInverseScaledIFMA(SB), NOSPLIT, $0-32
	MOVQ out+0(FP), DI
	MOVQ in+8(FP), DX
	MOVQ tbl+16(FP), SI

	VPBROADCASTQ 0(SI), Z28   // p
	VPBROADCASTQ 8(SI), Z29   // pinvNeg52

	// Load 64 elements in transposed order.
	VMOVDQU64 0(DX), Z0
	VMOVDQU64 64(DX), Z1
	VMOVDQU64 128(DX), Z2
	VMOVDQU64 192(DX), Z3
	VMOVDQU64 256(DX), Z4
	VMOVDQU64 320(DX), Z5
	VMOVDQU64 384(DX), Z6
	VMOVDQU64 448(DX), Z7

	// Stage 1 (length = 1): S1a..S1d at offsets 16, 80, 144, 208
	VMOVDQU64 16(SI), Z30
	GS_BFLY(Z0, Z1, Z30)
	VMOVDQU64 80(SI), Z30
	GS_BFLY(Z2, Z3, Z30)
	VMOVDQU64 144(SI), Z30
	GS_BFLY(Z4, Z5, Z30)
	VMOVDQU64 208(SI), Z30
	GS_BFLY(Z6, Z7, Z30)

	// Stage 2 (length = 2): S2a at offset 272, S2b at offset 336
	VMOVDQU64 272(SI), Z30
	GS_BFLY(Z0, Z2, Z30)
	GS_BFLY(Z1, Z3, Z30)
	VMOVDQU64 336(SI), Z30
	GS_BFLY(Z4, Z6, Z30)
	GS_BFLY(Z5, Z7, Z30)

	// Stage 3 (length = 4): S3 at offset 400
	VMOVDQU64 400(SI), Z30
	GS_BFLY(Z0, Z4, Z30)
	GS_BFLY(Z1, Z5, Z30)
	GS_BFLY(Z2, Z6, Z30)
	GS_BFLY(Z3, Z7, Z30)

	// 8x8 Transpose back to standard coefficient order.
	TRANSPOSE8X8

	// Stage 4 (length = 8): S4[0..3] at offsets 464, 472, 480, 488
	VPBROADCASTQ 464(SI), Z30
	GS_BFLY(Z0, Z1, Z30)
	VPBROADCASTQ 472(SI), Z30
	GS_BFLY(Z2, Z3, Z30)
	VPBROADCASTQ 480(SI), Z30
	GS_BFLY(Z4, Z5, Z30)
	VPBROADCASTQ 488(SI), Z30
	GS_BFLY(Z6, Z7, Z30)

	// Stage 5 (length = 16): S5[0..1] at offsets 496, 504
	VPBROADCASTQ 496(SI), Z30
	GS_BFLY(Z0, Z2, Z30)
	GS_BFLY(Z1, Z3, Z30)
	VPBROADCASTQ 504(SI), Z30
	GS_BFLY(Z4, Z6, Z30)
	GS_BFLY(Z5, Z7, Z30)

	// Stage 6 (length = 32): S6 at offset 512
	VPBROADCASTQ 512(SI), Z30
	GS_BFLY(Z0, Z4, Z30)
	GS_BFLY(Z1, Z5, Z30)
	GS_BFLY(Z2, Z6, Z30)
	GS_BFLY(Z3, Z7, Z30)

	// Scale by scaleConst and leave 52-bit Montgomery domain.
	VPBROADCASTQ scaleConst+24(FP), Z30
	MONTMUL52(Z0, Z30, Z0)
	MONTMUL52(Z1, Z30, Z1)
	MONTMUL52(Z2, Z30, Z2)
	MONTMUL52(Z3, Z30, Z3)
	MONTMUL52(Z4, Z30, Z4)
	MONTMUL52(Z5, Z30, Z5)
	MONTMUL52(Z6, Z30, Z6)
	MONTMUL52(Z7, Z30, Z7)

	VMOVDQU64 Z0, 0(DI)
	VMOVDQU64 Z1, 64(DI)
	VMOVDQU64 Z2, 128(DI)
	VMOVDQU64 Z3, 192(DI)
	VMOVDQU64 Z4, 256(DI)
	VMOVDQU64 Z5, 320(DI)
	VMOVDQU64 Z6, 384(DI)
	VMOVDQU64 Z7, 448(DI)

	VZEROUPPER
	RET

// func szAcc4RowsBlockAVX512(acc0, acc1, acc2, acc3 *int64, pBitsBase, nBitsBase *byte, rowStride int, s0, s1, s2, s3 *int64, nrows, nbytes int)
// Register-resident multi-row fused BrandomK1 + 4-row accumulation: loads each
// 8-column accumulator chunk into Z0..Z3 once, accumulates nrows rows in registers,
// and stores back once (16x less L1D traffic for nrows=16).
TEXT ·szAcc4RowsBlockAVX512(SB), NOSPLIT, $0-104
	MOVQ nrows+88(FP), AX
	TESTQ AX, AX
	JLE   blk_done
	MOVQ nbytes+96(FP), AX
	TESTQ AX, AX
	JLE   blk_done

	MOVQ acc0+0(FP), R8
	MOVQ acc1+8(FP), R9
	MOVQ acc2+16(FP), R10
	MOVQ acc3+24(FP), R11
	MOVQ s0+56(FP), R12
	MOVQ s1+64(FP), R13
	MOVQ s2+72(FP), R14
	MOVQ s3+80(FP), R15

	XORQ BX, BX               // byte index b = 0

	// 4-byte unrolled column loop: processes 32 columns (4 ZMMs per acc) per
	// pass so s0..s3 are broadcast once per 32 columns instead of once per 8.
blk_col_loop4:
	MOVQ BX, AX
	ADDQ $4, AX
	CMPQ AX, nbytes+96(FP)
	JG   blk_col_tail_check

	MOVQ BX, CX
	SHLQ $6, CX               // byte offset = b * 64 (8 int64s)

	VMOVDQU64 0(R8)(CX*1), Z0
	VMOVDQU64 64(R8)(CX*1), Z1
	VMOVDQU64 128(R8)(CX*1), Z2
	VMOVDQU64 192(R8)(CX*1), Z3

	VMOVDQU64 0(R9)(CX*1), Z4
	VMOVDQU64 64(R9)(CX*1), Z5
	VMOVDQU64 128(R9)(CX*1), Z6
	VMOVDQU64 192(R9)(CX*1), Z7

	VMOVDQU64 0(R10)(CX*1), Z8
	VMOVDQU64 64(R10)(CX*1), Z9
	VMOVDQU64 128(R10)(CX*1), Z10
	VMOVDQU64 192(R10)(CX*1), Z11

	VMOVDQU64 0(R11)(CX*1), Z12
	VMOVDQU64 64(R11)(CX*1), Z13
	VMOVDQU64 128(R11)(CX*1), Z14
	VMOVDQU64 192(R11)(CX*1), Z15

	MOVQ pBitsBase+32(FP), SI
	ADDQ BX, SI
	MOVQ nBitsBase+40(FP), DI
	ADDQ BX, DI

	XORQ CX, CX               // row index r = 0

blk_row_loop4:
	MOVL (SI), AX             // 4 p bytes
	MOVL (DI), DX             // 4 n bytes
	XORL DX, AX               // AX = p ^ n
	ANDL AX, DX               // DX = n & ^p (32-bit -1 mask)
	XORL DX, AX               // AX = p & ^n (32-bit +1 mask)

	VPBROADCASTQ (R12)(CX*8), Z16
	VPBROADCASTQ (R13)(CX*8), Z17
	VPBROADCASTQ (R14)(CX*8), Z18
	VPBROADCASTQ (R15)(CX*8), Z19

	// Byte 0 (cols 0..7)
	KMOVB  AX, K1
	KMOVB  DX, K2
	VPADDQ Z16, Z0, K1, Z0
	VPSUBQ Z16, Z0, K2, Z0
	VPADDQ Z17, Z4, K1, Z4
	VPSUBQ Z17, Z4, K2, Z4
	VPADDQ Z18, Z8, K1, Z8
	VPSUBQ Z18, Z8, K2, Z8
	VPADDQ Z19, Z12, K1, Z12
	VPSUBQ Z19, Z12, K2, Z12

	// Byte 1 (cols 8..15)
	SHRL   $8, AX
	SHRL   $8, DX
	KMOVB  AX, K1
	KMOVB  DX, K2
	VPADDQ Z16, Z1, K1, Z1
	VPSUBQ Z16, Z1, K2, Z1
	VPADDQ Z17, Z5, K1, Z5
	VPSUBQ Z17, Z5, K2, Z5
	VPADDQ Z18, Z9, K1, Z9
	VPSUBQ Z18, Z9, K2, Z9
	VPADDQ Z19, Z13, K1, Z13
	VPSUBQ Z19, Z13, K2, Z13

	// Byte 2 (cols 16..23)
	SHRL   $8, AX
	SHRL   $8, DX
	KMOVB  AX, K1
	KMOVB  DX, K2
	VPADDQ Z16, Z2, K1, Z2
	VPSUBQ Z16, Z2, K2, Z2
	VPADDQ Z17, Z6, K1, Z6
	VPSUBQ Z17, Z6, K2, Z6
	VPADDQ Z18, Z10, K1, Z10
	VPSUBQ Z18, Z10, K2, Z10
	VPADDQ Z19, Z14, K1, Z14
	VPSUBQ Z19, Z14, K2, Z14

	// Byte 3 (cols 24..31)
	SHRL   $8, AX
	SHRL   $8, DX
	KMOVB  AX, K1
	KMOVB  DX, K2
	VPADDQ Z16, Z3, K1, Z3
	VPSUBQ Z16, Z3, K2, Z3
	VPADDQ Z17, Z7, K1, Z7
	VPSUBQ Z17, Z7, K2, Z7
	VPADDQ Z18, Z11, K1, Z11
	VPSUBQ Z18, Z11, K2, Z11
	VPADDQ Z19, Z15, K1, Z15
	VPSUBQ Z19, Z15, K2, Z15

	ADDQ rowStride+48(FP), SI
	ADDQ rowStride+48(FP), DI
	INCQ CX
	CMPQ CX, nrows+88(FP)
	JL   blk_row_loop4

	MOVQ BX, CX
	SHLQ $6, CX
	VMOVDQU64 Z0, 0(R8)(CX*1)
	VMOVDQU64 Z1, 64(R8)(CX*1)
	VMOVDQU64 Z2, 128(R8)(CX*1)
	VMOVDQU64 Z3, 192(R8)(CX*1)

	VMOVDQU64 Z4, 0(R9)(CX*1)
	VMOVDQU64 Z5, 64(R9)(CX*1)
	VMOVDQU64 Z6, 128(R9)(CX*1)
	VMOVDQU64 Z7, 192(R9)(CX*1)

	VMOVDQU64 Z8, 0(R10)(CX*1)
	VMOVDQU64 Z9, 64(R10)(CX*1)
	VMOVDQU64 Z10, 128(R10)(CX*1)
	VMOVDQU64 Z11, 192(R10)(CX*1)

	VMOVDQU64 Z12, 0(R11)(CX*1)
	VMOVDQU64 Z13, 64(R11)(CX*1)
	VMOVDQU64 Z14, 128(R11)(CX*1)
	VMOVDQU64 Z15, 192(R11)(CX*1)

	ADDQ $4, BX
	JMP  blk_col_loop4

blk_col_tail_check:
	CMPQ BX, nbytes+96(FP)
	JGE  blk_vzero

blk_col_loop:
	MOVQ BX, CX
	SHLQ $6, CX               // byte offset = b * 64 (8 int64s)

	VMOVDQU64 (R8)(CX*1), Z0
	VMOVDQU64 (R9)(CX*1), Z1
	VMOVDQU64 (R10)(CX*1), Z2
	VMOVDQU64 (R11)(CX*1), Z3

	MOVQ pBitsBase+32(FP), SI
	ADDQ BX, SI
	MOVQ nBitsBase+40(FP), DI
	ADDQ BX, DI

	XORQ CX, CX               // row index r = 0

blk_row_loop:
	MOVBLZX (SI), AX          // p byte
	MOVBLZX (DI), DX          // n byte
	XORL    DX, AX            // AX = p ^ n
	ANDL    AX, DX            // DX = n & ^p -> -1 mask
	XORL    DX, AX            // AX = p & ^n -> +1 mask
	KMOVB   AX, K1
	KMOVB   DX, K2

	VPBROADCASTQ (R12)(CX*8), Z4
	VPADDQ       Z4, Z0, K1, Z0
	VPSUBQ       Z4, Z0, K2, Z0

	VPBROADCASTQ (R13)(CX*8), Z5
	VPADDQ       Z5, Z1, K1, Z1
	VPSUBQ       Z5, Z1, K2, Z1

	VPBROADCASTQ (R14)(CX*8), Z6
	VPADDQ       Z6, Z2, K1, Z2
	VPSUBQ       Z6, Z2, K2, Z2

	VPBROADCASTQ (R15)(CX*8), Z7
	VPADDQ       Z7, Z3, K1, Z3
	VPSUBQ       Z7, Z3, K2, Z3

	ADDQ rowStride+48(FP), SI
	ADDQ rowStride+48(FP), DI
	INCQ CX
	CMPQ CX, nrows+88(FP)
	JL   blk_row_loop

	MOVQ BX, CX
	SHLQ $6, CX
	VMOVDQU64 Z0, (R8)(CX*1)
	VMOVDQU64 Z1, (R9)(CX*1)
	VMOVDQU64 Z2, (R10)(CX*1)
	VMOVDQU64 Z3, (R11)(CX*1)

	INCQ BX
	CMPQ BX, nbytes+96(FP)
	JL   blk_col_loop

blk_vzero:
	VZEROUPPER
blk_done:
	RET

// func dotFromBitsAVX512(sFlat *int64, pBits, nBits *byte, nbytes int) int64
// Fused BrandomK1 + dot product: computes sum_j (p_j - n_j) * sFlat[j].
TEXT ·dotFromBitsAVX512(SB), NOSPLIT, $0-40
	MOVQ sFlat+0(FP), R8
	MOVQ pBits+8(FP), SI
	MOVQ nBits+16(FP), DI
	MOVQ nbytes+24(FP), R12
	TESTQ R12, R12
	JLE   dot_bits_zero

	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VPXORQ Z2, Z2, Z2
	VPXORQ Z3, Z3, Z3
	XORQ   BX, BX

	// 4-byte unrolled loop: breaks Z0 dependency chain across 4 independent
	// accumulators (Z0..Z3) and loads 4 mask bytes at a time via MOVL.
	MOVQ R12, R9
	ANDQ $-4, R9
	CMPQ BX, R9
	JGE  dot_bits_tail_check

dot_bits_loop4:
	MOVL (SI)(BX*1), AX
	MOVL (DI)(BX*1), DX
	MOVL DX, CX
	XORL AX, CX
	ANDL CX, AX // AX = pos = p &^ n (4 bytes)
	ANDL CX, DX // DX = neg = n &^ p (4 bytes)

	MOVQ BX, R10
	SHLQ $6, R10

	KMOVB     AX, K1
	KMOVB     DX, K2
	VMOVDQU64 0(R8)(R10*1), Z4
	VPADDQ    Z4, Z0, K1, Z0
	VPSUBQ    Z4, Z0, K2, Z0

	SHRL      $8, AX
	SHRL      $8, DX
	KMOVB     AX, K1
	KMOVB     DX, K2
	VMOVDQU64 64(R8)(R10*1), Z5
	VPADDQ    Z5, Z1, K1, Z1
	VPSUBQ    Z5, Z1, K2, Z1

	SHRL      $8, AX
	SHRL      $8, DX
	KMOVB     AX, K1
	KMOVB     DX, K2
	VMOVDQU64 128(R8)(R10*1), Z6
	VPADDQ    Z6, Z2, K1, Z2
	VPSUBQ    Z6, Z2, K2, Z2

	SHRL      $8, AX
	SHRL      $8, DX
	KMOVB     AX, K1
	KMOVB     DX, K2
	VMOVDQU64 192(R8)(R10*1), Z7
	VPADDQ    Z7, Z3, K1, Z3
	VPSUBQ    Z7, Z3, K2, Z3

	ADDQ $4, BX
	CMPQ BX, R9
	JL   dot_bits_loop4

dot_bits_tail_check:
	CMPQ BX, R12
	JGE  dot_bits_reduce

dot_bits_loop:
	MOVBLZX (SI)(BX*1), AX
	MOVBLZX (DI)(BX*1), DX
	MOVL    DX, CX
	XORL    AX, CX
	ANDL    CX, AX
	KMOVB   AX, K1
	ANDL    CX, DX
	KMOVB   DX, K2

	MOVQ      BX, CX
	SHLQ      $6, CX
	VMOVDQU64 (R8)(CX*1), Z4
	VPADDQ    Z4, Z0, K1, Z0
	VPSUBQ    Z4, Z0, K2, Z0

	INCQ BX
	CMPQ BX, R12
	JL   dot_bits_loop

dot_bits_reduce:
	VPADDQ Z1, Z0, Z0
	VPADDQ Z3, Z2, Z2
	VPADDQ Z2, Z0, Z0

	// Horizontal sum of 8 int64 lanes in Z0.
	VEXTRACTI64X4 $1, Z0, Y1
	VPADDQ        Y1, Y0, Y0
	VEXTRACTI128  $1, Y0, X1
	VPADDQ        X1, X0, X0
	VPSRLDQ       $8, X0, X1
	VPADDQ        X1, X0, X0
	MOVQ          X0, ret+32(FP)

	VZEROUPPER
	RET

dot_bits_zero:
	MOVQ $0, ret+32(FP)
	RET

// CRT_DOT_CHUNK(OFF, ZACC) accumulates a[OFF..OFF+63] * b[OFF..OFF+63] into ZACC.
// CRT_DOT_LAZY(OFF, ZLO, ZHI) accumulates 104-bit a[OFF..OFF+63]*b[OFF..OFF+63]
// into (ZLO, ZHI) without per-term Montgomery reduction.
#define CRT_DOT_LAZY(OFF, ZLO, ZHI) \
	VMOVDQU64   OFF(SI), Z16 \
	VMOVDQU64   OFF(DX), Z17 \
	VPMADD52LUQ Z16, Z17, ZLO \
	VPMADD52HUQ Z16, Z17, ZHI

// CRT_DOT_REDUCE(OFF, ZLO, ZHI) reduces (ZLO, ZHI) = sum_{k<252} a_k*b_k
// via one 52-bit Montgomery reduction and 6-step binary subtraction (< 64*p -> [0, p)),
// then adds into acc[OFF..OFF+63] mod p.
#define CRT_DOT_REDUCE(OFF, ZLO, ZHI) \
	VPSRLQ      $52, ZLO, Z24 \
	VPADDQ      Z24, ZHI, ZHI \
	VPXORQ      Z26, Z26, Z26 \
	VPMADD52LUQ ZLO, Z29, Z26 \
	VPANDQ      Z30, ZLO, Z24 \
	VPMADD52LUQ Z26, Z28, Z24 \
	VPSRLQ      $52, Z24, Z24 \
	VPADDQ      Z24, ZHI, ZHI \
	VPMADD52HUQ Z26, Z28, ZHI \
	VPSUBQ      Z22, ZHI, Z27 \
	VPMINUQ     Z27, ZHI, ZHI \
	VPSUBQ      Z21, ZHI, Z27 \
	VPMINUQ     Z27, ZHI, ZHI \
	VPSUBQ      Z20, ZHI, Z27 \
	VPMINUQ     Z27, ZHI, ZHI \
	VPSUBQ      Z19, ZHI, Z27 \
	VPMINUQ     Z27, ZHI, ZHI \
	VPSUBQ      Z18, ZHI, Z27 \
	VPMINUQ     Z27, ZHI, ZHI \
	VPSUBQ      Z28, ZHI, Z27 \
	VPMINUQ     Z27, ZHI, ZHI \
	VMOVDQU64   OFF(DI), Z24 \
	VPADDQ      ZHI, Z24, Z24 \
	VPSUBQ      Z28, Z24, Z27 \
	VPMINUQ     Z27, Z24, Z24 \
	VMOVDQU64   Z24, OFF(DI)

// func crtPolyDotIFMA(acc *[D]int64, aBase, bBase *int64, n int, p, pinvNeg52 uint64)
// Computes acc[j] = (acc[j] + sum_{k=0..n-1} montMul52(a[k][j], b[k][j])) mod p
// using lazy 104-bit IFMA accumulation (1 Montgomery reduction per <=252 terms).
// Consecutive polynomials in a and b are separated by stride 1536 bytes (sizeof(CRTPoly)).
TEXT ·crtPolyDotIFMA(SB), NOSPLIT, $0-48
	MOVQ acc+0(FP), DI
	MOVQ aBase+8(FP), SI
	MOVQ bBase+16(FP), DX
	MOVQ n+24(FP), CX

	TESTQ CX, CX
	JLE   dot_done

	VPBROADCASTQ p+32(FP), Z28
	VPBROADCASTQ pinvNeg52+40(FP), Z29
	MOVQ         $0x000fffffffffffff, AX
	VPBROADCASTQ AX, Z30

	// Precompute 2p, 4p, 8p, 16p, 32p for exact 6-step reduction (< 64p -> [0, p)).
	VPADDQ Z28, Z28, Z18
	VPADDQ Z18, Z18, Z19
	VPADDQ Z19, Z19, Z20
	VPADDQ Z20, Z20, Z21
	VPADDQ Z21, Z21, Z22

dot_chunk_loop:
	MOVQ CX, R8
	CMPQ R8, $252
	JLE  dot_chunk_ok
	MOVQ $252, R8
dot_chunk_ok:
	SUBQ R8, CX

	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VPXORQ Z2, Z2, Z2
	VPXORQ Z3, Z3, Z3
	VPXORQ Z4, Z4, Z4
	VPXORQ Z5, Z5, Z5
	VPXORQ Z6, Z6, Z6
	VPXORQ Z7, Z7, Z7
	VPXORQ Z8, Z8, Z8
	VPXORQ Z9, Z9, Z9
	VPXORQ Z10, Z10, Z10
	VPXORQ Z11, Z11, Z11
	VPXORQ Z12, Z12, Z12
	VPXORQ Z13, Z13, Z13
	VPXORQ Z14, Z14, Z14
	VPXORQ Z15, Z15, Z15

dot_loop:
	CRT_DOT_LAZY(0, Z0, Z8)
	CRT_DOT_LAZY(64, Z1, Z9)
	CRT_DOT_LAZY(128, Z2, Z10)
	CRT_DOT_LAZY(192, Z3, Z11)
	CRT_DOT_LAZY(256, Z4, Z12)
	CRT_DOT_LAZY(320, Z5, Z13)
	CRT_DOT_LAZY(384, Z6, Z14)
	CRT_DOT_LAZY(448, Z7, Z15)

	ADDQ $1536, SI
	ADDQ $1536, DX
	DECQ R8
	JNZ  dot_loop

	CRT_DOT_REDUCE(0, Z0, Z8)
	CRT_DOT_REDUCE(64, Z1, Z9)
	CRT_DOT_REDUCE(128, Z2, Z10)
	CRT_DOT_REDUCE(192, Z3, Z11)
	CRT_DOT_REDUCE(256, Z4, Z12)
	CRT_DOT_REDUCE(320, Z5, Z13)
	CRT_DOT_REDUCE(384, Z6, Z14)
	CRT_DOT_REDUCE(448, Z7, Z15)

	TESTQ CX, CX
	JNZ   dot_chunk_loop

	VZEROUPPER
dot_done:
	RET

// func crtPolyDot512IFMA(acc *[D]int64, aBase, bBase *int64, n int, p, pinvNeg52 uint64)
// Identical to crtPolyDotIFMA except aBase points to contiguous prime-major
// [D]int64 polynomials (stride 512 bytes) while bBase points to 3-prime
// CRTPoly elements (stride 1536 bytes).
TEXT ·crtPolyDot512IFMA(SB), NOSPLIT, $0-48
	MOVQ acc+0(FP), DI
	MOVQ aBase+8(FP), SI
	MOVQ bBase+16(FP), DX
	MOVQ n+24(FP), CX

	TESTQ CX, CX
	JLE   dot512_done

	VPBROADCASTQ p+32(FP), Z28
	VPBROADCASTQ pinvNeg52+40(FP), Z29
	MOVQ         $0x000fffffffffffff, AX
	VPBROADCASTQ AX, Z30

	// Precompute 2p, 4p, 8p, 16p, 32p for exact 6-step reduction (< 64p -> [0, p)).
	VPADDQ Z28, Z28, Z18
	VPADDQ Z18, Z18, Z19
	VPADDQ Z19, Z19, Z20
	VPADDQ Z20, Z20, Z21
	VPADDQ Z21, Z21, Z22

dot512_chunk_loop:
	MOVQ CX, R8
	CMPQ R8, $252
	JLE  dot512_chunk_ok
	MOVQ $252, R8
dot512_chunk_ok:
	SUBQ R8, CX

	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VPXORQ Z2, Z2, Z2
	VPXORQ Z3, Z3, Z3
	VPXORQ Z4, Z4, Z4
	VPXORQ Z5, Z5, Z5
	VPXORQ Z6, Z6, Z6
	VPXORQ Z7, Z7, Z7
	VPXORQ Z8, Z8, Z8
	VPXORQ Z9, Z9, Z9
	VPXORQ Z10, Z10, Z10
	VPXORQ Z11, Z11, Z11
	VPXORQ Z12, Z12, Z12
	VPXORQ Z13, Z13, Z13
	VPXORQ Z14, Z14, Z14
	VPXORQ Z15, Z15, Z15

dot512_loop:
	CRT_DOT_LAZY(0, Z0, Z8)
	CRT_DOT_LAZY(64, Z1, Z9)
	CRT_DOT_LAZY(128, Z2, Z10)
	CRT_DOT_LAZY(192, Z3, Z11)
	CRT_DOT_LAZY(256, Z4, Z12)
	CRT_DOT_LAZY(320, Z5, Z13)
	CRT_DOT_LAZY(384, Z6, Z14)
	CRT_DOT_LAZY(448, Z7, Z15)

	ADDQ $512, SI
	ADDQ $1536, DX
	DECQ R8
	JNZ  dot512_loop

	CRT_DOT_REDUCE(0, Z0, Z8)
	CRT_DOT_REDUCE(64, Z1, Z9)
	CRT_DOT_REDUCE(128, Z2, Z10)
	CRT_DOT_REDUCE(192, Z3, Z11)
	CRT_DOT_REDUCE(256, Z4, Z12)
	CRT_DOT_REDUCE(320, Z5, Z13)
	CRT_DOT_REDUCE(384, Z6, Z14)
	CRT_DOT_REDUCE(448, Z7, Z15)

	TESTQ CX, CX
	JNZ   dot512_chunk_loop

	VZEROUPPER
dot512_done:
	RET

// REDUCE_TO_P(Z) reduces 8 signed int64s in (-2p, 2p) into [0, p) using Z28=p, Z27=0.
// Clobbers Z24, K1, K2.
#define REDUCE_TO_P(Z) \
	VPCMPQ  $1, Z27, Z, K1 \
	VPADDQ  Z28, Z, K1, Z \
	VPCMPQ  $1, Z27, Z, K1 \
	VPADDQ  Z28, Z, K1, Z \
	VPSUBQ  Z28, Z, Z24 \
	VPMINUQ Z24, Z, Z \
	VPSUBQ  Z28, Z, Z24 \
	VPMINUQ Z24, Z, Z

// func nttForwardFromPolyIFMA(dst *[D]int64, src *Poly, tbl *nttFwdTable52)
// Reduces src[0..63] (each in (-2p, 2p)) mod p into [0, p), converts to 52-bit
// Montgomery domain, runs forward 64-pt negacyclic NTT, and stores to dst.
TEXT ·nttForwardFromPolyIFMA(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), DX
	MOVQ tbl+16(FP), SI

	VPBROADCASTQ 0(SI), Z28   // p
	VPBROADCASTQ 8(SI), Z29   // pinvNeg52
	VPBROADCASTQ 16(SI), Z30  // R2_52
	VPXORQ       Z27, Z27, Z27 // zero

	VMOVDQU64 0(DX), Z0
	VMOVDQU64 64(DX), Z1
	VMOVDQU64 128(DX), Z2
	VMOVDQU64 192(DX), Z3
	VMOVDQU64 256(DX), Z4
	VMOVDQU64 320(DX), Z5
	VMOVDQU64 384(DX), Z6
	VMOVDQU64 448(DX), Z7

	REDUCE_TO_P(Z0)
	REDUCE_TO_P(Z1)
	REDUCE_TO_P(Z2)
	REDUCE_TO_P(Z3)
	REDUCE_TO_P(Z4)
	REDUCE_TO_P(Z5)
	REDUCE_TO_P(Z6)
	REDUCE_TO_P(Z7)

	MONTMUL52(Z0, Z30, Z0)
	MONTMUL52(Z1, Z30, Z1)
	MONTMUL52(Z2, Z30, Z2)
	MONTMUL52(Z3, Z30, Z3)
	MONTMUL52(Z4, Z30, Z4)
	MONTMUL52(Z5, Z30, Z5)
	MONTMUL52(Z6, Z30, Z6)
	MONTMUL52(Z7, Z30, Z7)

	// Stage 1 (length = 32): S1 at offset 24
	VPBROADCASTQ 24(SI), Z30
	CT_BFLY(Z0, Z4, Z30)
	CT_BFLY(Z1, Z5, Z30)
	CT_BFLY(Z2, Z6, Z30)
	CT_BFLY(Z3, Z7, Z30)

	// Stage 2 (length = 16): S2[0..1] at offset 32, 40
	VPBROADCASTQ 32(SI), Z30
	CT_BFLY(Z0, Z2, Z30)
	CT_BFLY(Z1, Z3, Z30)
	VPBROADCASTQ 40(SI), Z30
	CT_BFLY(Z4, Z6, Z30)
	CT_BFLY(Z5, Z7, Z30)

	// Stage 3 (length = 8): S3[0..3] at offset 48, 56, 64, 72
	VPBROADCASTQ 48(SI), Z30
	CT_BFLY(Z0, Z1, Z30)
	VPBROADCASTQ 56(SI), Z30
	CT_BFLY(Z2, Z3, Z30)
	VPBROADCASTQ 64(SI), Z30
	CT_BFLY(Z4, Z5, Z30)
	VPBROADCASTQ 72(SI), Z30
	CT_BFLY(Z6, Z7, Z30)

	// 8x8 Transpose Z0..Z7
	TRANSPOSE8X8

	// Stage 4 (length = 4): S4 at offset 80
	VMOVDQU64 80(SI), Z30
	CT_BFLY(Z0, Z4, Z30)
	CT_BFLY(Z1, Z5, Z30)
	CT_BFLY(Z2, Z6, Z30)
	CT_BFLY(Z3, Z7, Z30)

	// Stage 5 (length = 2): S5a at offset 144, S5b at offset 208
	VMOVDQU64 144(SI), Z30
	CT_BFLY(Z0, Z2, Z30)
	CT_BFLY(Z1, Z3, Z30)
	VMOVDQU64 208(SI), Z30
	CT_BFLY(Z4, Z6, Z30)
	CT_BFLY(Z5, Z7, Z30)

	// Stage 6 (length = 1): S6a..S6d at offsets 272, 336, 400, 464
	VMOVDQU64 272(SI), Z30
	CT_BFLY(Z0, Z1, Z30)
	VMOVDQU64 336(SI), Z30
	CT_BFLY(Z2, Z3, Z30)
	VMOVDQU64 400(SI), Z30
	CT_BFLY(Z4, Z5, Z30)
	VMOVDQU64 464(SI), Z30
	CT_BFLY(Z6, Z7, Z30)

	VMOVDQU64 Z0, 0(DI)
	VMOVDQU64 Z1, 64(DI)
	VMOVDQU64 Z2, 128(DI)
	VMOVDQU64 Z3, 192(DI)
	VMOVDQU64 Z4, 256(DI)
	VMOVDQU64 Z5, 320(DI)
	VMOVDQU64 Z6, 384(DI)
	VMOVDQU64 Z7, 448(DI)

	VZEROUPPER
	RET

// func polyToCRTNIFMA(dst *CRTPoly, src *Poly, tbls *[3]nttFwdTable52, nPrimes int, bound uint64) bool
// Fused 2- or 3-prime forward NTT with AVX-512 |src[j]| < bound check,
// eliminating scalar range-check loops and per-prime Go->asm/VZEROUPPER overhead.
// Returns false if any coefficient has |src[j]| >= bound so caller falls back.
TEXT ·polyToCRTNIFMA(SB), NOSPLIT, $0-41
	MOVQ         dst+0(FP), DI
	MOVQ         src+8(FP), DX
	MOVQ         tbls+16(FP), SI
	MOVQ         nPrimes+24(FP), CX
	VPBROADCASTQ bound+32(FP), Z26

	VMOVDQU64 0(DX), Z0
	VMOVDQU64 64(DX), Z1
	VMOVDQU64 128(DX), Z2
	VMOVDQU64 192(DX), Z3
	VMOVDQU64 256(DX), Z4
	VMOVDQU64 320(DX), Z5
	VMOVDQU64 384(DX), Z6
	VMOVDQU64 448(DX), Z7

	// Verify |src[j]| < bound for all 64 coefficients using AVX-512 VPABSQ + VPCMPUQ (>=).
	VPABSQ  Z0, Z24
	VPCMPUQ $5, Z26, Z24, K1
	VPABSQ  Z1, Z24
	VPCMPUQ $5, Z26, Z24, K2
	KORB    K2, K1, K1
	VPABSQ  Z2, Z24
	VPCMPUQ $5, Z26, Z24, K2
	KORB    K2, K1, K1
	VPABSQ  Z3, Z24
	VPCMPUQ $5, Z26, Z24, K2
	KORB    K2, K1, K1
	VPABSQ  Z4, Z24
	VPCMPUQ $5, Z26, Z24, K2
	KORB    K2, K1, K1
	VPABSQ  Z5, Z24
	VPCMPUQ $5, Z26, Z24, K2
	KORB    K2, K1, K1
	VPABSQ  Z6, Z24
	VPCMPUQ $5, Z26, Z24, K2
	KORB    K2, K1, K1
	VPABSQ  Z7, Z24
	VPCMPUQ $5, Z26, Z24, K2
	KORB    K2, K1, K1

	KTESTB K1, K1
	JNZ    poly_to_crt_fallback

	VPXORQ Z27, Z27, Z27 // zero

poly_to_crt_prime_loop:
	VPBROADCASTQ 0(SI), Z28  // p
	VPBROADCASTQ 8(SI), Z29  // pinvNeg52
	VPBROADCASTQ 16(SI), Z30 // R2_52

	REDUCE_TO_P(Z0)
	REDUCE_TO_P(Z1)
	REDUCE_TO_P(Z2)
	REDUCE_TO_P(Z3)
	REDUCE_TO_P(Z4)
	REDUCE_TO_P(Z5)
	REDUCE_TO_P(Z6)
	REDUCE_TO_P(Z7)

	MONTMUL52(Z0, Z30, Z0)
	MONTMUL52(Z1, Z30, Z1)
	MONTMUL52(Z2, Z30, Z2)
	MONTMUL52(Z3, Z30, Z3)
	MONTMUL52(Z4, Z30, Z4)
	MONTMUL52(Z5, Z30, Z5)
	MONTMUL52(Z6, Z30, Z6)
	MONTMUL52(Z7, Z30, Z7)

	// Stage 1 (length = 32): S1 at offset 24
	VPBROADCASTQ 24(SI), Z30
	CT_BFLY(Z0, Z4, Z30)
	CT_BFLY(Z1, Z5, Z30)
	CT_BFLY(Z2, Z6, Z30)
	CT_BFLY(Z3, Z7, Z30)

	// Stage 2 (length = 16): S2[0..1] at offset 32, 40
	VPBROADCASTQ 32(SI), Z30
	CT_BFLY(Z0, Z2, Z30)
	CT_BFLY(Z1, Z3, Z30)
	VPBROADCASTQ 40(SI), Z30
	CT_BFLY(Z4, Z6, Z30)
	CT_BFLY(Z5, Z7, Z30)

	// Stage 3 (length = 8): S3[0..3] at offset 48, 56, 64, 72
	VPBROADCASTQ 48(SI), Z30
	CT_BFLY(Z0, Z1, Z30)
	VPBROADCASTQ 56(SI), Z30
	CT_BFLY(Z2, Z3, Z30)
	VPBROADCASTQ 64(SI), Z30
	CT_BFLY(Z4, Z5, Z30)
	VPBROADCASTQ 72(SI), Z30
	CT_BFLY(Z6, Z7, Z30)

	// 8x8 Transpose Z0..Z7
	TRANSPOSE8X8

	// Stage 4 (length = 4): S4 at offset 80
	VMOVDQU64 80(SI), Z30
	CT_BFLY(Z0, Z4, Z30)
	CT_BFLY(Z1, Z5, Z30)
	CT_BFLY(Z2, Z6, Z30)
	CT_BFLY(Z3, Z7, Z30)

	// Stage 5 (length = 2): S5a at offset 144, S5b at offset 208
	VMOVDQU64 144(SI), Z30
	CT_BFLY(Z0, Z2, Z30)
	CT_BFLY(Z1, Z3, Z30)
	VMOVDQU64 208(SI), Z30
	CT_BFLY(Z4, Z6, Z30)
	CT_BFLY(Z5, Z7, Z30)

	// Stage 6 (length = 1): S6a..S6d at offsets 272, 336, 400, 464
	VMOVDQU64 272(SI), Z30
	CT_BFLY(Z0, Z1, Z30)
	VMOVDQU64 336(SI), Z30
	CT_BFLY(Z2, Z3, Z30)
	VMOVDQU64 400(SI), Z30
	CT_BFLY(Z4, Z5, Z30)
	VMOVDQU64 464(SI), Z30
	CT_BFLY(Z6, Z7, Z30)

	VMOVDQU64 Z0, 0(DI)
	VMOVDQU64 Z1, 64(DI)
	VMOVDQU64 Z2, 128(DI)
	VMOVDQU64 Z3, 192(DI)
	VMOVDQU64 Z4, 256(DI)
	VMOVDQU64 Z5, 320(DI)
	VMOVDQU64 Z6, 384(DI)
	VMOVDQU64 Z7, 448(DI)

	DECQ CX
	JZ   poly_to_crt_ok

	ADDQ $512, DI
	ADDQ $528, SI // sizeof(nttFwdTable52) = 66 * 8 = 528 bytes

	VMOVDQU64 0(DX), Z0
	VMOVDQU64 64(DX), Z1
	VMOVDQU64 128(DX), Z2
	VMOVDQU64 192(DX), Z3
	VMOVDQU64 256(DX), Z4
	VMOVDQU64 320(DX), Z5
	VMOVDQU64 384(DX), Z6
	VMOVDQU64 448(DX), Z7
	JMP       poly_to_crt_prime_loop

poly_to_crt_ok:
	MOVB $1, ret+40(FP)
	VZEROUPPER
	RET

poly_to_crt_fallback:
	MOVB $0, ret+40(FP)
	VZEROUPPER
	RET

// func polyAddQAVX512(dst, a, b *Poly, q, qHalf int64)
// Computes dst[i] = redC(a[i] + b[i], q) for |a[i]|, |b[i]| <= qHalf (branchless AVX-512).
TEXT ·polyAddQAVX512(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	VPBROADCASTQ q+24(FP), Z28
	VPBROADCASTQ qHalf+32(FP), Z29
	VPXORQ       Z30, Z30, Z30
	VPSUBQ       Z29, Z30, Z30  // -qHalf

	XORQ CX, CX
addq_loop:
	VMOVDQU64 (SI)(CX*1), Z0
	VMOVDQU64 (DX)(CX*1), Z1
	VPADDQ    Z1, Z0, Z0
	// If Z0 > qHalf (i.e. qHalf < Z0): Z0 -= q
	VPCMPQ    $1, Z0, Z29, K1
	VPSUBQ    Z28, Z0, K1, Z0
	// If Z0 < -qHalf: Z0 += q
	VPCMPQ    $1, Z30, Z0, K2
	VPADDQ    Z28, Z0, K2, Z0
	VMOVDQU64 Z0, (DI)(CX*1)
	ADDQ      $64, CX
	CMPQ      CX, $512
	JL        addq_loop

	VZEROUPPER
	RET

// func polySubQAVX512(dst, a, b *Poly, q, qHalf int64)
// Computes dst[i] = redC(a[i] - b[i], q) for |a[i]|, |b[i]| <= qHalf (branchless AVX-512).
TEXT ·polySubQAVX512(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ a+8(FP), SI
	MOVQ b+16(FP), DX
	VPBROADCASTQ q+24(FP), Z28
	VPBROADCASTQ qHalf+32(FP), Z29
	VPXORQ       Z30, Z30, Z30
	VPSUBQ       Z29, Z30, Z30  // -qHalf

	XORQ CX, CX
subq_loop:
	VMOVDQU64 (SI)(CX*1), Z0
	VMOVDQU64 (DX)(CX*1), Z1
	VPSUBQ    Z1, Z0, Z0
	VPCMPQ    $1, Z0, Z29, K1
	VPSUBQ    Z28, Z0, K1, Z0
	VPCMPQ    $1, Z30, Z0, K2
	VPADDQ    Z28, Z0, K2, Z0
	VMOVDQU64 Z0, (DI)(CX*1)
	ADDQ      $64, CX
	CMPQ      CX, $512
	JL        subq_loop

	VZEROUPPER
	RET

// func polyDiv2QAVX512(dst, src *Poly, q int64)
// Computes dst[i] = src[i] * 2^-1 mod q in [-(q-1)/2, (q-1)/2] for |src[i]| < q.
TEXT ·polyDiv2QAVX512(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	VPBROADCASTQ q+16(FP), Z28
	VPXORQ       Z29, Z29, Z29  // zero
	MOVQ         $1, AX
	VPBROADCASTQ AX, Z30        // 1

	XORQ CX, CX
div2q_loop:
	VMOVDQU64 (SI)(CX*1), Z0
	// K1 = (Z0 & 1) != 0 (odd)
	VPTESTMQ  Z30, Z0, K1
	// K2 = (0 < Z0) && odd -> subtract q
	VPCMPQ    $1, Z0, Z29, K1, K2
	// K3 = (Z0 <= 0) && odd -> add q (note 0 is even so Z0 < 0 when odd)
	VPCMPQ    $2, Z29, Z0, K1, K3
	VPSUBQ    Z28, Z0, K2, Z0
	VPADDQ    Z28, Z0, K3, Z0
	VPSRAQ    $1, Z0, Z0
	VMOVDQU64 Z0, (DI)(CX*1)
	ADDQ      $64, CX
	CMPQ      CX, $512
	JL        div2q_loop

	VZEROUPPER
	RET

// crtP2CombineArgs layout (all 8-byte aligned):
//   0:  Q           uint64
//   8:  QInvNeg52   uint64
//   16: QHalf       int64
//   24: PModQ       int64
//   32: P0, P1, P2  [3]int64
//   56: P0H, P1H, P2H [3]int64
//   80: PpMont52    [3]uint64
//  104: InvPF64     [3]float64
//
// func crtCombineP2IFMA(dst *Poly, r0, r1, r2 *[D]uint64, args *crtP2CombineArgs)
TEXT ·crtCombineP2IFMA(SB), NOSPLIT, $0-40
	MOVQ dst+0(FP), DI
	MOVQ r0+8(FP), R8
	MOVQ r1+16(FP), R9
	MOVQ r2+24(FP), R10
	MOVQ args+32(FP), SI

	VPBROADCASTQ 0(SI), Z28    // Q
	VPBROADCASTQ 8(SI), Z29    // QInvNeg52
	VPBROADCASTQ 16(SI), Z22   // QHalf
	VPXORQ       Z21, Z21, Z21 // zero
	VPSUBQ       Z22, Z21, Z20 // -QHalf
	VPBROADCASTQ 24(SI), Z19   // PModQ

	VPBROADCASTQ 32(SI), Z10   // P0
	VPBROADCASTQ 40(SI), Z11   // P1
	VPBROADCASTQ 48(SI), Z12   // P2
	VPBROADCASTQ 56(SI), Z13   // P0Half
	VPBROADCASTQ 64(SI), Z14   // P1Half
	VPBROADCASTQ 72(SI), Z15   // P2Half

	VPBROADCASTQ 80(SI), Z16   // PpMont52[0]
	VPBROADCASTQ 88(SI), Z17   // PpMont52[1]
	VPBROADCASTQ 96(SI), Z18   // PpMont52[2]

	XORQ CX, CX

crt_comb_loop:
	// Center r0, r1, r2 mod p0, p1, p2 into x0 (Z0), x1 (Z1), x2 (Z2).
	VMOVDQU64 (R8)(CX*1), Z0
	VPCMPQ    $1, Z0, Z13, K1
	VPSUBQ    Z10, Z0, K1, Z0

	VMOVDQU64 (R9)(CX*1), Z1
	VPCMPQ    $1, Z1, Z14, K1
	VPSUBQ    Z11, Z1, K1, Z1

	VMOVDQU64 (R10)(CX*1), Z2
	VPCMPQ    $1, Z2, Z15, K1
	VPSUBQ    Z12, Z2, K1, Z2

	// Compute float64 z = x0*invP0 + x1*invP1 + x2*invP2 -> roundZ in Z6.
	VCVTQQ2PD    Z0, Z3
	VBROADCASTSD 104(SI), Z4
	VMULPD       Z4, Z3, Z3
	VCVTQQ2PD    Z1, Z5
	VBROADCASTSD 112(SI), Z4
	VFMADD231PD  Z4, Z5, Z3
	VCVTQQ2PD    Z2, Z5
	VBROADCASTSD 120(SI), Z4
	VFMADD231PD  Z4, Z5, Z3
	VCVTPD2QQ    Z3, Z6       // roundZ (exact: z is within 2^-15 of integer)

	// Map x0, x1, x2 from (-Q/2, Q/2) to [0, Q): if x < 0, u = x + Q.
	VPCMPQ $1, Z21, Z0, K1
	VPADDQ Z28, Z0, K1, Z0
	VPCMPQ $1, Z21, Z1, K1
	VPADDQ Z28, Z1, K1, Z1
	VPCMPQ $1, Z21, Z2, K1
	VPADDQ Z28, Z2, K1, Z2

	// sumModQ = (montMul52(u0, pp0) + montMul52(u1, pp1) + montMul52(u2, pp2)) mod Q.
	MONTMUL52(Z0, Z16, Z3)
	MONTMUL52(Z1, Z17, Z4)
	VPADDQ  Z4, Z3, Z3
	VPSUBQ  Z28, Z3, Z5
	VPMINUQ Z5, Z3, Z3
	MONTMUL52(Z2, Z18, Z4)
	VPADDQ  Z4, Z3, Z3
	VPSUBQ  Z28, Z3, Z5
	VPMINUQ Z5, Z3, Z3

	// val = sumModQ - roundZ * PModQ, then center into [-QHalf, QHalf].
	VPMULLQ Z19, Z6, Z6
	VPSUBQ  Z6, Z3, Z3

	// Center val (|val| < 2*Q): at most 2 adjustments in either direction.
	VPCMPQ $1, Z3, Z22, K1
	VPSUBQ Z28, Z3, K1, Z3
	VPCMPQ $1, Z3, Z22, K1
	VPSUBQ Z28, Z3, K1, Z3
	VPCMPQ $1, Z20, Z3, K1
	VPADDQ Z28, Z3, K1, Z3
	VPCMPQ $1, Z20, Z3, K1
	VPADDQ Z28, Z3, K1, Z3

	VMOVDQU64 Z3, (DI)(CX*1)

	ADDQ $64, CX
	CMPQ CX, $512
	JL   crt_comb_loop

	VZEROUPPER
	RET




// func cdfScan155AVX512(hi, lo uint64, tblHi, tblLo *[24]uint64) int
// Constant-time full-table scan of the 20 non-zero 128-bit cdf155 thresholds
// (padded to 24 with zeros) using 3 AVX-512 8-wide unsigned 64-bit comparisons.
TEXT ·cdfScan155AVX512(SB), NOSPLIT, $0-40
	VPBROADCASTQ hi+0(FP), Z0
	VPBROADCASTQ lo+8(FP), Z1
	MOVQ         tblHi+16(FP), SI
	MOVQ         tblLo+24(FP), DI

	// Chunk 0 (entries 0..7): K1 = (hi < tblHi) | ((hi == tblHi) & (lo < tblLo))
	VPCMPUQ $1, 0(SI), Z0, K1
	VPCMPUQ $0, 0(SI), Z0, K2
	VPCMPUQ $1, 0(DI), Z1, K2, K3
	KORB    K1, K3, K1
	KMOVB   K1, CX
	POPCNTL CX, CX

	// Chunk 1 (entries 8..15)
	VPCMPUQ $1, 64(SI), Z0, K1
	VPCMPUQ $0, 64(SI), Z0, K2
	VPCMPUQ $1, 64(DI), Z1, K2, K3
	KORB    K1, K3, K1
	KMOVB   K1, AX
	POPCNTL AX, AX
	ADDQ    AX, CX

	// Chunk 2 (entries 16..23, padded with zeros at 20..23)
	VPCMPUQ $1, 128(SI), Z0, K1
	VPCMPUQ $0, 128(SI), Z0, K2
	VPCMPUQ $1, 128(DI), Z1, K2, K3
	KORB    K1, K3, K1
	KMOVB   K1, AX
	POPCNTL AX, AX
	ADDQ    AX, CX

	// Zero secret RNG registers before returning.
	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VZEROUPPER

	MOVQ CX, ret+32(FP)
	RET
