// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// GFNI + AVX-512F/BW/VL subfield GF(2^8) univariate skip kernel.
// Evaluates 64 AND constraints per iteration in B8 = GF(2)[x]/(x^8+x^4+x^3+x+1):
//   a_u[k] = XOR_{j=0..7} affine(mat[j], aB[j][k])
//   b_u[k] = XOR_{j=0..7} affine(mat[j], bB[j][k])
//   c_u[k] = XOR_{j=0..7} affine(mat[j], cB[j][k])
//   q_u[k] = (a_u[k] *_B8 b_u[k]) ^ c_u[k]
// and accumulates bit-sliced 128-bit sums:
//   acc[b] = XOR_{k : bit_b(q_u[k]) == 1} (eqLo[k], eqHi[k])
//
// Stack frame: 64 bytes (0(SP)..56(SP)) holds the 8x64-bit bit-masks for b=0..7,
// wiped to zero before returning.

#define EVAL_64_BYTES(PTRREG, DST) \
	MOVQ           0(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z4, Z12, DST; \
	MOVQ           8(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z5, Z12, Z13; \
	VPXORQ         Z13, DST, DST; \
	MOVQ           16(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z6, Z12, Z13; \
	VPXORQ         Z13, DST, DST; \
	MOVQ           24(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z7, Z12, Z13; \
	VPXORQ         Z13, DST, DST; \
	MOVQ           32(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z8, Z12, Z13; \
	VPXORQ         Z13, DST, DST; \
	MOVQ           40(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z9, Z12, Z13; \
	VPXORQ         Z13, DST, DST; \
	MOVQ           48(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z10, Z12, Z13; \
	VPXORQ         Z13, DST, DST; \
	MOVQ           56(PTRREG), AX; \
	VMOVDQU64      (AX)(BX*1), Z12; \
	VGF2P8AFFINEQB $0, Z11, Z12, Z13; \
	VPXORQ         Z13, DST, DST

#define ACC_SUBCHUNK(S, OFF) \
	VMOVDQU64 OFF(DI), Z14; \
	VMOVDQU64 OFF(SI), Z15; \
	MOVBLZX   (0+S)(SP), AX;  KMOVW AX, K1; VPXORQ Z14, Z16, K1, Z16; VPXORQ Z15, Z24, K1, Z24; \
	MOVBLZX   (8+S)(SP), AX;  KMOVW AX, K1; VPXORQ Z14, Z17, K1, Z17; VPXORQ Z15, Z25, K1, Z25; \
	MOVBLZX   (16+S)(SP), AX; KMOVW AX, K1; VPXORQ Z14, Z18, K1, Z18; VPXORQ Z15, Z26, K1, Z26; \
	MOVBLZX   (24+S)(SP), AX; KMOVW AX, K1; VPXORQ Z14, Z19, K1, Z19; VPXORQ Z15, Z27, K1, Z27; \
	MOVBLZX   (32+S)(SP), AX; KMOVW AX, K1; VPXORQ Z14, Z20, K1, Z20; VPXORQ Z15, Z28, K1, Z28; \
	MOVBLZX   (40+S)(SP), AX; KMOVW AX, K1; VPXORQ Z14, Z21, K1, Z21; VPXORQ Z15, Z29, K1, Z29; \
	MOVBLZX   (48+S)(SP), AX; KMOVW AX, K1; VPXORQ Z14, Z22, K1, Z22; VPXORQ Z15, Z30, K1, Z30; \
	MOVBLZX   (56+S)(SP), AX; KMOVW AX, K1; VPXORQ Z14, Z23, K1, Z23; VPXORQ Z15, Z31, K1, Z31

#define REDUCE_AND_STORE(ZLO, YLO, ZHI, YHI, OUTOFF) \
	VEXTRACTI64X4 $1, ZLO, Y0; \
	VPXORQ        Y0, YLO, Y0; \
	VEXTRACTI32X4 $1, Y0, X1; \
	VPXORQ        X1, X0, X0; \
	VPUNPCKHQDQ   X0, X0, X1; \
	VPXORQ        X1, X0, X0; \
	VMOVQ         X0, OUTOFF(R10); \
	VEXTRACTI64X4 $1, ZHI, Y0; \
	VPXORQ        Y0, YHI, Y0; \
	VEXTRACTI32X4 $1, Y0, X1; \
	VPXORQ        X1, X0, X0; \
	VPUNPCKHQDQ   X0, X0, X1; \
	VPXORQ        X1, X0, X0; \
	VMOVQ         X0, (OUTOFF+8)(R10)

// func univariateSkipGFNIAsm(acc *[8]field.B128, eqLo *uint64, eqHi *uint64,
//     aPtrs *[8]*byte, bPtrs *[8]*byte, cPtrs *[8]*byte, mat *[8]uint64, nChunks int)
TEXT ·univariateSkipGFNIAsm(SB), NOSPLIT, $64-64
	MOVQ acc+0(FP), R10
	MOVQ eqLo+8(FP), DI
	MOVQ eqHi+16(FP), SI
	MOVQ aPtrs+24(FP), DX
	MOVQ bPtrs+32(FP), R8
	MOVQ cPtrs+40(FP), R9
	MOVQ mat+48(FP), R11
	MOVQ nChunks+56(FP), CX

	// Zero all 16 accumulator ZMMs (Z16..Z23 = Lo, Z24..Z31 = Hi).
	VPXORQ Z16, Z16, Z16
	VPXORQ Z17, Z17, Z17
	VPXORQ Z18, Z18, Z18
	VPXORQ Z19, Z19, Z19
	VPXORQ Z20, Z20, Z20
	VPXORQ Z21, Z21, Z21
	VPXORQ Z22, Z22, Z22
	VPXORQ Z23, Z23, Z23
	VPXORQ Z24, Z24, Z24
	VPXORQ Z25, Z25, Z25
	VPXORQ Z26, Z26, Z26
	VPXORQ Z27, Z27, Z27
	VPXORQ Z28, Z28, Z28
	VPXORQ Z29, Z29, Z29
	VPXORQ Z30, Z30, Z30
	VPXORQ Z31, Z31, Z31

	// Pre-broadcast the 8 affine 8x8 GF(2) matrices into Z4..Z11.
	VPBROADCASTQ 0(R11), Z4
	VPBROADCASTQ 8(R11), Z5
	VPBROADCASTQ 16(R11), Z6
	VPBROADCASTQ 24(R11), Z7
	VPBROADCASTQ 32(R11), Z8
	VPBROADCASTQ 40(R11), Z9
	VPBROADCASTQ 48(R11), Z10
	VPBROADCASTQ 56(R11), Z11

	XORQ BX, BX
	TESTQ CX, CX
	JLE  done

loop:
	EVAL_64_BYTES(DX, Z0)
	EVAL_64_BYTES(R8, Z1)
	EVAL_64_BYTES(R9, Z2)

	// q_u[0..63] = a_u * b_u ^ c_u in GF(2^8).
	VGF2P8MULB Z1, Z0, Z0
	VPXORQ     Z2, Z0, Z0

	// Extract 8x64-bit masks for bits 7..0 of q_u into 56(SP)..0(SP).
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 56(SP); VPADDB Z0, Z0, Z0
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 48(SP); VPADDB Z0, Z0, Z0
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 40(SP); VPADDB Z0, Z0, Z0
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 32(SP); VPADDB Z0, Z0, Z0
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 24(SP); VPADDB Z0, Z0, Z0
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 16(SP); VPADDB Z0, Z0, Z0
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 8(SP);  VPADDB Z0, Z0, Z0
	VPMOVB2M Z0, K1; KMOVQ K1, AX; MOVQ AX, 0(SP)

	// Accumulate 8 sub-chunks of 8 constraints (64 bytes each of eqLo/eqHi).
	ACC_SUBCHUNK(0, 0)
	ACC_SUBCHUNK(1, 64)
	ACC_SUBCHUNK(2, 128)
	ACC_SUBCHUNK(3, 192)
	ACC_SUBCHUNK(4, 256)
	ACC_SUBCHUNK(5, 320)
	ACC_SUBCHUNK(6, 384)
	ACC_SUBCHUNK(7, 448)

	ADDQ $512, DI
	ADDQ $512, SI
	ADDQ $64, BX
	DECQ CX
	JNZ  loop

done:
	// Wipe stack bit-masks (derived from secret witness).
	VPXORQ    Z0, Z0, Z0
	VMOVDQU64 Z0, 0(SP)

	// Horizontally XOR-reduce Z16..Z23 (Lo) and Z24..Z31 (Hi) into acc[0..7].
	REDUCE_AND_STORE(Z16, Y16, Z24, Y24, 0)
	REDUCE_AND_STORE(Z17, Y17, Z25, Y25, 16)
	REDUCE_AND_STORE(Z18, Y18, Z26, Y26, 32)
	REDUCE_AND_STORE(Z19, Y19, Z27, Y27, 48)
	REDUCE_AND_STORE(Z20, Y20, Z28, Y28, 64)
	REDUCE_AND_STORE(Z21, Y21, Z29, Y29, 80)
	REDUCE_AND_STORE(Z22, Y22, Z30, Y30, 96)
	REDUCE_AND_STORE(Z23, Y23, Z31, Y31, 112)

	VZEROUPPER
	RET
