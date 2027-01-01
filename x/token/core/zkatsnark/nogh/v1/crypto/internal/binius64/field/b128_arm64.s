// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build arm64 && !purego

#include "textflag.h"

// All kernels use ABI0, NOSPLIT,$0, and NEVER touch reserved R18 (darwin/arm64), R28 (g), R29, R30.
// GF(2^128) modulus: X^128 + X^7 + X^2 + X + 1 (POLY = 0x87), LSB-first polynomial basis.
//
// Macro MUL_B128(A, B, OUT, TMP1, TMP2, TMP3, TMP4, POLY, ZERO):
//   Computes OUT = A * B mod (X^128 + 0x87).
//   Requires POLY = {0x87, 0x87}, ZERO = {0, 0}. Clobbers TMP1..TMP4, OUT.
#define MUL_B128(A, B, OUT, T1, T2, T3, T4, POLY, ZERO) \
	VPMULL	A.D1, B.D1, OUT.Q1 \
	VPMULL2	A.D2, B.D2, T1.Q1 \
	VEXT	$8, A.B16, A.B16, T2.B16 \
	VPMULL	T2.D1, B.D1, T3.Q1 \
	VPMULL2	T2.D2, B.D2, T4.Q1 \
	VEOR	T3.B16, T4.B16, T3.B16 \
	VEXT	$8, T3.B16, ZERO.B16, T2.B16 \
	VEOR	T2.B16, OUT.B16, OUT.B16 \
	VEXT	$8, ZERO.B16, T3.B16, T4.B16 \
	VEOR	T4.B16, T1.B16, T1.B16 \
	VPMULL2	T1.D2, POLY.D2, T2.Q1 \
	VEXT	$8, T2.B16, ZERO.B16, T3.B16 \
	VEOR	T3.B16, OUT.B16, OUT.B16 \
	VEXT	$8, ZERO.B16, T2.B16, T4.B16 \
	VEOR	T4.B16, T1.B16, T1.B16 \
	VPMULL	T1.D1, POLY.D1, T2.Q1 \
	VEOR	T2.B16, OUT.B16, OUT.B16

// func mulB128Asm(a, b B128) B128
TEXT ·mulB128Asm(SB), NOSPLIT, $0-48
	MOVD	$0x87, R0
	VDUP	R0, V31.D2
	VEOR	V30.B16, V30.B16, V30.B16

	MOVD	a_Lo+0(FP), R1
	MOVD	a_Hi+8(FP), R2
	VMOV	R1, V0.D[0]
	VMOV	R2, V0.D[1]
	MOVD	b_Lo+16(FP), R1
	MOVD	b_Hi+24(FP), R2
	VMOV	R1, V1.D[0]
	VMOV	R2, V1.D[1]

	MUL_B128(V0, V1, V2, V3, V4, V5, V6, V31, V30)

	VMOV	V2.D[0], R1
	VMOV	V2.D[1], R2
	MOVD	R1, ret_Lo+32(FP)
	MOVD	R2, ret_Hi+40(FP)
	RET

// func squareB128Asm(a B128) B128
TEXT ·squareB128Asm(SB), NOSPLIT, $0-32
	MOVD	$0x87, R0
	VDUP	R0, V31.D2
	VEOR	V30.B16, V30.B16, V30.B16

	MOVD	a_Lo+0(FP), R1
	MOVD	a_Hi+8(FP), R2
	VMOV	R1, V0.D[0]
	VMOV	R2, V0.D[1]

	VPMULL	V0.D1, V0.D1, V2.Q1
	VPMULL2	V0.D2, V0.D2, V3.Q1
	VPMULL2	V3.D2, V31.D2, V4.Q1
	VEXT	$8, V4.B16, V30.B16, V5.B16
	VEOR	V5.B16, V2.B16, V2.B16
	VEXT	$8, V30.B16, V4.B16, V6.B16
	VEOR	V6.B16, V3.B16, V3.B16
	VPMULL	V3.D1, V31.D1, V4.Q1
	VEOR	V4.B16, V2.B16, V2.B16

	VMOV	V2.D[0], R1
	VMOV	V2.D[1], R2
	MOVD	R1, ret_Lo+16(FP)
	MOVD	R2, ret_Hi+24(FP)
	RET

// func nttButterflySliceAsm(u, v []B128, twiddle B128)
TEXT ·nttButterflySliceAsm(SB), NOSPLIT, $0-64
	MOVD	u_base+0(FP), R0
	MOVD	u_len+8(FP), R1
	MOVD	v_base+24(FP), R2
	CBZ	R1, done

	MOVD	$0x87, R3
	VDUP	R3, V31.D2
	VEOR	V30.B16, V30.B16, V30.B16
	MOVD	twiddle_Lo+48(FP), R4
	MOVD	twiddle_Hi+56(FP), R5
	VMOV	R4, V1.D[0]
	VMOV	R5, V1.D[1]

loop:
	VLD1	(R0), [V7.B16]
	VLD1	(R2), [V0.B16]
	MUL_B128(V0, V1, V2, V3, V4, V5, V6, V31, V30)
	VEOR	V2.B16, V7.B16, V7.B16
	VEOR	V7.B16, V0.B16, V0.B16
	VST1.P	[V7.B16], 16(R0)
	VST1.P	[V0.B16], 16(R2)
	SUBS	$1, R1
	BNE	loop
done:
	RET

// func nttInvButterflySliceAsm(u, v []B128, twiddle B128)
TEXT ·nttInvButterflySliceAsm(SB), NOSPLIT, $0-64
	MOVD	u_base+0(FP), R0
	MOVD	u_len+8(FP), R1
	MOVD	v_base+24(FP), R2
	CBZ	R1, done

	MOVD	$0x87, R3
	VDUP	R3, V31.D2
	VEOR	V30.B16, V30.B16, V30.B16
	MOVD	twiddle_Lo+48(FP), R4
	MOVD	twiddle_Hi+56(FP), R5
	VMOV	R4, V1.D[0]
	VMOV	R5, V1.D[1]

loop:
	VLD1	(R0), [V7.B16]
	VLD1	(R2), [V0.B16]
	VEOR	V7.B16, V0.B16, V0.B16
	MUL_B128(V0, V1, V2, V3, V4, V5, V6, V31, V30)
	VEOR	V2.B16, V7.B16, V7.B16
	VST1.P	[V7.B16], 16(R0)
	VST1.P	[V0.B16], 16(R2)
	SUBS	$1, R1
	BNE	loop
done:
	RET

// func nttXorSliceAsm(u, v []B128)
TEXT ·nttXorSliceAsm(SB), NOSPLIT, $0-48
	MOVD	u_base+0(FP), R0
	MOVD	u_len+8(FP), R1
	MOVD	v_base+24(FP), R2
	CBZ	R1, done
loop:
	VLD1.P	16(R0), [V0.B16]
	VLD1	(R2), [V1.B16]
	VEOR	V0.B16, V1.B16, V1.B16
	VST1.P	[V1.B16], 16(R2)
	SUBS	$1, R1
	BNE	loop
done:
	RET

// func foldSliceAsm(dst, lo, hi []B128, r B128)
TEXT ·foldSliceAsm(SB), NOSPLIT, $0-88
	MOVD	dst_base+0(FP), R0
	MOVD	dst_len+8(FP), R1
	MOVD	lo_base+24(FP), R2
	MOVD	hi_base+48(FP), R3
	CBZ	R1, done

	MOVD	$0x87, R4
	VDUP	R4, V31.D2
	VEOR	V30.B16, V30.B16, V30.B16
	MOVD	r_Lo+72(FP), R5
	MOVD	r_Hi+80(FP), R6
	VMOV	R5, V1.D[0]
	VMOV	R6, V1.D[1]

loop:
	VLD1.P	16(R2), [V7.B16]
	VLD1.P	16(R3), [V0.B16]
	VEOR	V7.B16, V0.B16, V0.B16
	MUL_B128(V0, V1, V2, V3, V4, V5, V6, V31, V30)
	VEOR	V2.B16, V7.B16, V7.B16
	VST1.P	[V7.B16], 16(R0)
	SUBS	$1, R1
	BNE	loop
done:
	RET

// func innerProdAsm(a, b []B128) B128
TEXT ·innerProdAsm(SB), NOSPLIT, $0-64
	MOVD	a_base+0(FP), R0
	MOVD	a_len+8(FP), R1
	MOVD	b_base+24(FP), R2
	VEOR	V8.B16, V8.B16, V8.B16
	CBZ	R1, done

	MOVD	$0x87, R3
	VDUP	R3, V31.D2
	VEOR	V30.B16, V30.B16, V30.B16

loop:
	VLD1.P	16(R0), [V0.B16]
	VLD1.P	16(R2), [V1.B16]
	MUL_B128(V0, V1, V2, V3, V4, V5, V6, V31, V30)
	VEOR	V2.B16, V8.B16, V8.B16
	SUBS	$1, R1
	BNE	loop
done:
	VMOV	V8.D[0], R4
	VMOV	V8.D[1], R5
	MOVD	R4, ret_Lo+48(FP)
	MOVD	R5, ret_Hi+56(FP)
	RET

// func mulAddSliceScalarAsm(dst, src []B128, c B128)
TEXT ·mulAddSliceScalarAsm(SB), NOSPLIT, $0-64
	MOVD	dst_base+0(FP), R0
	MOVD	dst_len+8(FP), R1
	MOVD	src_base+24(FP), R2
	CBZ	R1, done

	MOVD	$0x87, R3
	VDUP	R3, V31.D2
	VEOR	V30.B16, V30.B16, V30.B16
	MOVD	c_Lo+48(FP), R4
	MOVD	c_Hi+56(FP), R5
	VMOV	R4, V1.D[0]
	VMOV	R5, V1.D[1]

loop:
	VLD1	(R0), [V7.B16]
	VLD1.P	16(R2), [V0.B16]
	MUL_B128(V0, V1, V2, V3, V4, V5, V6, V31, V30)
	VEOR	V2.B16, V7.B16, V7.B16
	VST1.P	[V7.B16], 16(R0)
	SUBS	$1, R1
	BNE	loop
done:
	RET
