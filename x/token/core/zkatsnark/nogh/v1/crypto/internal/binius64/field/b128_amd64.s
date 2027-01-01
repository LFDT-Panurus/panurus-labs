// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// GF(2^128) modulus: X^128 + X^7 + X^2 + X + 1 (POLY = 0x87), LSB-first polynomial basis.
// POLY is loaded in X15 = {0x87, 0x87}.
//
// Macro MUL_B128(A, B, OUT, T1, T2, T3, T4, POLY):
//   Computes OUT = A * B mod (X^128 + 0x87). Clobbers OUT, T1..T4.
#define MUL_B128(A, B, OUT, T1, T2, T3, T4, POLY) \
	MOVOU	A, OUT \
	PCLMULQDQ $0x00, B, OUT \
	MOVOU	A, T1 \
	PCLMULQDQ $0x11, B, T1 \
	MOVOU	A, T2 \
	PCLMULQDQ $0x01, B, T2 \
	MOVOU	A, T3 \
	PCLMULQDQ $0x10, B, T3 \
	PXOR	T3, T2 \
	MOVOU	T2, T3 \
	PSLLDQ	$8, T3 \
	PXOR	T3, OUT \
	PSRLDQ	$8, T2 \
	PXOR	T2, T1 \
	MOVOU	T1, T2 \
	PCLMULQDQ $0x11, POLY, T2 \
	MOVOU	T2, T3 \
	PSLLDQ	$8, T3 \
	PXOR	T3, OUT \
	PSRLDQ	$8, T2 \
	PXOR	T2, T1 \
	PCLMULQDQ $0x00, POLY, T1 \
	PXOR	T1, OUT

// func mulB128Asm(a, b B128) B128
TEXT ·mulB128Asm(SB), NOSPLIT, $0-48
	MOVQ	$0x87, AX
	MOVQ	AX, X15
	PUNPCKLQDQ X15, X15
	LEAQ	a_Lo+0(FP), R8
	MOVOU	(R8), X0
	LEAQ	b_Lo+16(FP), R8
	MOVOU	(R8), X1
	MUL_B128(X0, X1, X2, X3, X4, X5, X6, X15)
	LEAQ	ret_Lo+32(FP), R8
	MOVOU	X2, (R8)
	RET

// func squareB128Asm(a B128) B128
TEXT ·squareB128Asm(SB), NOSPLIT, $0-32
	MOVQ	$0x87, AX
	MOVQ	AX, X15
	PUNPCKLQDQ X15, X15
	LEAQ	a_Lo+0(FP), R8
	MOVOU	(R8), X0
	MOVOU	X0, X2
	PCLMULQDQ $0x00, X0, X2
	MOVOU	X0, X3
	PCLMULQDQ $0x11, X0, X3
	MOVOU	X3, X4
	PCLMULQDQ $0x11, X15, X4
	MOVOU	X4, X5
	PSLLDQ	$8, X5
	PXOR	X5, X2
	PSRLDQ	$8, X4
	PXOR	X4, X3
	PCLMULQDQ $0x00, X15, X3
	PXOR	X3, X2
	LEAQ	ret_Lo+16(FP), R8
	MOVOU	X2, (R8)
	RET

// func nttButterflySliceAsm(u, v []B128, twiddle B128)
TEXT ·nttButterflySliceAsm(SB), NOSPLIT, $0-64
	MOVQ	u_base+0(FP), DI
	MOVQ	u_len+8(FP), CX
	MOVQ	v_base+24(FP), SI
	TESTQ	CX, CX
	JZ	done
	MOVQ	$0x87, AX
	MOVQ	AX, X15
	PUNPCKLQDQ X15, X15
	LEAQ	twiddle_Lo+48(FP), R8
	MOVOU	(R8), X1
loop:
	MOVOU	(DI), X7
	MOVOU	(SI), X0
	MUL_B128(X0, X1, X2, X3, X4, X5, X6, X15)
	PXOR	X2, X7
	PXOR	X7, X0
	MOVOU	X7, (DI)
	MOVOU	X0, (SI)
	ADDQ	$16, DI
	ADDQ	$16, SI
	DECQ	CX
	JNZ	loop
done:
	RET

// func nttInvButterflySliceAsm(u, v []B128, twiddle B128)
TEXT ·nttInvButterflySliceAsm(SB), NOSPLIT, $0-64
	MOVQ	u_base+0(FP), DI
	MOVQ	u_len+8(FP), CX
	MOVQ	v_base+24(FP), SI
	TESTQ	CX, CX
	JZ	done
	MOVQ	$0x87, AX
	MOVQ	AX, X15
	PUNPCKLQDQ X15, X15
	LEAQ	twiddle_Lo+48(FP), R8
	MOVOU	(R8), X1
loop:
	MOVOU	(DI), X7
	MOVOU	(SI), X0
	PXOR	X7, X0
	MUL_B128(X0, X1, X2, X3, X4, X5, X6, X15)
	PXOR	X2, X7
	MOVOU	X7, (DI)
	MOVOU	X0, (SI)
	ADDQ	$16, DI
	ADDQ	$16, SI
	DECQ	CX
	JNZ	loop
done:
	RET

// func nttXorSliceAsm(u, v []B128)
TEXT ·nttXorSliceAsm(SB), NOSPLIT, $0-48
	MOVQ	u_base+0(FP), DI
	MOVQ	u_len+8(FP), CX
	MOVQ	v_base+24(FP), SI
	TESTQ	CX, CX
	JZ	done
loop:
	MOVOU	(DI), X0
	MOVOU	(SI), X1
	PXOR	X0, X1
	MOVOU	X1, (SI)
	ADDQ	$16, DI
	ADDQ	$16, SI
	DECQ	CX
	JNZ	loop
done:
	RET

// func foldSliceAsm(dst, lo, hi []B128, r B128)
TEXT ·foldSliceAsm(SB), NOSPLIT, $0-88
	MOVQ	dst_base+0(FP), DI
	MOVQ	dst_len+8(FP), CX
	MOVQ	lo_base+24(FP), SI
	MOVQ	hi_base+48(FP), DX
	TESTQ	CX, CX
	JZ	done
	MOVQ	$0x87, AX
	MOVQ	AX, X15
	PUNPCKLQDQ X15, X15
	LEAQ	r_Lo+72(FP), R8
	MOVOU	(R8), X1
loop:
	MOVOU	(SI), X7
	MOVOU	(DX), X0
	PXOR	X7, X0
	MUL_B128(X0, X1, X2, X3, X4, X5, X6, X15)
	PXOR	X2, X7
	MOVOU	X7, (DI)
	ADDQ	$16, DI
	ADDQ	$16, SI
	ADDQ	$16, DX
	DECQ	CX
	JNZ	loop
done:
	RET

// func innerProdAsm(a, b []B128) B128
TEXT ·innerProdAsm(SB), NOSPLIT, $0-64
	MOVQ	a_base+0(FP), DI
	MOVQ	a_len+8(FP), CX
	MOVQ	b_base+24(FP), SI
	PXOR	X8, X8
	TESTQ	CX, CX
	JZ	done
	MOVQ	$0x87, AX
	MOVQ	AX, X15
	PUNPCKLQDQ X15, X15
loop:
	MOVOU	(DI), X0
	MOVOU	(SI), X1
	MUL_B128(X0, X1, X2, X3, X4, X5, X6, X15)
	PXOR	X2, X8
	ADDQ	$16, DI
	ADDQ	$16, SI
	DECQ	CX
	JNZ	loop
done:
	LEAQ	ret_Lo+48(FP), R8
	MOVOU	X8, (R8)
	RET

// func mulAddSliceScalarAsm(dst, src []B128, c B128)
TEXT ·mulAddSliceScalarAsm(SB), NOSPLIT, $0-64
	MOVQ	dst_base+0(FP), DI
	MOVQ	dst_len+8(FP), CX
	MOVQ	src_base+24(FP), SI
	TESTQ	CX, CX
	JZ	done
	MOVQ	$0x87, AX
	MOVQ	AX, X15
	PUNPCKLQDQ X15, X15
	LEAQ	c_Lo+48(FP), R8
	MOVOU	(R8), X1
loop:
	MOVOU	(DI), X7
	MOVOU	(SI), X0
	MUL_B128(X0, X1, X2, X3, X4, X5, X6, X15)
	PXOR	X2, X7
	MOVOU	X7, (DI)
	ADDQ	$16, DI
	ADDQ	$16, SI
	DECQ	CX
	JNZ	loop
done:
	RET
