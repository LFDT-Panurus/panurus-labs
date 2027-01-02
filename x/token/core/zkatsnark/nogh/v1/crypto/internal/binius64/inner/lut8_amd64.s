// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// func evalWordsLUT8Asm(dst []field.B128, lut *[8][256]field.B128, words []uint64)
// Evaluates dst[i] = sum_{k=0..7} lut[k][byte(words[i] >> (8*k))] using baseline SSE2.
// Uses unaligned MOVOU loads (B128 is 8-byte aligned), REX-safe parallel byte extraction,
// and a balanced binary XOR tree (depth 3 vs. depth 7) to saturate load/ALU ports.
TEXT ·evalWordsLUT8Asm(SB), NOSPLIT, $0-56
	MOVQ	dst_base+0(FP), DI
	MOVQ	dst_len+8(FP), CX
	MOVQ	lut+24(FP), SI
	MOVQ	words_base+32(FP), DX
	TESTQ	CX, CX
	JZ	done
loop:
	MOVQ	(DX), AX
	TESTQ	AX, AX
	JZ	zero

	// Bytes 0, 1
	MOVBLZX	AL, R8
	MOVQ	AX, R9
	SHRQ	$4, R9
	ANDQ	$0xFF0, R9
	SHLQ	$4, R8
	SHRQ	$16, AX
	MOVOU	0(SI)(R8*1), X0
	MOVOU	4096(SI)(R9*1), X1

	// Bytes 2, 3
	MOVBLZX	AL, R10
	MOVQ	AX, R11
	SHRQ	$4, R11
	ANDQ	$0xFF0, R11
	SHLQ	$4, R10
	SHRQ	$16, AX
	MOVOU	8192(SI)(R10*1), X2
	MOVOU	12288(SI)(R11*1), X3
	PXOR	X1, X0

	// Bytes 4, 5
	MOVBLZX	AL, R8
	MOVQ	AX, R9
	SHRQ	$4, R9
	ANDQ	$0xFF0, R9
	SHLQ	$4, R8
	SHRQ	$16, AX
	MOVOU	16384(SI)(R8*1), X4
	MOVOU	20480(SI)(R9*1), X5
	PXOR	X3, X2

	// Bytes 6, 7
	MOVBLZX	AL, R10
	SHRQ	$8, AX
	SHLQ	$4, R10
	SHLQ	$4, AX
	MOVOU	24576(SI)(R10*1), X6
	MOVOU	28672(SI)(AX*1), X7
	PXOR	X5, X4

	// Balanced XOR tree reduction
	PXOR	X7, X6
	PXOR	X2, X0
	PXOR	X6, X4
	PXOR	X4, X0
	MOVOU	X0, (DI)

	ADDQ	$16, DI
	ADDQ	$8, DX
	DECQ	CX
	JNZ	loop
	RET
zero:
	PXOR	X0, X0
	MOVOU	X0, (DI)
	ADDQ	$16, DI
	ADDQ	$8, DX
	DECQ	CX
	JNZ	loop
done:
	RET
