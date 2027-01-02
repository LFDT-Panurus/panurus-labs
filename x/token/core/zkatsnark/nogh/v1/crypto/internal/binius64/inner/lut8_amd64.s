// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// func evalWordsLUT8Asm(dst []field.B128, lut *[8][256]field.B128, words []uint64)
// Evaluates dst[i] = sum_{k=0..7} lut[k][byte(words[i] >> (8*k))] using baseline SSE2.
// Uses unaligned MOVOU loads because Go only guarantees 8-byte alignment for B128 structs.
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
	MOVBLZX	AL, R8
	SHLQ	$4, R8
	MOVOU	0(SI)(R8*1), X0
	SHRQ	$8, AX
	MOVBLZX	AL, R8
	SHLQ	$4, R8
	MOVOU	4096(SI)(R8*1), X1
	PXOR	X1, X0
	SHRQ	$8, AX
	MOVBLZX	AL, R8
	SHLQ	$4, R8
	MOVOU	8192(SI)(R8*1), X1
	PXOR	X1, X0
	SHRQ	$8, AX
	MOVBLZX	AL, R8
	SHLQ	$4, R8
	MOVOU	12288(SI)(R8*1), X1
	PXOR	X1, X0
	SHRQ	$8, AX
	MOVBLZX	AL, R8
	SHLQ	$4, R8
	MOVOU	16384(SI)(R8*1), X1
	PXOR	X1, X0
	SHRQ	$8, AX
	MOVBLZX	AL, R8
	SHLQ	$4, R8
	MOVOU	20480(SI)(R8*1), X1
	PXOR	X1, X0
	SHRQ	$8, AX
	MOVBLZX	AL, R8
	SHLQ	$4, R8
	MOVOU	24576(SI)(R8*1), X1
	PXOR	X1, X0
	SHRQ	$8, AX
	SHLQ	$4, AX
	MOVOU	28672(SI)(AX*1), X1
	PXOR	X1, X0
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
