// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

#include "textflag.h"

// x86-64 SHA-NI raw 64-round SHA-256 block compression kernel.
// Guarded at init() by hasSHANI() && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3.

DATA shufFlip<>+0x00(SB)/8, $0x0405060700010203
DATA shufFlip<>+0x08(SB)/8, $0x0c0d0e0f08090a0b
GLOBL shufFlip<>(SB), RODATA, $16

// SHA-NI state layout:
//   X1 (STATE0) = [a, b, e, f] (high-to-low: a in lane 3, b in lane 2, e in lane 1, f in lane 0)
//   X2 (STATE1) = [c, d, g, h]
//
// Each macro runs 4 rounds using MSG, adds K[off], updates STATE0/STATE1.
#define SHANI_4ROUNDS(MSG, KOFF) \
	MOVOU	KOFF(DX), X0 \
	PADDD	MSG, X0 \
	SHA256RNDS2 X0, X1, X2 \
	PSHUFD	$0x0E, X0, X0 \
	SHA256RNDS2 X0, X2, X1

#define SHANI_SCHED(M0, M1, M2, M3) \
	SHA256MSG1 M1, M0 \
	MOVOU	M3, X8 \
	PALIGNR	$4, M2, X8 \
	PADDD	X8, M0 \
	SHA256MSG2 M3, M0

// func hasSHANI() bool
// Checks CPUID leaf 7, subleaf 0, EBX bit 29 (SHA extensions).
TEXT ·hasSHANI(SB), NOSPLIT, $0-1
	XORL	AX, AX
	CPUID
	CMPL	AX, $7
	JB	no_sha
	MOVL	$7, AX
	XORL	CX, CX
	CPUID
	SHRL	$29, BX
	ANDL	$1, BX
	MOVB	BL, ret+0(FP)
	RET
no_sha:
	MOVB	$0, ret+0(FP)
	RET

// func sha256BlockAMD64(state *[8]uint32, block *[64]byte, k *uint32)
TEXT ·sha256BlockAMD64(SB), NOSPLIT, $0-24
	MOVQ	state+0(FP), DI
	MOVQ	block+8(FP), SI
	MOVQ	k+16(FP), DX

	// Load state [a,b,c,d] and [e,f,g,h] and pack into SHA-NI STATE0=[f,e,b,a], STATE1=[h,g,d,c]
	MOVOU	0(DI), X3
	MOVOU	16(DI), X4
	PSHUFD	$0x1B, X3, X3 // [d, c, b, a] (low->high: d,c,b,a)
	PSHUFD	$0x1B, X4, X4 // [h, g, f, e] (low->high: h,g,f,e)
	MOVOU	X4, X1
	PUNPCKHQDQ X3, X1     // X1 = [f, e, b, a] (STATE0)
	MOVOU	X4, X2
	PUNPCKLQDQ X3, X2     // X2 = [h, g, d, c] (STATE1)
	MOVOU	X1, X9        // save STATE0
	MOVOU	X2, X10       // save STATE1

	MOVOU	shufFlip<>(SB), X11
	MOVOU	0(SI), X3
	PSHUFB	X11, X3
	MOVOU	16(SI), X4
	PSHUFB	X11, X4
	MOVOU	32(SI), X5
	PSHUFB	X11, X5
	MOVOU	48(SI), X6
	PSHUFB	X11, X6

	// Rounds 0..15 + schedule 16..31
	SHANI_4ROUNDS(X3, 0)
	SHANI_SCHED(X3, X4, X5, X6)
	SHANI_4ROUNDS(X4, 16)
	SHANI_SCHED(X4, X5, X6, X3)
	SHANI_4ROUNDS(X5, 32)
	SHANI_SCHED(X5, X6, X3, X4)
	SHANI_4ROUNDS(X6, 48)
	SHANI_SCHED(X6, X3, X4, X5)

	// Rounds 16..31 + schedule 32..47
	SHANI_4ROUNDS(X3, 64)
	SHANI_SCHED(X3, X4, X5, X6)
	SHANI_4ROUNDS(X4, 80)
	SHANI_SCHED(X4, X5, X6, X3)
	SHANI_4ROUNDS(X5, 96)
	SHANI_SCHED(X5, X6, X3, X4)
	SHANI_4ROUNDS(X6, 112)
	SHANI_SCHED(X6, X3, X4, X5)

	// Rounds 32..47 + schedule 48..63
	SHANI_4ROUNDS(X3, 128)
	SHANI_SCHED(X3, X4, X5, X6)
	SHANI_4ROUNDS(X4, 144)
	SHANI_SCHED(X4, X5, X6, X3)
	SHANI_4ROUNDS(X5, 160)
	SHANI_SCHED(X5, X6, X3, X4)
	SHANI_4ROUNDS(X6, 176)
	SHANI_SCHED(X6, X3, X4, X5)

	// Rounds 48..63
	SHANI_4ROUNDS(X3, 192)
	SHANI_4ROUNDS(X4, 208)
	SHANI_4ROUNDS(X5, 224)
	SHANI_4ROUNDS(X6, 240)

	PADDD	X9, X1
	PADDD	X10, X2

	// Unpack STATE0=[f,e,b,a], STATE1=[h,g,d,c] -> [a,b,c,d], [e,f,g,h]
	MOVOU	X2, X3
	PUNPCKHQDQ X1, X3     // [d, c, b, a]
	PSHUFD	$0x1B, X3, X3 // [a, b, c, d]
	MOVOU	X2, X4
	PUNPCKLQDQ X1, X4     // [h, g, f, e]
	PSHUFD	$0x1B, X4, X4 // [e, f, g, h]
	MOVOU	X3, 0(DI)
	MOVOU	X4, 16(DI)
	RET
