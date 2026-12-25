/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

//go:build arm64 && !purego

#include "textflag.h"

// BN254 scalar field modulus q = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
// qInvNeg = -q^{-1} mod 2^64 = 0xc2e1f593efffffff
#define QINVNEG 0xc2e1f593efffffff

// DIVSHIFT performs the Montgomery reduction step (t + m*q) / 2^64.
// Inputs:  R6..R9 = t0..t3, R10 = t4 (carry), R12 = m = t0 * qInvNeg mod 2^64,
//          R13..R16 = q0..q3.
// Outputs: R6..R9 = new t0..t3. Clobbers R0, R10.
#define DIVSHIFT() \
	CMP   $1, R6       \
	MUL   R14, R12, R0 \
	ADCS  R0, R7, R7   \
	MUL   R15, R12, R0 \
	ADCS  R0, R8, R8   \
	MUL   R16, R12, R0 \
	ADCS  R0, R9, R9   \
	ADC   R10, ZR, R10 \
	UMULH R13, R12, R0 \
	ADDS  R0, R7, R6   \
	UMULH R14, R12, R0 \
	ADCS  R0, R8, R7   \
	UMULH R15, R12, R0 \
	ADCS  R0, R9, R8   \
	UMULH R16, R12, R0 \
	ADCS  R0, R10, R9

// MUL_WORD_0 computes iteration 0 of CIOS Montgomery multiplication:
// t = (x * y_0 + m * q) / 2^64.
// Inputs: R2..R5 = x (may be < 4q), R1 = y_0, R11 = qInvNeg, R13..R16 = q0..q3.
// Outputs: R6..R9 = t. Clobbers R0, R10, R12.
#define MUL_WORD_0() \
	MUL   R2, R1, R6   \
	MUL   R3, R1, R7   \
	MUL   R4, R1, R8   \
	MUL   R5, R1, R9   \
	MUL   R6, R11, R12 \
	UMULH R2, R1, R0   \
	ADDS  R0, R7, R7   \
	UMULH R3, R1, R0   \
	ADCS  R0, R8, R8   \
	UMULH R4, R1, R0   \
	ADCS  R0, R9, R9   \
	UMULH R5, R1, R0   \
	ADC   R0, ZR, R10  \
	DIVSHIFT()

// MUL_WORD_N computes iteration i (i=1..3) of CIOS Montgomery multiplication:
// t = (t + x * y_i + m * q) / 2^64.
// Inputs: R2..R5 = x (< 4q), R6..R9 = t, R1 = y_i, R11 = qInvNeg, R13..R16 = q0..q3.
// Outputs: R6..R9 = new t. Clobbers R0, R10, R12.
#define MUL_WORD_N() \
	MUL   R2, R1, R0   \
	ADDS  R0, R6, R6   \
	MUL   R6, R11, R12 \
	MUL   R3, R1, R0   \
	ADCS  R0, R7, R7   \
	MUL   R4, R1, R0   \
	ADCS  R0, R8, R8   \
	MUL   R5, R1, R0   \
	ADCS  R0, R9, R9   \
	ADC   ZR, ZR, R10  \
	UMULH R2, R1, R0   \
	ADDS  R0, R7, R7   \
	UMULH R3, R1, R0   \
	ADCS  R0, R8, R8   \
	UMULH R4, R1, R0   \
	ADCS  R0, R9, R9   \
	UMULH R5, R1, R0   \
	ADC   R0, R10, R10 \
	DIVSHIFT()

// func mulVecLazyAsm(dst, src, tw *fr.Element, n int)
// Computes dst[i] = montMulLazy(src[i], tw[i]) < 2q for 0 <= i < n.
// Precondition: src[i] < 4q, tw[i] < q, n > 0.
TEXT ·mulVecLazyAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD dst+0(FP), R19
	MOVD src+8(FP), R20
	MOVD tw+16(FP), R21
	MOVD n+24(FP), R22
	CBZ  R22, mulVecLazyDone

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

mulVecLazyLoop:
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	MOVD 0(R21), R1
	MUL_WORD_0()
	MOVD 8(R21), R1
	MUL_WORD_N()
	MOVD 16(R21), R1
	MUL_WORD_N()
	MOVD 24(R21), R1
	MUL_WORD_N()
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	SUBS $1, R22
	BNE  mulVecLazyLoop

mulVecLazyDone:
	RET

// func fromMontLazyAsm(a *fr.Element, n int)
// Converts a[i] from Montgomery form M(x) = x*R mod q to canonical standard
// form x in [0, q) using 4 Montgomery reduction steps (half the work of
// multiplying by stdOne = {1,0,0,0}). Precondition: a[i] < q, n >= 0.
TEXT ·fromMontLazyAsm(SB), NOFRAME|NOSPLIT, $0-16
	MOVD a+0(FP), R19
	MOVD n+8(FP), R22
	CBZ  R22, fromMontDone

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

fromMontLoop:
	LDP  0(R19), (R6, R7)
	LDP  16(R19), (R8, R9)

	MOVD ZR, R10
	MUL  R6, R11, R12
	DIVSHIFT()

	MOVD ZR, R10
	MUL  R6, R11, R12
	DIVSHIFT()

	MOVD ZR, R10
	MUL  R6, R11, R12
	DIVSHIFT()

	MOVD ZR, R10
	MUL  R6, R11, R12
	DIVSHIFT()

	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)
	ADD  $32, R19
	SUBS $1, R22
	BNE  fromMontLoop

fromMontDone:
	RET

// func difStageRadix4LazyRangeAsm(a, tw0, tw1 *fr.Element, strideBytes, start, count int)
// Fuses two consecutive lazy DIF stages on a[0..4q-1] (strideBytes = q*32) for
// butterfly indices i in [start, start+count).
// Uses FP scalar registers F0..F15 to hold u0, u2, u1, and tw1[i] with zero stack spills.
// Precondition: a[i] < 2q, tw0[i], tw1[i] < q, count >= 0, start >= 0. Outputs are in [0, 2q).
TEXT ·difStageRadix4LazyRangeAsm(SB), NOFRAME|NOSPLIT, $0-48
	MOVD a+0(FP), R19
	MOVD tw0+8(FP), R21
	MOVD tw1+16(FP), R22
	MOVD strideBytes+24(FP), R20
	MOVD start+32(FP), R0
	MOVD count+40(FP), R17
	CBZ  R17, difR4Done

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frModulus2+0(SB), (R23, R24)
	LDP  ·frModulus2+16(SB), (R25, R26)

	CBZ  R0, difR4Start0
	LSL  $5, R0, R0
	ADD  R0, R19
	ADD  R0, R21
	ADD  R0, R22
	B    difR4Loop

difR4Start0:
	// --- i = 0: tw0[0] == 1, tw1[0] == 1; only tw0[q] requires multiplication ---
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	ADD  R20<<1, R19, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	// u0 = (x0 + x2) mod 2q -> F0..F3; u2 = (x0 - x2) mod 2q -> F4..F7
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	FMOVD R2, F4
	FMOVD R3, F5
	FMOVD R4, F6
	FMOVD R5, F7
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F0
	FMOVD R1, F1
	FMOVD R10, F2
	FMOVD R12, F3

	// Load x1 = a[q], x3 = a[3q]
	ADD  R20, R19, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	ADD  R20<<1, R0, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	// u1 = (x1 + x3) mod 2q -> F8..F11; d1 = x1 - x3 + 2q -> R2..R5
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F8
	FMOVD R1, F9
	FMOVD R10, F10
	FMOVD R12, F11

	// u3 = montMulLazy(d1, tw0[q]) < 2q -> R6..R9
	ADD  R20, R21, R0
	LDP  0(R0), (R1, R10)
	LDP  16(R0), (R12, R6)
	FMOVD R10, F12
	FMOVD R12, F13
	FMOVD R6, F14
	MUL_WORD_0()
	FMOVD F12, R1
	MUL_WORD_N()
	FMOVD F13, R1
	MUL_WORD_N()
	FMOVD F14, R1
	MUL_WORD_N()

	// Combine (u2 in F4..F7, u3 in R6..R9) -> a[2q], a[3q] (tw1[0] == 1)
	FMOVD F4, R2
	FMOVD F5, R3
	FMOVD F6, R4
	FMOVD F7, R5
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	ADD  R20<<1, R19, R6
	ADD  R20, R6, R7       // R6 = p2, R7 = p3
	STP  (R2, R3), 0(R7)
	STP  (R4, R5), 16(R7)
	SUBS R23, R0, R2
	SBCS R24, R1, R3
	SBCS R25, R10, R4
	SBCS R26, R12, R5
	CSEL CS, R2, R0, R0
	CSEL CS, R3, R1, R1
	STP  (R0, R1), 0(R6)
	CSEL CS, R4, R10, R10
	CSEL CS, R5, R12, R12
	STP  (R10, R12), 16(R6)

	// Combine (u0 in F0..F3, u1 in F8..F11) -> a[0], a[q] (tw1[0] == 1)
	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	FMOVD F8, R6
	FMOVD F9, R7
	FMOVD F10, R8
	FMOVD F11, R9
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	ADD  R20, R19, R6      // R6 = p1
	STP  (R2, R3), 0(R6)
	STP  (R4, R5), 16(R6)
	SUBS R23, R0, R2
	SBCS R24, R1, R3
	SBCS R25, R10, R4
	SBCS R26, R12, R5
	CSEL CS, R2, R0, R0
	CSEL CS, R3, R1, R1
	STP  (R0, R1), 0(R19)
	CSEL CS, R4, R10, R10
	CSEL CS, R5, R12, R12
	STP  (R10, R12), 16(R19)

	SUBS $1, R17
	BEQ  difR4Done
	ADD  $32, R19
	ADD  $32, R21
	ADD  $32, R22

difR4Loop:
	// --- Stage 0, pair (x0 = a[i], x2 = a[i+2q]) ---
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	ADD  R20<<1, R19, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F0            // u0
	FMOVD R1, F1
	FMOVD R10, F2
	FMOVD R12, F3

	// u2 = montMulLazy(d0, tw0[i]) -> F4..F7
	MOVD 0(R21), R1
	MUL_WORD_0()
	MOVD 8(R21), R1
	MUL_WORD_N()
	MOVD 16(R21), R1
	MUL_WORD_N()
	MOVD 24(R21), R1
	MUL_WORD_N()
	FMOVD R6, F4
	FMOVD R7, F5
	FMOVD R8, F6
	FMOVD R9, F7

	// --- Stage 0, pair (x1 = a[i+q], x3 = a[i+3q]) ---
	ADD  R20, R19, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	ADD  R20<<1, R0, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F8            // u1
	FMOVD R1, F9
	FMOVD R10, F10
	FMOVD R12, F11

	// u3 = montMulLazy(d1, tw0[i+q]) -> R6..R9
	ADD  R20, R21, R0
	LDP  0(R0), (R1, R10)
	LDP  16(R0), (R12, R6)
	FMOVD R10, F12
	FMOVD R12, F13
	FMOVD R6, F14
	MUL_WORD_0()
	FMOVD F12, R1
	MUL_WORD_N()
	FMOVD F13, R1
	MUL_WORD_N()
	FMOVD F14, R1
	MUL_WORD_N()

	// --- Stage 1, pair (u2 in F4..F7, u3 in R6..R9) -> a[i+2q], a[i+3q] ---
	FMOVD F4, R2
	FMOVD F5, R3
	FMOVD F6, R4
	FMOVD F7, R5
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	ADD  R20<<1, R19, R6    // R6 = p2
	STP  (R0, R1), 0(R6)
	STP  (R10, R12), 16(R6)

	// a[i+3q] = montMulLazy(u2 - u3 + 2q, tw1[i])
	MOVD 0(R22), R1
	MUL_WORD_0()
	MOVD 8(R22), R1
	MUL_WORD_N()
	MOVD 16(R22), R1
	MUL_WORD_N()
	MOVD 24(R22), R1
	MUL_WORD_N()
	ADD  R20<<1, R19, R0
	ADD  R20, R0, R0        // R0 = p3
	STP  (R6, R7), 0(R0)
	STP  (R8, R9), 16(R0)

	// --- Stage 1, pair (u0 in F0..F3, u1 in F8..F11) -> a[i], a[i+q] ---
	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	FMOVD F8, R6
	FMOVD F9, R7
	FMOVD F10, R8
	FMOVD F11, R9
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 0(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 16(R19)

	// a[i+q] = montMulLazy(u0 - u1 + 2q, tw1[i])
	MOVD 0(R22), R1
	MUL_WORD_0()
	MOVD 8(R22), R1
	MUL_WORD_N()
	MOVD 16(R22), R1
	MUL_WORD_N()
	MOVD 24(R22), R1
	MUL_WORD_N()
	ADD  R20, R19, R0       // R0 = p1
	STP  (R6, R7), 0(R0)
	STP  (R8, R9), 16(R0)

	ADD  $32, R19
	ADD  $32, R21
	ADD  $32, R22
	SUBS $1, R17
	BNE  difR4Loop

difR4Done:
	RET

// func difStageRadix4LazyBlocksAsm(a, tw0, tw1 *fr.Element, strideBytes, q, numBlocks int)
// Runs numBlocks consecutive radix-4 lazy DIF blocks of size 4*q (strideBytes = q*32),
// loading modulus constants once and avoiding per-block Go->asm call overhead in L1-resident stages.
// Precondition: q >= 1, numBlocks >= 0, a[i] < 2q, tw0[i], tw1[i] < q.
TEXT ·difStageRadix4LazyBlocksAsm(SB), NOFRAME|NOSPLIT, $0-48
	MOVD a+0(FP), R19
	MOVD tw0+8(FP), R21
	MOVD tw1+16(FP), R22
	MOVD strideBytes+24(FP), R20
	MOVD q+32(FP), R0
	MOVD numBlocks+40(FP), R1
	CBZ  R1, difR4BlkDone

	FMOVD R21, F16         // tw0Base
	FMOVD R22, F17         // tw1Base
	FMOVD R0, F18          // q
	FMOVD R1, F19          // numBlocks

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frModulus2+0(SB), (R23, R24)
	LDP  ·frModulus2+16(SB), (R25, R26)

difR4BlkOuter:
	FMOVD F16, R21         // tw0 = tw0Base
	FMOVD F17, R22         // tw1 = tw1Base
	FMOVD F18, R17         // count = q

	// --- i = 0: tw0[0] == 1, tw1[0] == 1; only tw0[q] requires multiplication ---
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	ADD  R20<<1, R19, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	FMOVD R2, F4
	FMOVD R3, F5
	FMOVD R4, F6
	FMOVD R5, F7
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F0
	FMOVD R1, F1
	FMOVD R10, F2
	FMOVD R12, F3

	ADD  R20, R19, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	ADD  R20<<1, R0, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F8
	FMOVD R1, F9
	FMOVD R10, F10
	FMOVD R12, F11

	ADD  R20, R21, R0
	LDP  0(R0), (R1, R10)
	LDP  16(R0), (R12, R6)
	FMOVD R10, F12
	FMOVD R12, F13
	FMOVD R6, F14
	MUL_WORD_0()
	FMOVD F12, R1
	MUL_WORD_N()
	FMOVD F13, R1
	MUL_WORD_N()
	FMOVD F14, R1
	MUL_WORD_N()

	FMOVD F4, R2
	FMOVD F5, R3
	FMOVD F6, R4
	FMOVD F7, R5
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	ADD  R20<<1, R19, R6
	ADD  R20, R6, R7
	STP  (R2, R3), 0(R7)
	STP  (R4, R5), 16(R7)
	SUBS R23, R0, R2
	SBCS R24, R1, R3
	SBCS R25, R10, R4
	SBCS R26, R12, R5
	CSEL CS, R2, R0, R0
	CSEL CS, R3, R1, R1
	STP  (R0, R1), 0(R6)
	CSEL CS, R4, R10, R10
	CSEL CS, R5, R12, R12
	STP  (R10, R12), 16(R6)

	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	FMOVD F8, R6
	FMOVD F9, R7
	FMOVD F10, R8
	FMOVD F11, R9
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	ADD  R20, R19, R6
	STP  (R2, R3), 0(R6)
	STP  (R4, R5), 16(R6)
	SUBS R23, R0, R2
	SBCS R24, R1, R3
	SBCS R25, R10, R4
	SBCS R26, R12, R5
	CSEL CS, R2, R0, R0
	CSEL CS, R3, R1, R1
	STP  (R0, R1), 0(R19)
	CSEL CS, R4, R10, R10
	CSEL CS, R5, R12, R12
	STP  (R10, R12), 16(R19)

	ADD  $32, R19
	ADD  $32, R21
	ADD  $32, R22
	SUBS $1, R17
	BEQ  difR4BlkNext

difR4BlkInner:
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	ADD  R20<<1, R19, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F0
	FMOVD R1, F1
	FMOVD R10, F2
	FMOVD R12, F3

	MOVD 0(R21), R1
	MUL_WORD_0()
	MOVD 8(R21), R1
	MUL_WORD_N()
	MOVD 16(R21), R1
	MUL_WORD_N()
	MOVD 24(R21), R1
	MUL_WORD_N()
	FMOVD R6, F4
	FMOVD R7, F5
	FMOVD R8, F6
	FMOVD R9, F7

	ADD  R20, R19, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	ADD  R20<<1, R0, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)

	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	FMOVD R0, F8
	FMOVD R1, F9
	FMOVD R10, F10
	FMOVD R12, F11

	ADD  R20, R21, R0
	LDP  0(R0), (R1, R10)
	LDP  16(R0), (R12, R6)
	FMOVD R10, F12
	FMOVD R12, F13
	FMOVD R6, F14
	MUL_WORD_0()
	FMOVD F12, R1
	MUL_WORD_N()
	FMOVD F13, R1
	MUL_WORD_N()
	FMOVD F14, R1
	MUL_WORD_N()

	FMOVD F4, R2
	FMOVD F5, R3
	FMOVD F6, R4
	FMOVD F7, R5
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	ADD  R20<<1, R19, R6
	STP  (R0, R1), 0(R6)
	STP  (R10, R12), 16(R6)

	MOVD 0(R22), R1
	MUL_WORD_0()
	MOVD 8(R22), R1
	MUL_WORD_N()
	MOVD 16(R22), R1
	MUL_WORD_N()
	MOVD 24(R22), R1
	MUL_WORD_N()
	ADD  R20<<1, R19, R0
	ADD  R20, R0, R0
	STP  (R6, R7), 0(R0)
	STP  (R8, R9), 16(R0)

	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	FMOVD F8, R6
	FMOVD F9, R7
	FMOVD F10, R8
	FMOVD F11, R9
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 0(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 16(R19)

	MOVD 0(R22), R1
	MUL_WORD_0()
	MOVD 8(R22), R1
	MUL_WORD_N()
	MOVD 16(R22), R1
	MUL_WORD_N()
	MOVD 24(R22), R1
	MUL_WORD_N()
	ADD  R20, R19, R0
	STP  (R6, R7), 0(R0)
	STP  (R8, R9), 16(R0)

	ADD  $32, R19
	ADD  $32, R21
	ADD  $32, R22
	SUBS $1, R17
	BNE  difR4BlkInner

difR4BlkNext:
	// R19 has advanced by q*32 = strideBytes; advance by 3*strideBytes to next block.
	ADD  R20<<1, R19, R19
	ADD  R20, R19, R19
	FMOVD F19, R0
	SUBS $1, R0
	FMOVD R0, F19
	BNE  difR4BlkOuter

difR4BlkDone:
	RET

// func difStage4LazyAsm(a, tw *fr.Element, n int)
// Applies the m=4 DIF stage to all n/8 consecutive 8-element blocks in a[0..n-1].
// tw points to [1, w1, w2, w3] (4 elements). All inputs and outputs are in [0, 2q).
TEXT ·difStage4LazyAsm(SB), NOFRAME|NOSPLIT, $0-24
	MOVD a+0(FP), R19
	MOVD tw+8(FP), R21
	MOVD n+16(FP), R22
	LSR  $3, R22
	CBZ  R22, difStage4Done

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frModulus2+0(SB), (R23, R24)
	LDP  ·frModulus2+16(SB), (R25, R26)

difStage4Loop:
	// i = 0: (a[0], a[4])
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  128(R19), (R6, R7)
	LDP  144(R19), (R8, R9)
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	STP  (R2, R3), 128(R19)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 144(R19)
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 0(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 16(R19)

	// i = 1: (a[1], a[5]) with tw[1] at 32(R21)
	LDP  32(R19), (R2, R3)
	LDP  48(R19), (R4, R5)
	LDP  160(R19), (R6, R7)
	LDP  176(R19), (R8, R9)
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 32(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 48(R19)
	MOVD 32(R21), R1
	MUL_WORD_0()
	MOVD 40(R21), R1
	MUL_WORD_N()
	MOVD 48(R21), R1
	MUL_WORD_N()
	MOVD 56(R21), R1
	MUL_WORD_N()
	STP  (R6, R7), 160(R19)
	STP  (R8, R9), 176(R19)

	// i = 2: (a[2], a[6]) with tw[2] at 64(R21)
	LDP  64(R19), (R2, R3)
	LDP  80(R19), (R4, R5)
	LDP  192(R19), (R6, R7)
	LDP  208(R19), (R8, R9)
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 64(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 80(R19)
	MOVD 64(R21), R1
	MUL_WORD_0()
	MOVD 72(R21), R1
	MUL_WORD_N()
	MOVD 80(R21), R1
	MUL_WORD_N()
	MOVD 88(R21), R1
	MUL_WORD_N()
	STP  (R6, R7), 192(R19)
	STP  (R8, R9), 208(R19)

	// i = 3: (a[3], a[7]) with tw[3] at 96(R21)
	LDP  96(R19), (R2, R3)
	LDP  112(R19), (R4, R5)
	LDP  224(R19), (R6, R7)
	LDP  240(R19), (R8, R9)
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 96(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 112(R19)
	MOVD 96(R21), R1
	MUL_WORD_0()
	MOVD 104(R21), R1
	MUL_WORD_N()
	MOVD 112(R21), R1
	MUL_WORD_N()
	MOVD 120(R21), R1
	MUL_WORD_N()
	STP  (R6, R7), 224(R19)
	STP  (R8, R9), 240(R19)

	ADD  $256, R19
	SUBS $1, R22
	BNE  difStage4Loop

difStage4Done:
	RET

// func difLastTwoStagesReduceAsm(a, w4 *fr.Element, n int)
// Applies the bottom two DIF stages (m=2 with twiddle *w4, then m=1) to all
// n/4 consecutive 4-element blocks of a[0..n-1], and reduces all outputs to
// canonical [0, q).
// Precondition: a[i] < 2q, *w4 < q, n is a multiple of 4.
TEXT ·difLastTwoStagesReduceAsm(SB), NOFRAME|NOSPLIT, $0-24
	MOVD a+0(FP), R19
	MOVD w4+8(FP), R21
	MOVD n+16(FP), R22
	LSR  $2, R22
	CBZ  R22, difLast2Done

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frModulus2+0(SB), (R23, R24)
	LDP  ·frModulus2+16(SB), (R25, R26)

difLast2Loop:
	// --- Stage m=2, pair 1: (a[1], a[3]) -> t1 (stored in a[1]), t3 (stored in a[3]), both canonical [0, q)
	LDP  32(R19), (R2, R3)
	LDP  48(R19), (R4, R5)
	LDP  96(R19), (R6, R7)
	LDP  112(R19), (R8, R9)

	// sum1 = a[1] + a[3] < 4q -> reduce mod 2q -> reduce mod q
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12

	// diff1 = a[1] - a[3] + 2q < 4q
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5

	// sum1 mod 2q
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	// sum1 mod q -> store to a[1]
	SUBS R13, R0, R6
	SBCS R14, R1, R7
	SBCS R15, R10, R8
	SBCS R16, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 32(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 48(R19)

	// t3 = montMulLazy(diff1, *w4) < 2q -> reduce mod q -> store to a[3]
	MOVD 0(R21), R1
	MUL_WORD_0()
	MOVD 8(R21), R1
	MUL_WORD_N()
	MOVD 16(R21), R1
	MUL_WORD_N()
	MOVD 24(R21), R1
	MUL_WORD_N()
	SUBS R13, R6, R0
	SBCS R14, R7, R1
	SBCS R15, R8, R10
	SBCS R16, R9, R12
	CSEL CS, R0, R6, R6
	CSEL CS, R1, R7, R7
	STP  (R6, R7), 96(R19)
	CSEL CS, R10, R8, R8
	CSEL CS, R12, R9, R9
	STP  (R8, R9), 112(R19)

	// --- Stage m=2, pair 0: (a[0], a[2]) -> t0 (in R0,R1,R10,R12), t2 (in R2,R3,R4,R5), both canonical [0, q)
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  64(R19), (R6, R7)
	LDP  80(R19), (R8, R9)

	// sum0 = a[0] + a[2] < 4q
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12

	// diff0 = (a[0] - a[2]) mod 2q -> mod q -> keep in R2..R5
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R23, R6
	CSEL CS, ZR, R24, R7
	CSEL CS, ZR, R25, R8
	CSEL CS, ZR, R26, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	SUBS R13, R2, R6
	SBCS R14, R3, R7
	SBCS R15, R4, R8
	SBCS R16, R5, R9
	CSEL CS, R6, R2, R2
	CSEL CS, R7, R3, R3
	CSEL CS, R8, R4, R4
	CSEL CS, R9, R5, R5

	// sum0 mod 2q -> mod q -> keep in R0, R1, R10, R12
	SUBS R23, R0, R6
	SBCS R24, R1, R7
	SBCS R25, R10, R8
	SBCS R26, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	SUBS R13, R0, R6
	SBCS R14, R1, R7
	SBCS R15, R10, R8
	SBCS R16, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12

	// --- Stage m=1, pair 1: (t2 in R2..R5, t3 at a[3]) -> canonical (a[2], a[3])
	// Save t0 (R0,R1,R10,R12) temporarily to a[0] so we have full scratch regs
	STP  (R0, R1), 0(R19)
	STP  (R10, R12), 16(R19)

	LDP  96(R19), (R6, R7)
	LDP  112(R19), (R8, R9)
	// a[2] = (t2 + t3) mod q
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	// a[3] = (t2 - t3) mod q
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R13, R6
	CSEL CS, ZR, R14, R7
	CSEL CS, ZR, R15, R8
	CSEL CS, ZR, R16, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	STP  (R2, R3), 96(R19)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 112(R19)
	SUBS R13, R0, R6
	SBCS R14, R1, R7
	SBCS R15, R10, R8
	SBCS R16, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 64(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 80(R19)

	// --- Stage m=1, pair 0: (t0 at a[0], t1 at a[1]) -> canonical (a[0], a[1])
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  32(R19), (R6, R7)
	LDP  48(R19), (R8, R9)
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R13, R6
	CSEL CS, ZR, R14, R7
	CSEL CS, ZR, R15, R8
	CSEL CS, ZR, R16, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	STP  (R2, R3), 32(R19)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 48(R19)
	SUBS R13, R0, R6
	SBCS R14, R1, R7
	SBCS R15, R10, R8
	SBCS R16, R12, R9
	CSEL CS, R6, R0, R0
	CSEL CS, R7, R1, R1
	STP  (R0, R1), 0(R19)
	CSEL CS, R8, R10, R10
	CSEL CS, R9, R12, R12
	STP  (R10, R12), 16(R19)

	ADD  $128, R19
	SUBS $1, R22
	BNE  difLast2Loop

difLast2Done:
	RET

// func subVecInPlaceAsm(dst, src *fr.Element, n int)
// Computes dst[i] = (dst[i] - src[i]) mod q for 0 <= i < n.
TEXT ·subVecInPlaceAsm(SB), NOFRAME|NOSPLIT, $0-24
	MOVD dst+0(FP), R19
	MOVD src+8(FP), R20
	MOVD n+16(FP), R22
	CBZ  R22, subVecDone

	LDP ·frModulus+0(SB), (R13, R14)
	LDP ·frModulus+16(SB), (R15, R16)

subVecLoop:
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  0(R20), (R6, R7)
	LDP  16(R20), (R8, R9)
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R13, R6
	CSEL CS, ZR, R14, R7
	CSEL CS, ZR, R15, R8
	CSEL CS, ZR, R16, R9
	ADDS R2, R6, R2
	ADCS R3, R7, R3
	STP  (R2, R3), 0(R19)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 16(R19)

	ADD  $32, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  subVecLoop

subVecDone:
	RET

// func addScaledVecAsm(dst, src, scalar *fr.Element, n int)
// Computes dst[i] = (dst[i] + (*scalar) * src[i]) mod q for 0 <= i < n.
// Precondition: dst[i], src[i], *scalar < q.
TEXT ·addScaledVecAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD dst+0(FP), R19
	MOVD src+8(FP), R20
	MOVD scalar+16(FP), R21
	MOVD n+24(FP), R22
	CBZ  R22, addScaledDone

	LDP  0(R21), (R23, R24)
	LDP  16(R21), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

addScaledLoop:
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	MOVD R23, R1
	MUL_WORD_0()
	MOVD R24, R1
	MUL_WORD_N()
	MOVD R25, R1
	MUL_WORD_N()
	MOVD R26, R1
	MUL_WORD_N()
	// R6..R9 = montMulLazy(src[i], scalar) < 2q. Reduce to < q first so dst+prod < 2q.
	SUBS R13, R6, R0
	SBCS R14, R7, R1
	SBCS R15, R8, R10
	SBCS R16, R9, R12
	CSEL CS, R0, R6, R6
	CSEL CS, R1, R7, R7
	CSEL CS, R10, R8, R8
	CSEL CS, R12, R9, R9

	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	SUBS R13, R6, R0
	SBCS R14, R7, R1
	SBCS R15, R8, R10
	SBCS R16, R9, R12
	CSEL CS, R0, R6, R6
	CSEL CS, R1, R7, R7
	STP  (R6, R7), 0(R19)
	CSEL CS, R10, R8, R8
	CSEL CS, R12, R9, R9
	STP  (R8, R9), 16(R19)

	ADD  $32, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  addScaledLoop

addScaledDone:
	RET

// Unreduced 4x1 MAC into 8-limb R8..R15 (used when total sum < 2^512, e.g. < 27*q^2).
// Clobbers R0, R7.
#define MAC8_LIMB_0(bj) \
	MUL   R2, bj, R0   \
	ADDS  R0, R8, R8   \
	MUL   R3, bj, R0   \
	ADCS  R0, R9, R9   \
	MUL   R4, bj, R0   \
	ADCS  R0, R10, R10 \
	MUL   R5, bj, R0   \
	ADCS  R0, R11, R11 \
	ADCS  ZR, R12, R12 \
	ADC   ZR, ZR, R7   \
	UMULH R2, bj, R0   \
	ADDS  R0, R9, R9   \
	UMULH R3, bj, R0   \
	ADCS  R0, R10, R10 \
	UMULH R4, bj, R0   \
	ADCS  R0, R11, R11 \
	UMULH R5, bj, R0   \
	ADCS  R0, R12, R12 \
	ADCS  R7, R13, R13 \
	ADCS  ZR, R14, R14 \
	ADC   ZR, R15, R15

#define MAC8_LIMB_1(bj) \
	MUL   R2, bj, R0   \
	ADDS  R0, R9, R9   \
	MUL   R3, bj, R0   \
	ADCS  R0, R10, R10 \
	MUL   R4, bj, R0   \
	ADCS  R0, R11, R11 \
	MUL   R5, bj, R0   \
	ADCS  R0, R12, R12 \
	ADCS  ZR, R13, R13 \
	ADC   ZR, ZR, R7   \
	UMULH R2, bj, R0   \
	ADDS  R0, R10, R10 \
	UMULH R3, bj, R0   \
	ADCS  R0, R11, R11 \
	UMULH R4, bj, R0   \
	ADCS  R0, R12, R12 \
	UMULH R5, bj, R0   \
	ADCS  R0, R13, R13 \
	ADCS  R7, R14, R14 \
	ADC   ZR, R15, R15

#define MAC8_LIMB_2(bj) \
	MUL   R2, bj, R0   \
	ADDS  R0, R10, R10 \
	MUL   R3, bj, R0   \
	ADCS  R0, R11, R11 \
	MUL   R4, bj, R0   \
	ADCS  R0, R12, R12 \
	MUL   R5, bj, R0   \
	ADCS  R0, R13, R13 \
	ADCS  ZR, R14, R14 \
	ADC   ZR, ZR, R7   \
	UMULH R2, bj, R0   \
	ADDS  R0, R11, R11 \
	UMULH R3, bj, R0   \
	ADCS  R0, R12, R12 \
	UMULH R4, bj, R0   \
	ADCS  R0, R13, R13 \
	UMULH R5, bj, R0   \
	ADCS  R0, R14, R14 \
	ADC   R7, R15, R15

#define MAC8_LIMB_3(bj) \
	MUL   R2, bj, R0   \
	ADDS  R0, R11, R11 \
	MUL   R3, bj, R0   \
	ADCS  R0, R12, R12 \
	MUL   R4, bj, R0   \
	ADCS  R0, R13, R13 \
	MUL   R5, bj, R0   \
	ADCS  R0, R14, R14 \
	ADC   ZR, R15, R15 \
	UMULH R2, bj, R0   \
	ADDS  R0, R12, R12 \
	UMULH R3, bj, R0   \
	ADCS  R0, R13, R13 \
	UMULH R4, bj, R0   \
	ADCS  R0, R14, R14 \
	UMULH R5, bj, R0   \
	ADC   R0, R15, R15

// func addScaledVec2Asm(dst, s0, c0, s1, c1 *fr.Element, n int)
// Computes dst[i] = (dst[i] + (*c0)*s0[i] + (*c1)*s1[i]) mod q for 0 <= i < n,
// accumulating both products unreduced in 512 bits with a single Montgomery reduction.
TEXT ·addScaledVec2Asm(SB), NOFRAME|NOSPLIT, $0-48
	MOVD dst+0(FP), R19
	MOVD s0+8(FP), R20
	MOVD c0+16(FP), R0
	MOVD s1+24(FP), R21
	MOVD c1+32(FP), R1
	MOVD n+40(FP), R22
	CBZ  R22, addScaled2Done

	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	FMOVD R2, F0
	FMOVD R3, F1
	FMOVD R4, F2
	FMOVD R5, F3

	LDP  0(R1), (R2, R3)
	LDP  16(R1), (R4, R5)
	FMOVD R2, F4
	FMOVD R3, F5
	FMOVD R4, F6
	FMOVD R5, F7

	LDP  ·frModulus+0(SB), (R2, R3)
	LDP  ·frModulus+16(SB), (R4, R5)
	FMOVD R2, F8
	FMOVD R3, F9
	FMOVD R4, F10
	FMOVD R5, F11

	MOVD $QINVNEG, R16

addScaled2Loop:
	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15

	// R8..R15 += s0[i] * c0
	LDP   0(R20), (R2, R3)
	LDP   16(R20), (R4, R5)
	FMOVD F0, R23
	FMOVD F1, R24
	FMOVD F2, R25
	FMOVD F3, R26
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	// R8..R15 += s1[i] * c1
	LDP   0(R21), (R2, R3)
	LDP   16(R21), (R4, R5)
	FMOVD F4, R23
	FMOVD F5, R24
	FMOVD F6, R25
	FMOVD F7, R26
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	// Single 4-step Montgomery reduction on R8..R15 -> R12..R15 < 2q
	// Since R8 + R2*m == 0 mod 2^64, carry out of low word is (R8 != 0),
	// computed via CMP $1, R8 without MUL R2, R6, R0.
	FMOVD F8, R2
	FMOVD F9, R3
	FMOVD F10, R4
	FMOVD F11, R5
	MUL   R8, R16, R6
	CMP   $1, R8
	MUL   R3, R6, R0
	ADCS  R0, R9, R9
	MUL   R4, R6, R0
	ADCS  R0, R10, R10
	MUL   R5, R6, R0
	ADCS  R0, R11, R11
	ADCS  ZR, R12, R12
	ADC   ZR, ZR, R7
	UMULH R2, R6, R0
	ADDS  R0, R9, R9
	UMULH R3, R6, R0
	ADCS  R0, R10, R10
	UMULH R4, R6, R0
	ADCS  R0, R11, R11
	UMULH R5, R6, R0
	ADCS  R0, R12, R12
	ADCS  R7, R13, R13
	ADCS  ZR, R14, R14
	ADC   ZR, R15, R15

	MUL   R9, R16, R6
	CMP   $1, R9
	MUL   R3, R6, R0
	ADCS  R0, R10, R10
	MUL   R4, R6, R0
	ADCS  R0, R11, R11
	MUL   R5, R6, R0
	ADCS  R0, R12, R12
	ADCS  ZR, R13, R13
	ADC   ZR, ZR, R7
	UMULH R2, R6, R0
	ADDS  R0, R10, R10
	UMULH R3, R6, R0
	ADCS  R0, R11, R11
	UMULH R4, R6, R0
	ADCS  R0, R12, R12
	UMULH R5, R6, R0
	ADCS  R0, R13, R13
	ADCS  R7, R14, R14
	ADC   ZR, R15, R15

	MUL   R10, R16, R6
	CMP   $1, R10
	MUL   R3, R6, R0
	ADCS  R0, R11, R11
	MUL   R4, R6, R0
	ADCS  R0, R12, R12
	MUL   R5, R6, R0
	ADCS  R0, R13, R13
	ADCS  ZR, R14, R14
	ADC   ZR, ZR, R7
	UMULH R2, R6, R0
	ADDS  R0, R11, R11
	UMULH R3, R6, R0
	ADCS  R0, R12, R12
	UMULH R4, R6, R0
	ADCS  R0, R13, R13
	UMULH R5, R6, R0
	ADCS  R0, R14, R14
	ADC   R7, R15, R15

	MUL   R11, R16, R6
	CMP   $1, R11
	MUL   R3, R6, R0
	ADCS  R0, R12, R12
	MUL   R4, R6, R0
	ADCS  R0, R13, R13
	MUL   R5, R6, R0
	ADCS  R0, R14, R14
	ADC   ZR, R15, R15
	UMULH R2, R6, R0
	ADDS  R0, R12, R12
	UMULH R3, R6, R0
	ADCS  R0, R13, R13
	UMULH R4, R6, R0
	ADCS  R0, R14, R14
	UMULH R5, R6, R0
	ADC   R0, R15, R15

	// Reduce R12..R15 to [0, q)
	SUBS R2, R12, R6
	SBCS R3, R13, R7
	SBCS R4, R14, R8
	SBCS R5, R15, R9
	CSEL CS, R6, R12, R12
	CSEL CS, R7, R13, R13
	CSEL CS, R8, R14, R14
	CSEL CS, R9, R15, R15

	// dst[i] = (dst[i] + prod) mod q
	LDP  0(R19), (R6, R7)
	LDP  16(R19), (R8, R9)
	ADDS R6, R12, R12
	ADCS R7, R13, R13
	ADCS R8, R14, R14
	ADC  R9, R15, R15
	SUBS R2, R12, R6
	SBCS R3, R13, R7
	SBCS R4, R14, R8
	SBCS R5, R15, R9
	CSEL CS, R6, R12, R12
	CSEL CS, R7, R13, R13
	STP  (R12, R13), 0(R19)
	CSEL CS, R8, R14, R14
	CSEL CS, R9, R15, R15
	STP  (R14, R15), 16(R19)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	SUBS $1, R22
	BNE  addScaled2Loop

addScaled2Done:
	RET

// SUB_MOD_Q computes d = (d - s) mod q using R0, R1, R10, R12 as scratch.
// Precondition: R13..R16 = q0..q3, d, s < q.
#define SUB_MOD_Q(d0, d1, d2, d3, s0, s1, s2, s3) \
	SUBS s0, d0, d0 \
	SBCS s1, d1, d1 \
	SBCS s2, d2, d2 \
	SBCS s3, d3, d3 \
	CSEL CS, ZR, R13, R0  \
	CSEL CS, ZR, R14, R1  \
	CSEL CS, ZR, R15, R10 \
	CSEL CS, ZR, R16, R12 \
	ADDS R0, d0, d0  \
	ADCS R1, d1, d1  \
	ADCS R10, d2, d2 \
	ADC  R12, d3, d3

// func subBottom3StagesAsm(a *fr.Element, n int)
// Performs the bottom 3 hypercube-to-monomial subtraction stages (h=4, 2, 1)
// in registers on each 8-element block of a[0..n-1].
// Precondition: n >= 0, n % 8 == 0, a[i] < q.
TEXT ·subBottom3StagesAsm(SB), NOFRAME|NOSPLIT, $0-16
	MOVD a+0(FP), R19
	MOVD n+8(FP), R22
	LSR  $3, R22, R22
	CBZ  R22, subBottom3Done

	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

subBottom3Loop:
	// --- First 4 elements b[0..3]: apply h=1 then h=2, keep results in F0..F15 ---
	LDP   0(R19), (R2, R3)
	LDP   16(R19), (R4, R5)
	LDP   32(R19), (R6, R7)
	LDP   48(R19), (R8, R9)
	SUB_MOD_Q(R6, R7, R8, R9, R2, R3, R4, R5)
	STP   (R6, R7), 32(R19)
	STP   (R8, R9), 48(R19)
	FMOVD R2, F0
	FMOVD R3, F1
	FMOVD R4, F2
	FMOVD R5, F3
	FMOVD R6, F4
	FMOVD R7, F5
	FMOVD R8, F6
	FMOVD R9, F7

	LDP   64(R19), (R2, R3)
	LDP   80(R19), (R4, R5)
	LDP   96(R19), (R6, R7)
	LDP   112(R19), (R8, R9)
	SUB_MOD_Q(R6, R7, R8, R9, R2, R3, R4, R5)
	FMOVD F0, R20
	FMOVD F1, R21
	FMOVD F2, R23
	FMOVD F3, R24
	SUB_MOD_Q(R2, R3, R4, R5, R20, R21, R23, R24)
	STP   (R2, R3), 64(R19)
	STP   (R4, R5), 80(R19)
	FMOVD R2, F8
	FMOVD R3, F9
	FMOVD R4, F10
	FMOVD R5, F11

	FMOVD F4, R20
	FMOVD F5, R21
	FMOVD F6, R23
	FMOVD F7, R24
	SUB_MOD_Q(R6, R7, R8, R9, R20, R21, R23, R24)
	STP   (R6, R7), 96(R19)
	STP   (R8, R9), 112(R19)
	FMOVD R6, F12
	FMOVD R7, F13
	FMOVD R8, F14
	FMOVD R9, F15

	// --- Next 4 elements b[4..7]: apply h=1, h=2, and h=4 (subtract F0..F15) ---
	LDP   128(R19), (R2, R3)
	LDP   144(R19), (R4, R5)
	LDP   160(R19), (R6, R7)
	LDP   176(R19), (R8, R9)
	SUB_MOD_Q(R6, R7, R8, R9, R2, R3, R4, R5)
	FMOVD R2, F16
	FMOVD R3, F17
	FMOVD R4, F18
	FMOVD R5, F19
	FMOVD R6, F20
	FMOVD R7, F21
	FMOVD R8, F22
	FMOVD R9, F23

	FMOVD F0, R20
	FMOVD F1, R21
	FMOVD F2, R23
	FMOVD F3, R24
	SUB_MOD_Q(R2, R3, R4, R5, R20, R21, R23, R24)
	STP   (R2, R3), 128(R19)
	STP   (R4, R5), 144(R19)

	FMOVD F4, R20
	FMOVD F5, R21
	FMOVD F6, R23
	FMOVD F7, R24
	SUB_MOD_Q(R6, R7, R8, R9, R20, R21, R23, R24)
	STP   (R6, R7), 160(R19)
	STP   (R8, R9), 176(R19)

	LDP   192(R19), (R2, R3)
	LDP   208(R19), (R4, R5)
	LDP   224(R19), (R6, R7)
	LDP   240(R19), (R8, R9)
	SUB_MOD_Q(R6, R7, R8, R9, R2, R3, R4, R5)

	FMOVD F16, R20
	FMOVD F17, R21
	FMOVD F18, R23
	FMOVD F19, R24
	SUB_MOD_Q(R2, R3, R4, R5, R20, R21, R23, R24)
	FMOVD F8, R20
	FMOVD F9, R21
	FMOVD F10, R23
	FMOVD F11, R24
	SUB_MOD_Q(R2, R3, R4, R5, R20, R21, R23, R24)
	STP   (R2, R3), 192(R19)
	STP   (R4, R5), 208(R19)

	FMOVD F20, R20
	FMOVD F21, R21
	FMOVD F22, R23
	FMOVD F23, R24
	SUB_MOD_Q(R6, R7, R8, R9, R20, R21, R23, R24)
	FMOVD F12, R20
	FMOVD F13, R21
	FMOVD F14, R23
	FMOVD F15, R24
	SUB_MOD_Q(R6, R7, R8, R9, R20, R21, R23, R24)
	STP   (R6, R7), 224(R19)
	STP   (R8, R9), 240(R19)

	ADD  $256, R19
	SUBS $1, R22
	BNE  subBottom3Loop

subBottom3Done:
	RET

