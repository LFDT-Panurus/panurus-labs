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
	MUL   R13, R12, R0 \
	ADDS  R0, R6, R6   \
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
	UMULH R2, R1, R0   \
	ADDS  R0, R7, R7   \
	UMULH R3, R1, R0   \
	ADCS  R0, R8, R8   \
	UMULH R4, R1, R0   \
	ADCS  R0, R9, R9   \
	UMULH R5, R1, R0   \
	ADC   R0, ZR, R10  \
	MUL   R6, R11, R12 \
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

// func mulByConstLazyAsm(a *fr.Element, c *fr.Element, n int)
// Computes a[i] = montMulLazy(a[i], *c) < 2q for 0 <= i < n.
// Precondition: a[i] < 4q, *c < q, n > 0.
TEXT ·mulByConstLazyAsm(SB), NOFRAME|NOSPLIT, $0-24
	MOVD a+0(FP), R19
	MOVD c+8(FP), R20
	MOVD n+16(FP), R22
	CBZ  R22, mulConstDone

	LDP  0(R20), (R23, R24)
	LDP  16(R20), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

mulConstLoop:
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	MOVD R23, R1
	MUL_WORD_0()
	MOVD R24, R1
	MUL_WORD_N()
	MOVD R25, R1
	MUL_WORD_N()
	MOVD R26, R1
	MUL_WORD_N()
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $32, R19
	SUBS $1, R22
	BNE  mulConstLoop

mulConstDone:
	RET

// func difStageLazyAsm(a, b, tw *fr.Element, m int)
// Computes one fused lazy DIF stage of half-size m >= 1:
//   i = 0:      a[0], b[0] = (a[0]+b[0]) mod 2q, (a[0]-b[0]) mod 2q
//   1 <= i < m: a[i] = (a[i]+b[i]) mod 2q
//               b[i] = montMulLazy(a[i] - b[i] + 2q, tw[i]) < 2q
// Precondition: a[i], b[i] < 2q, tw[i] < q, m >= 1.
TEXT ·difStageLazyAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD a+0(FP), R19
	MOVD b+8(FP), R20
	MOVD tw+16(FP), R21
	MOVD m+24(FP), R22
	CBZ  R22, difStageDone

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frModulus2+0(SB), (R23, R24)
	LDP  ·frModulus2+16(SB), (R25, R26)

	// i = 0: tw[0] == 1, no multiplication needed; keep both outputs in [0, 2q).
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  0(R20), (R6, R7)
	LDP  16(R20), (R8, R9)

	// sum = a[0] + b[0]
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12

	// diff = a[0] - b[0]; if borrow, add 2q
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
	STP  (R2, R3), 0(R20)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 16(R20)

	// reduce sum mod 2q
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

	SUBS $1, R22
	BEQ  difStageDone
	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21

difStageLoop:
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  0(R20), (R6, R7)
	LDP  16(R20), (R8, R9)

	// sum = a[i] + b[i]
	ADDS R2, R6, R0
	ADCS R3, R7, R1
	ADCS R4, R8, R10
	ADC  R5, R9, R12

	// diff = a[i] - b[i] + 2q  (in (0, 4q), no branch/CSEL needed!)
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R23, R2, R2
	ADCS R24, R3, R3
	ADCS R25, R4, R4
	ADC  R26, R5, R5

	// reduce sum mod 2q and store to a[i]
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

	// b[i] = montMulLazy(diff, tw[i]) < 2q
	MOVD 0(R21), R1
	MUL_WORD_0()
	MOVD 8(R21), R1
	MUL_WORD_N()
	MOVD 16(R21), R1
	MUL_WORD_N()
	MOVD 24(R21), R1
	MUL_WORD_N()
	STP  (R6, R7), 0(R20)
	STP  (R8, R9), 16(R20)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	SUBS $1, R22
	BNE  difStageLoop

difStageDone:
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

// func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)
// Computes *out = (Σ_{i=0}^{n-1} a[i] * b[i]) mod q.
// Reduces each product and accumulator to [0, q) per iteration in R23..R26.
TEXT ·innerProdAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD a+0(FP), R19
	MOVD b+8(FP), R20
	MOVD n+16(FP), R22
	MOVD out+24(FP), R21

	MOVD ZR, R23
	MOVD ZR, R24
	MOVD ZR, R25
	MOVD ZR, R26
	CBZ  R22, innerProdStore

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
innerProdLoop:
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	MOVD 0(R20), R1
	MUL_WORD_0()
	MOVD 8(R20), R1
	MUL_WORD_N()
	MOVD 16(R20), R1
	MUL_WORD_N()
	MOVD 24(R20), R1
	MUL_WORD_N()

	// Reduce prod (R6..R9) to [0, q)
	SUBS R13, R6, R0
	SBCS R14, R7, R1
	SBCS R15, R8, R10
	SBCS R16, R9, R12
	CSEL CS, R0, R6, R6
	CSEL CS, R1, R7, R7
	CSEL CS, R10, R8, R8
	CSEL CS, R12, R9, R9

	// acc = (acc + prod) mod q
	ADDS R23, R6, R23
	ADCS R24, R7, R24
	ADCS R25, R8, R25
	ADC  R26, R9, R26
	SUBS R13, R23, R0
	SBCS R14, R24, R1
	SBCS R15, R25, R10
	SBCS R16, R26, R12
	CSEL CS, R0, R23, R23
	CSEL CS, R1, R24, R24
	CSEL CS, R10, R25, R25
	CSEL CS, R12, R26, R26

	ADD  $32, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  innerProdLoop

innerProdStore:
	STP (R23, R24), 0(R21)
	STP (R25, R26), 16(R21)
	RET

