/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

//go:build arm64 && !purego

#include "textflag.h"

#define QINVNEG 0xc2e1f593efffffff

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

#define REDUCE_Q(r0, r1, r2, r3) \
	SUBS R13, r0, R0  \
	SBCS R14, r1, R1  \
	SBCS R15, r2, R10 \
	SBCS R16, r3, R12 \
	CSEL CS, R0, r0, r0 \
	CSEL CS, R1, r1, r1 \
	CSEL CS, R10, r2, r2 \
	CSEL CS, R12, r3, r3

// Unreduced 4x1 multiply-accumulate macros for 576-bit (9-limb) inner products.
// Adds R2..R5 * bj into acc[k..k+4] and propagates carries up to R16 (acc[8]).
// Clobbers R0, R7.
#define MAC_LIMB_0(bj) \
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
	ADCS  ZR, R15, R15 \
	ADC   ZR, R16, R16

#define MAC_LIMB_1(bj) \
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
	ADCS  ZR, R15, R15 \
	ADC   ZR, R16, R16

#define MAC_LIMB_2(bj) \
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
	ADCS  R7, R15, R15 \
	ADC   ZR, R16, R16

#define MAC_LIMB_3(bj) \
	MUL   R2, bj, R0   \
	ADDS  R0, R11, R11 \
	MUL   R3, bj, R0   \
	ADCS  R0, R12, R12 \
	MUL   R4, bj, R0   \
	ADCS  R0, R13, R13 \
	MUL   R5, bj, R0   \
	ADCS  R0, R14, R14 \
	ADCS  ZR, R15, R15 \
	ADC   ZR, ZR, R7   \
	UMULH R2, bj, R0   \
	ADDS  R0, R12, R12 \
	UMULH R3, bj, R0   \
	ADCS  R0, R13, R13 \
	UMULH R4, bj, R0   \
	ADCS  R0, R14, R14 \
	UMULH R5, bj, R0   \
	ADCS  R0, R15, R15 \
	ADC   R7, R16, R16

// Unreduced 4x1 MAC into 8-limb R8..R15 (when total sum < 2^512, e.g. < 27*q^2).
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

// func foldAsm(lo, hi, r *fr.Element, n int)
// Computes lo[i] = (lo[i] + (*r) * (hi[i] - lo[i])) mod q for 0 <= i < n.
// Precondition: lo[i], hi[i], *r < q.
TEXT ·foldAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD lo+0(FP), R19
	MOVD hi+8(FP), R20
	MOVD r+16(FP), R21
	MOVD n+24(FP), R22
	CBZ  R22, foldDone

	LDP  0(R21), (R23, R24)
	LDP  16(R21), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

foldLoop:
	// diff = hi[i] - lo[i] + q  (in (0, 2q), safe for CIOS since < 4q)
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	LDP  0(R19), (R6, R7)
	LDP  16(R19), (R8, R9)
	FMOVD R6, F0
	FMOVD R7, F1
	FMOVD R8, F2
	FMOVD R9, F3
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R13, R2, R2
	ADCS R14, R3, R3
	ADCS R15, R4, R4
	ADC  R16, R5, R5

	// prod = montMulLazy(diff, r) < 2q -> reduce to [0, q)
	MOVD R23, R1
	MUL_WORD_0()
	MOVD R24, R1
	MUL_WORD_N()
	MOVD R25, R1
	MUL_WORD_N()
	MOVD R26, R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)

	// lo[i] = (lo[i] + prod) mod q
	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $32, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  foldLoop

foldDone:
	RET

// func foldPublicAsm(lo, hi, r *fr.Element, n int)
// Same as foldAsm, for PUBLIC (non-secret) tables: skips Montgomery
// multiplication and store whenever hi[i] == lo[i] (including 0 == 0).
TEXT ·foldPublicAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD lo+0(FP), R19
	MOVD hi+8(FP), R20
	MOVD r+16(FP), R21
	MOVD n+24(FP), R22
	CBZ  R22, foldPubDone

	LDP  0(R21), (R23, R24)
	LDP  16(R21), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

foldPubLoop:
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	LDP  0(R19), (R6, R7)
	LDP  16(R19), (R8, R9)
	EOR  R6, R2, R0
	EOR  R7, R3, R1
	ORR  R1, R0, R0
	EOR  R8, R4, R1
	ORR  R1, R0, R0
	EOR  R9, R5, R1
	ORR  R1, R0, R0
	CBZ  R0, foldPubNext

	FMOVD R6, F0
	FMOVD R7, F1
	FMOVD R8, F2
	FMOVD R9, F3
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R13, R2, R2
	ADCS R14, R3, R3
	ADCS R15, R4, R4
	ADC  R16, R5, R5

	MOVD R23, R1
	MUL_WORD_0()
	MOVD R24, R1
	MUL_WORD_N()
	MOVD R25, R1
	MUL_WORD_N()
	MOVD R26, R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)

	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

foldPubNext:
	ADD  $32, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  foldPubLoop

foldPubDone:
	RET

// func eqLevelAsm(eq, pt *fr.Element, prevLen int)
// Expands eq[0..prevLen-1] into eq[0..2*prevLen-1] in reverse order:
//   t = eq[i] * (*pt)
//   eq[2*i]   = eq[i] - t
//   eq[2*i+1] = t
// Precondition: prevLen > 0, eq[i], *pt < q.
TEXT ·eqLevelAsm(SB), NOFRAME|NOSPLIT, $0-24
	MOVD eq+0(FP), R19
	MOVD pt+8(FP), R21
	MOVD prevLen+16(FP), R22
	CBZ  R22, eqLevelDone

	LDP  0(R21), (R23, R24)
	LDP  16(R21), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

	// src = &eq[prevLen-1], dst = &eq[2*(prevLen-1)]
	SUB  $1, R22, R0
	ADD  R0<<5, R19, R20      // R20 = src = &eq[prevLen-1]
	ADD  R0<<6, R19, R19      // R19 = dst = &eq[2*(prevLen-1)]

eqLevelLoop:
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
	REDUCE_Q(R6, R7, R8, R9)
	// eq[2*i+1] = t (R6..R9)
	STP  (R6, R7), 32(R19)
	STP  (R8, R9), 48(R19)
	// eq[2*i] = eq[i] (R2..R5) - t (R6..R9) mod q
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

	SUB  $32, R20
	SUB  $64, R19
	SUBS $1, R22
	BNE  eqLevelLoop

eqLevelDone:
	RET

// func addEqLastLevelAsm(dst, sub, last *fr.Element, half int)
// For 0 <= i < half:
//   t = sub[i] * (*last)
//   dst[2*i]   += sub[i] - t
//   dst[2*i+1] += t
// Precondition: half > 0, all inputs < q.
TEXT ·addEqLastLevelAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD dst+0(FP), R19
	MOVD sub+8(FP), R20
	MOVD last+16(FP), R21
	MOVD half+24(FP), R22
	CBZ  R22, addEqLastDone

	LDP  0(R21), (R23, R24)
	LDP  16(R21), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

addEqLastLoop:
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
	REDUCE_Q(R6, R7, R8, R9)

	// diff = sub[i] - t mod q -> keep in R2..R5
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R13, R0
	CSEL CS, ZR, R14, R1
	CSEL CS, ZR, R15, R10
	CSEL CS, ZR, R16, R12
	ADDS R2, R0, R2
	ADCS R3, R1, R3
	ADCS R4, R10, R4
	ADC  R5, R12, R5

	// dst[2*i+1] = (dst[2*i+1] + t) mod q
	LDP  32(R19), (R0, R1)
	LDP  48(R19), (R10, R12)
	ADDS R0, R6, R6
	ADCS R1, R7, R7
	ADCS R10, R8, R8
	ADC  R12, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 32(R19)
	STP  (R8, R9), 48(R19)

	// dst[2*i] = (dst[2*i] + diff) mod q
	LDP  0(R19), (R6, R7)
	LDP  16(R19), (R8, R9)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $32, R20
	ADD  $64, R19
	SUBS $1, R22
	BNE  addEqLastLoop

addEqLastDone:
	RET

// func productEval2Asm(fLo, fHi, wLo, wHi *fr.Element, n int, out *fr.Element)
// Computes *out = (Σ_{i=0}^{n-1} (2*fHi[i] - fLo[i]) * (2*wHi[i] - wLo[i])) mod q
// using a 576-bit unreduced accumulator (R8..R16) and a single Montgomery reduction.
// Since 0 <= fLo, fHi, wLo, wHi < q, both (2*fHi - fLo + q) and (2*wHi - wLo + q)
// lie in (0, 3q) < 2^256, so their product is < 9q^2 < 0.322 * 2^512.
TEXT ·productEval2Asm(SB), NOSPLIT, $32-48
	// Stack locals (0(RSP)..7(RSP) holds Go's saved LR):
	//    8(RSP)..39(RSP): frModulus (q0..q3)
	MOVD fLo+0(FP), R19
	MOVD fHi+8(FP), R20
	MOVD wLo+16(FP), R21
	MOVD wHi+24(FP), R22
	MOVD n+32(FP), R17
	MOVD out+40(FP), R1

	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15
	MOVD ZR, R16
	CBZ  R17, prod2StoreZero

	LDP  ·frModulus+0(SB), (R2, R3)
	LDP  ·frModulus+16(SB), (R4, R5)
	STP  (R2, R3), 8(RSP)
	STP  (R4, R5), 24(RSP)

prod2Loop:
	// f2 = 2*fHi[i] - fLo[i] + q (< 3q) -> R2..R5
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	ADDS R2, R2, R2
	ADCS R3, R3, R3
	ADCS R4, R4, R4
	ADC  R5, R5, R5
	LDP  0(R19), (R6, R7)
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	LDP  16(R19), (R6, R7)
	SBCS R6, R4, R4
	SBC  R7, R5, R5
	LDP  8(RSP), (R6, R7)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	LDP  24(RSP), (R6, R7)
	ADCS R6, R4, R4
	ADC  R7, R5, R5

	// w2 = 2*wHi[i] - wLo[i] + q (< 3q) -> R23..R26
	LDP  0(R22), (R23, R24)
	LDP  16(R22), (R25, R26)
	ADDS R23, R23, R23
	ADCS R24, R24, R24
	ADCS R25, R25, R25
	ADC  R26, R26, R26
	LDP  0(R21), (R6, R7)
	SUBS R6, R23, R23
	SBCS R7, R24, R24
	LDP  16(R21), (R6, R7)
	SBCS R6, R25, R25
	SBC  R7, R26, R26
	LDP  8(RSP), (R6, R7)
	ADDS R6, R23, R23
	ADCS R7, R24, R24
	LDP  24(RSP), (R6, R7)
	ADCS R6, R25, R25
	ADC  R7, R26, R26

	// Unreduced 576-bit MAC: R8..R16 += f2 * w2
	MAC_LIMB_0(R23)
	MAC_LIMB_1(R24)
	MAC_LIMB_2(R25)
	MAC_LIMB_3(R26)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	ADD  $32, R22
	SUBS $1, R17
	BNE  prod2Loop

	// 4 Montgomery reduction steps on R8..R16 -> S' = (R12..R15) + R16 * 2^256
	MOVD out+40(FP), R22
	MOVD $QINVNEG, R1
	LDP  ·frModulus+0(SB), (R2, R3)
	LDP  ·frModulus+16(SB), (R4, R5)
	MUL  R8, R1, R6
	MAC_LIMB_0(R6)
	MUL  R9, R1, R6
	MAC_LIMB_1(R6)
	MUL  R10, R1, R6
	MAC_LIMB_2(R6)
	MUL  R11, R1, R6
	MAC_LIMB_3(R6)

prod2ReduceLo:
	SUBS R2, R12, R0
	SBCS R3, R13, R6
	SBCS R4, R14, R7
	SBCS R5, R15, R8
	BCC  prod2ReduceLoDone
	MOVD R0, R12
	MOVD R6, R13
	MOVD R7, R14
	MOVD R8, R15
	B    prod2ReduceLo

prod2ReduceLoDone:
	CBNZ R16, prod2AddHi
	STP  (R12, R13), 0(R22)
	STP  (R14, R15), 16(R22)
	RET

prod2AddHi:
	MOVD R12, R19
	MOVD R13, R20
	MOVD R14, R23
	MOVD R15, R24
	MOVD R16, R25
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frR2+0(SB), (R2, R3)
	LDP  ·frR2+16(SB), (R4, R5)
	MOVD R25, R1
	MUL_WORD_0()
	MOVD ZR, R1
	MUL_WORD_N()
	MUL_WORD_N()
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R19, R6, R6
	ADCS R20, R7, R7
	ADCS R23, R8, R8
	ADC  R24, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R22)
	STP  (R8, R9), 16(R22)
	RET

prod2StoreZero:
	STP (ZR, ZR), 0(R1)
	STP (ZR, ZR), 16(R1)
	RET

// func productEval12Asm(fLo, fHi, wLo, wHi *fr.Element, n int, s1, s2 *fr.Element)
// Computes in a single L1D-friendly pass:
//   *s1 = (Σ_{i=0}^{n-1} fHi[i] * wHi[i]) mod q
//   *s2 = (Σ_{i=0}^{n-1} (2*fHi[i] - fLo[i]) * (2*wHi[i] - wLo[i])) mod q
// Uses two 576-bit unreduced accumulators (R8..R16 / F0..F8 for s1, F9..F17 for s2)
// reduced once each at loop exit (zero stack frame).
TEXT ·productEval12Asm(SB), NOFRAME|NOSPLIT, $0-56
	MOVD fLo+0(FP), R19
	MOVD fHi+8(FP), R20
	MOVD wLo+16(FP), R21
	MOVD wHi+24(FP), R22
	MOVD n+32(FP), R17
	CBZ  R17, prod12StoreZero

	// Initialize s1 in R8..R16 and s2 in F9..F17 to 0.
	MOVD  ZR, R8
	MOVD  ZR, R9
	MOVD  ZR, R10
	MOVD  ZR, R11
	MOVD  ZR, R12
	MOVD  ZR, R13
	MOVD  ZR, R14
	MOVD  ZR, R15
	MOVD  ZR, R16
	FMOVD ZR, F9
	FMOVD ZR, F10
	FMOVD ZR, F11
	FMOVD ZR, F12
	FMOVD ZR, F13
	FMOVD ZR, F14
	FMOVD ZR, F15
	FMOVD ZR, F16
	FMOVD ZR, F17

	// Load modulus q0..q3 into F18..F21.
	LDP   ·frModulus+0(SB), (R2, R3)
	LDP   ·frModulus+16(SB), (R4, R5)
	FMOVD R2, F18
	FMOVD R3, F19
	FMOVD R4, F20
	FMOVD R5, F21

prod12Loop:
	// Load fHi[i] -> R2..R5 and wHi[i] -> R23..R26
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	LDP  0(R22), (R23, R24)
	LDP  16(R22), (R25, R26)

	// s1 (R8..R16) += fHi[i] * wHi[i]
	MAC_LIMB_0(R23)
	MAC_LIMB_1(R24)
	MAC_LIMB_2(R25)
	MAC_LIMB_3(R26)

	// Save s1 -> F0..F8 and load s2 <- F9..F17
	FMOVD R8, F0
	FMOVD R9, F1
	FMOVD R10, F2
	FMOVD R11, F3
	FMOVD R12, F4
	FMOVD R13, F5
	FMOVD R14, F6
	FMOVD R15, F7
	FMOVD R16, F8
	FMOVD F9, R8
	FMOVD F10, R9
	FMOVD F11, R10
	FMOVD F12, R11
	FMOVD F13, R12
	FMOVD F14, R13
	FMOVD F15, R14
	FMOVD F16, R15
	FMOVD F17, R16

	// f2 = 2*fHi[i] - fLo[i] + q (< 3q) -> R2..R5
	ADDS  R2, R2, R2
	ADCS  R3, R3, R3
	ADCS  R4, R4, R4
	ADC   R5, R5, R5
	LDP   0(R19), (R6, R7)
	SUBS  R6, R2, R2
	SBCS  R7, R3, R3
	LDP   16(R19), (R6, R7)
	SBCS  R6, R4, R4
	SBC   R7, R5, R5
	FMOVD F18, R6
	FMOVD F19, R7
	ADDS  R6, R2, R2
	ADCS  R7, R3, R3
	FMOVD F20, R6
	FMOVD F21, R7
	ADCS  R6, R4, R4
	ADC   R7, R5, R5

	// w2 = 2*wHi[i] - wLo[i] + q (< 3q) -> R23..R26
	ADDS  R23, R23, R23
	ADCS  R24, R24, R24
	ADCS  R25, R25, R25
	ADC   R26, R26, R26
	LDP   0(R21), (R6, R7)
	SUBS  R6, R23, R23
	SBCS  R7, R24, R24
	LDP   16(R21), (R6, R7)
	SBCS  R6, R25, R25
	SBC   R7, R26, R26
	FMOVD F18, R6
	FMOVD F19, R7
	ADDS  R6, R23, R23
	ADCS  R7, R24, R24
	FMOVD F20, R6
	FMOVD F21, R7
	ADCS  R6, R25, R25
	ADC   R7, R26, R26

	// s2 (R8..R16) += f2 * w2
	MAC_LIMB_0(R23)
	MAC_LIMB_1(R24)
	MAC_LIMB_2(R25)
	MAC_LIMB_3(R26)

	// Save s2 -> F9..F17 and load s1 <- F0..F8
	FMOVD R8, F9
	FMOVD R9, F10
	FMOVD R10, F11
	FMOVD R11, F12
	FMOVD R12, F13
	FMOVD R13, F14
	FMOVD R14, F15
	FMOVD R15, F16
	FMOVD R16, F17
	FMOVD F0, R8
	FMOVD F1, R9
	FMOVD F2, R10
	FMOVD F3, R11
	FMOVD F4, R12
	FMOVD F5, R13
	FMOVD F6, R14
	FMOVD F7, R15
	FMOVD F8, R16

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	ADD  $32, R22
	SUBS $1, R17
	BNE  prod12Loop

	// --- Final reduction of s1 (already in R8..R16) -> *s1 ---
	MOVD  s1+40(FP), R22
	MOVD  $QINVNEG, R1
	FMOVD F18, R2
	FMOVD F19, R3
	FMOVD F20, R4
	FMOVD F21, R5
	MUL   R8, R1, R6
	MAC_LIMB_0(R6)
	MUL   R9, R1, R6
	MAC_LIMB_1(R6)
	MUL   R10, R1, R6
	MAC_LIMB_2(R6)
	MUL   R11, R1, R6
	MAC_LIMB_3(R6)

prod12Red1Lo:
	SUBS R2, R12, R0
	SBCS R3, R13, R6
	SBCS R4, R14, R7
	SBCS R5, R15, R8
	BCC  prod12Red1LoDone
	MOVD R0, R12
	MOVD R6, R13
	MOVD R7, R14
	MOVD R8, R15
	B    prod12Red1Lo

prod12Red1LoDone:
	CBNZ R16, prod12Red1Hi
	STP  (R12, R13), 0(R22)
	STP  (R14, R15), 16(R22)
	B    prod12Red2

prod12Red1Hi:
	MOVD R12, R19
	MOVD R13, R20
	MOVD R14, R23
	MOVD R15, R24
	MOVD R16, R25
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frR2+0(SB), (R2, R3)
	LDP  ·frR2+16(SB), (R4, R5)
	MOVD R25, R1
	MUL_WORD_0()
	MOVD ZR, R1
	MUL_WORD_N()
	MUL_WORD_N()
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R19, R6, R6
	ADCS R20, R7, R7
	ADCS R23, R8, R8
	ADC  R24, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R22)
	STP  (R8, R9), 16(R22)

	// --- Final reduction of s2 (in F9..F17) -> *s2 ---
prod12Red2:
	MOVD  s2+48(FP), R22
	FMOVD F9, R8
	FMOVD F10, R9
	FMOVD F11, R10
	FMOVD F12, R11
	FMOVD F13, R12
	FMOVD F14, R13
	FMOVD F15, R14
	FMOVD F16, R15
	FMOVD F17, R16
	MOVD  $QINVNEG, R1
	FMOVD F18, R2
	FMOVD F19, R3
	FMOVD F20, R4
	FMOVD F21, R5
	MUL   R8, R1, R6
	MAC_LIMB_0(R6)
	MUL   R9, R1, R6
	MAC_LIMB_1(R6)
	MUL   R10, R1, R6
	MAC_LIMB_2(R6)
	MUL   R11, R1, R6
	MAC_LIMB_3(R6)

prod12Red2Lo:
	SUBS R2, R12, R0
	SBCS R3, R13, R6
	SBCS R4, R14, R7
	SBCS R5, R15, R8
	BCC  prod12Red2LoDone
	MOVD R0, R12
	MOVD R6, R13
	MOVD R7, R14
	MOVD R8, R15
	B    prod12Red2Lo

prod12Red2LoDone:
	CBNZ R16, prod12Red2Hi
	STP  (R12, R13), 0(R22)
	STP  (R14, R15), 16(R22)
	RET

prod12Red2Hi:
	MOVD R12, R19
	MOVD R13, R20
	MOVD R14, R23
	MOVD R15, R24
	MOVD R16, R25
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frR2+0(SB), (R2, R3)
	LDP  ·frR2+16(SB), (R4, R5)
	MOVD R25, R1
	MUL_WORD_0()
	MOVD ZR, R1
	MUL_WORD_N()
	MUL_WORD_N()
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R19, R6, R6
	ADCS R20, R7, R7
	ADCS R23, R8, R8
	ADC  R24, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R22)
	STP  (R8, R9), 16(R22)
	RET

prod12StoreZero:
	MOVD s1+40(FP), R0
	MOVD s2+48(FP), R1
	STP  (ZR, ZR), 0(R0)
	STP  (ZR, ZR), 16(R0)
	STP  (ZR, ZR), 0(R1)
	STP  (ZR, ZR), 16(R1)
	RET

// func layerGruenEvalAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)
// Computes:
//   *sum1   = Σ eq[i] * (l1Hi[i]*r1Hi[i] + l2Hi[i]*r2Hi[i])
//   *sumInf = Σ eq[i] * ((l1Hi[i]-l1Lo[i])*(r1Hi[i]-r1Lo[i]) + (l2Hi[i]-l2Lo[i])*(r2Hi[i]-r2Lo[i]))
// Uses 512-bit unreduced sums for the inner pairs (2 Montgomery reductions per
// iteration instead of 6) and two 576-bit accumulators in F0..F8 / F9..F17
// reduced once at loop exit (zero stack frame).
TEXT ·layerGruenEvalAsm(SB), NOFRAME|NOSPLIT, $0-96
	MOVD n+72(FP), R20
	CBZ  R20, layerGruenStoreZero

	// Initialize 576-bit accumulators sum1 (F0..F8) and sumInf (F9..F17) to 0.
	FMOVD ZR, F0
	FMOVD ZR, F1
	FMOVD ZR, F2
	FMOVD ZR, F3
	FMOVD ZR, F4
	FMOVD ZR, F5
	FMOVD ZR, F6
	FMOVD ZR, F7
	FMOVD ZR, F8
	FMOVD ZR, F9
	FMOVD ZR, F10
	FMOVD ZR, F11
	FMOVD ZR, F12
	FMOVD ZR, F13
	FMOVD ZR, F14
	FMOVD ZR, F15
	FMOVD ZR, F16
	FMOVD ZR, F17

	// Load modulus q0..q3 into F18..F21.
	LDP   ·frModulus+0(SB), (R2, R3)
	LDP   ·frModulus+16(SB), (R4, R5)
	FMOVD R2, F18
	FMOVD R3, F19
	FMOVD R4, F20
	FMOVD R5, F21

	// Load 8 base pointers into F22..F29.
	MOVD  l1Lo+0(FP), R0
	FMOVD R0, F22
	MOVD  l1Hi+8(FP), R0
	FMOVD R0, F23
	MOVD  r1Lo+16(FP), R0
	FMOVD R0, F24
	MOVD  r1Hi+24(FP), R0
	FMOVD R0, F25
	MOVD  l2Lo+32(FP), R0
	FMOVD R0, F26
	MOVD  l2Hi+40(FP), R0
	FMOVD R0, F27
	MOVD  r2Lo+48(FP), R0
	FMOVD R0, F28
	MOVD  r2Hi+56(FP), R0
	FMOVD R0, F29

	MOVD eq+64(FP), R19
	MOVD ZR, R21          // byte offset = 0, 32, 64, ...
	MOVD $QINVNEG, R22

layerGruenLoop:
	// --- X = 1: S = l1Hi*r1Hi + l2Hi*r2Hi (< 2q^2 < 0.072*2^512) in R8..R15 ---
	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15

	FMOVD F23, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R2, R3)
	LDP   16(R0), (R4, R5)
	FMOVD F25, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R23, R24)
	LDP   16(R0), (R25, R26)
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	FMOVD F27, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R2, R3)
	LDP   16(R0), (R4, R5)
	FMOVD F29, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R23, R24)
	LDP   16(R0), (R25, R26)
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	// 1 Montgomery reduction on R8..R15 -> R12..R15 (< 2q)
	FMOVD F18, R2
	FMOVD F19, R3
	FMOVD F20, R4
	FMOVD F21, R5
	MUL  R8, R22, R6
	MAC8_LIMB_0(R6)
	MUL  R9, R22, R6
	MAC8_LIMB_1(R6)
	MUL  R10, R22, R6
	MAC8_LIMB_2(R6)
	MUL  R11, R22, R6
	MAC8_LIMB_3(R6)

	// sum1 (F0..F8) += (R12..R15) * eq[i] unreduced in 576 bits
	MOVD  R12, R2
	MOVD  R13, R3
	MOVD  R14, R4
	MOVD  R15, R5
	LDP   0(R19), (R23, R24)
	LDP   16(R19), (R25, R26)
	FMOVD F0, R8
	FMOVD F1, R9
	FMOVD F2, R10
	FMOVD F3, R11
	FMOVD F4, R12
	FMOVD F5, R13
	FMOVD F6, R14
	FMOVD F7, R15
	FMOVD F8, R16
	MAC_LIMB_0(R23)
	MAC_LIMB_1(R24)
	MAC_LIMB_2(R25)
	MAC_LIMB_3(R26)
	FMOVD R8, F0
	FMOVD R9, F1
	FMOVD R10, F2
	FMOVD R11, F3
	FMOVD R12, F4
	FMOVD R13, F5
	FMOVD R14, F6
	FMOVD R15, F7
	FMOVD R16, F8

	// --- X = Inf: S = (l1Hi-l1Lo+q)*(r1Hi-r1Lo+q) + (l2Hi-l2Lo+q)*(r2Hi-r2Lo+q) (< 8q^2) ---
	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15

	// dL1 = l1Hi - l1Lo + q (< 2q) -> R2..R5
	FMOVD F23, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R2, R3)
	LDP   16(R0), (R4, R5)
	FMOVD F22, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R6, R7)
	SUBS  R6, R2, R2
	SBCS  R7, R3, R3
	LDP   16(R0), (R6, R7)
	SBCS  R6, R4, R4
	SBC   R7, R5, R5
	FMOVD F18, R6
	FMOVD F19, R7
	ADDS  R6, R2, R2
	ADCS  R7, R3, R3
	FMOVD F20, R6
	FMOVD F21, R7
	ADCS  R6, R4, R4
	ADC   R7, R5, R5

	// dR1 = r1Hi - r1Lo + q (< 2q) -> R23..R26
	FMOVD F25, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R23, R24)
	LDP   16(R0), (R25, R26)
	FMOVD F24, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R6, R7)
	SUBS  R6, R23, R23
	SBCS  R7, R24, R24
	LDP   16(R0), (R6, R7)
	SBCS  R6, R25, R25
	SBC   R7, R26, R26
	FMOVD F18, R6
	FMOVD F19, R7
	ADDS  R6, R23, R23
	ADCS  R7, R24, R24
	FMOVD F20, R6
	FMOVD F21, R7
	ADCS  R6, R25, R25
	ADC   R7, R26, R26
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	// dL2 = l2Hi - l2Lo + q (< 2q) -> R2..R5
	FMOVD F27, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R2, R3)
	LDP   16(R0), (R4, R5)
	FMOVD F26, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R6, R7)
	SUBS  R6, R2, R2
	SBCS  R7, R3, R3
	LDP   16(R0), (R6, R7)
	SBCS  R6, R4, R4
	SBC   R7, R5, R5
	FMOVD F18, R6
	FMOVD F19, R7
	ADDS  R6, R2, R2
	ADCS  R7, R3, R3
	FMOVD F20, R6
	FMOVD F21, R7
	ADCS  R6, R4, R4
	ADC   R7, R5, R5

	// dR2 = r2Hi - r2Lo + q (< 2q) -> R23..R26
	FMOVD F29, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R23, R24)
	LDP   16(R0), (R25, R26)
	FMOVD F28, R0
	ADD   R21, R0, R0
	LDP   0(R0), (R6, R7)
	SUBS  R6, R23, R23
	SBCS  R7, R24, R24
	LDP   16(R0), (R6, R7)
	SBCS  R6, R25, R25
	SBC   R7, R26, R26
	FMOVD F18, R6
	FMOVD F19, R7
	ADDS  R6, R23, R23
	ADCS  R7, R24, R24
	FMOVD F20, R6
	FMOVD F21, R7
	ADCS  R6, R25, R25
	ADC   R7, R26, R26
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	// 1 Montgomery reduction on R8..R15 -> R12..R15 (< 3q)
	FMOVD F18, R2
	FMOVD F19, R3
	FMOVD F20, R4
	FMOVD F21, R5
	MUL  R8, R22, R6
	MAC8_LIMB_0(R6)
	MUL  R9, R22, R6
	MAC8_LIMB_1(R6)
	MUL  R10, R22, R6
	MAC8_LIMB_2(R6)
	MUL  R11, R22, R6
	MAC8_LIMB_3(R6)

	// sumInf (F9..F17) += (R12..R15) * eq[i] unreduced in 576 bits
	MOVD  R12, R2
	MOVD  R13, R3
	MOVD  R14, R4
	MOVD  R15, R5
	LDP   0(R19), (R23, R24)
	LDP   16(R19), (R25, R26)
	FMOVD F9, R8
	FMOVD F10, R9
	FMOVD F11, R10
	FMOVD F12, R11
	FMOVD F13, R12
	FMOVD F14, R13
	FMOVD F15, R14
	FMOVD F16, R15
	FMOVD F17, R16
	MAC_LIMB_0(R23)
	MAC_LIMB_1(R24)
	MAC_LIMB_2(R25)
	MAC_LIMB_3(R26)
	FMOVD R8, F9
	FMOVD R9, F10
	FMOVD R10, F11
	FMOVD R11, F12
	FMOVD R12, F13
	FMOVD R13, F14
	FMOVD R14, F15
	FMOVD R15, F16
	FMOVD R16, F17

	ADD  $32, R19
	ADD  $32, R21
	SUBS $1, R20
	BNE  layerGruenLoop

	// --- Final reduction of sum1 (F0..F8) -> *sum1 ---
	MOVD  sum1+80(FP), R22
	FMOVD F0, R8
	FMOVD F1, R9
	FMOVD F2, R10
	FMOVD F3, R11
	FMOVD F4, R12
	FMOVD F5, R13
	FMOVD F6, R14
	FMOVD F7, R15
	FMOVD F8, R16
	MOVD  $QINVNEG, R1
	FMOVD F18, R2
	FMOVD F19, R3
	FMOVD F20, R4
	FMOVD F21, R5
	MUL  R8, R1, R6
	MAC_LIMB_0(R6)
	MUL  R9, R1, R6
	MAC_LIMB_1(R6)
	MUL  R10, R1, R6
	MAC_LIMB_2(R6)
	MUL  R11, R1, R6
	MAC_LIMB_3(R6)
lgRed1Lo:
	SUBS R2, R12, R0
	SBCS R3, R13, R6
	SBCS R4, R14, R7
	SBCS R5, R15, R8
	BCC  lgRed1LoDone
	MOVD R0, R12
	MOVD R6, R13
	MOVD R7, R14
	MOVD R8, R15
	B    lgRed1Lo
lgRed1LoDone:
	CBNZ R16, lgRed1Hi
	STP  (R12, R13), 0(R22)
	STP  (R14, R15), 16(R22)
	B    lgRedInf
lgRed1Hi:
	MOVD R12, R19
	MOVD R13, R20
	MOVD R14, R23
	MOVD R15, R24
	MOVD R16, R25
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frR2+0(SB), (R2, R3)
	LDP  ·frR2+16(SB), (R4, R5)
	MOVD R25, R1
	MUL_WORD_0()
	MOVD ZR, R1
	MUL_WORD_N()
	MUL_WORD_N()
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R19, R6, R6
	ADCS R20, R7, R7
	ADCS R23, R8, R8
	ADC  R24, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R22)
	STP  (R8, R9), 16(R22)

	// --- Final reduction of sumInf (F9..F17) -> *sumInf ---
lgRedInf:
	MOVD  sumInf+88(FP), R22
	FMOVD F9, R8
	FMOVD F10, R9
	FMOVD F11, R10
	FMOVD F12, R11
	FMOVD F13, R12
	FMOVD F14, R13
	FMOVD F15, R14
	FMOVD F16, R15
	FMOVD F17, R16
	MOVD  $QINVNEG, R1
	FMOVD F18, R2
	FMOVD F19, R3
	FMOVD F20, R4
	FMOVD F21, R5
	MUL  R8, R1, R6
	MAC_LIMB_0(R6)
	MUL  R9, R1, R6
	MAC_LIMB_1(R6)
	MUL  R10, R1, R6
	MAC_LIMB_2(R6)
	MUL  R11, R1, R6
	MAC_LIMB_3(R6)
lgRedInfLo:
	SUBS R2, R12, R0
	SBCS R3, R13, R6
	SBCS R4, R14, R7
	SBCS R5, R15, R8
	BCC  lgRedInfLoDone
	MOVD R0, R12
	MOVD R6, R13
	MOVD R7, R14
	MOVD R8, R15
	B    lgRedInfLo
lgRedInfLoDone:
	CBNZ R16, lgRedInfHi
	STP  (R12, R13), 0(R22)
	STP  (R14, R15), 16(R22)
	RET
lgRedInfHi:
	MOVD R12, R19
	MOVD R13, R20
	MOVD R14, R23
	MOVD R15, R24
	MOVD R16, R25
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frR2+0(SB), (R2, R3)
	LDP  ·frR2+16(SB), (R4, R5)
	MOVD R25, R1
	MUL_WORD_0()
	MOVD ZR, R1
	MUL_WORD_N()
	MUL_WORD_N()
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R19, R6, R6
	ADCS R20, R7, R7
	ADCS R23, R8, R8
	ADC  R24, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R22)
	STP  (R8, R9), 16(R22)
	RET

layerGruenStoreZero:
	MOVD sum1+80(FP), R0
	MOVD sumInf+88(FP), R1
	STP  (ZR, ZR), 0(R0)
	STP  (ZR, ZR), 16(R0)
	STP  (ZR, ZR), 0(R1)
	STP  (ZR, ZR), 16(R1)
	RET

// func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)
// Computes *out = (Σ_{i=0}^{n-1} a[i] * b[i]) mod q using a 576-bit unreduced
// accumulator (R8..R16) and a single Montgomery reduction at the end.
TEXT ·innerProdAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD a+0(FP), R19
	MOVD b+8(FP), R20
	MOVD n+16(FP), R21
	MOVD out+24(FP), R22

	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15
	MOVD ZR, R16
	CBZ  R21, ipStoreZero

ipLoop:
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  0(R20), (R23, R24)
	LDP  16(R20), (R25, R26)
	MAC_LIMB_0(R23)
	MAC_LIMB_1(R24)
	MAC_LIMB_2(R25)
	MAC_LIMB_3(R26)
	ADD  $32, R19
	ADD  $32, R20
	SUBS $1, R21
	BNE  ipLoop

ipReduceFinal:
	// 4 Montgomery reduction steps on R8..R16 -> S' = (R12..R15) + R16 * 2^256
	MOVD $QINVNEG, R1
	LDP  ·frModulus+0(SB), (R2, R3)
	LDP  ·frModulus+16(SB), (R4, R5)
	MUL  R8, R1, R6
	MAC_LIMB_0(R6)
	MUL  R9, R1, R6
	MAC_LIMB_1(R6)
	MUL  R10, R1, R6
	MAC_LIMB_2(R6)
	MUL  R11, R1, R6
	MAC_LIMB_3(R6)

	// Reduce lo = R12..R15 mod q (at most 5 subtractions since 2^256 < 6q)
ipReduceLo:
	SUBS R2, R12, R0
	SBCS R3, R13, R6
	SBCS R4, R14, R7
	SBCS R5, R15, R8
	BCC  ipReduceLoDone
	MOVD R0, R12
	MOVD R6, R13
	MOVD R7, R14
	MOVD R8, R15
	B    ipReduceLo

ipReduceLoDone:
	CBNZ R16, ipAddHi
	STP  (R12, R13), 0(R22)
	STP  (R14, R15), 16(R22)
	RET

ipAddHi:
	// Compute hiTerm = montMul(frR2, (R16, 0, 0, 0)) = R16 * 2^256 mod q
	MOVD R12, R19
	MOVD R13, R20
	MOVD R14, R23
	MOVD R15, R24
	MOVD R16, R25
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frR2+0(SB), (R2, R3)
	LDP  ·frR2+16(SB), (R4, R5)
	MOVD R25, R1
	MUL_WORD_0()
	MOVD ZR, R1
	MUL_WORD_N()
	MUL_WORD_N()
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R19, R6, R6
	ADCS R20, R7, R7
	ADCS R23, R8, R8
	ADC  R24, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R22)
	STP  (R8, R9), 16(R22)
	RET

ipStoreZero:
	STP (ZR, ZR), 0(R22)
	STP (ZR, ZR), 16(R22)
	RET

// func innerProdStrided4Asm(t, eq *fr.Element, n int, out *fr.Element)
// Computes *out = (Σ_{i=0}^{n-1} t[4*i] * eq[i]) mod q using a 576-bit unreduced
// accumulator (R8..R16) and a single Montgomery reduction at the end.
// Caller passes &table[col] as t.
TEXT ·innerProdStrided4Asm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD t+0(FP), R19
	MOVD eq+8(FP), R20
	MOVD n+16(FP), R21
	MOVD out+24(FP), R22

	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15
	MOVD ZR, R16
	CBZ  R21, ips4StoreZero

ips4Loop:
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	LDP  0(R20), (R23, R24)
	LDP  16(R20), (R25, R26)
	MAC_LIMB_0(R23)
	MAC_LIMB_1(R24)
	MAC_LIMB_2(R25)
	MAC_LIMB_3(R26)
	ADD  $128, R19
	ADD  $32, R20
	SUBS $1, R21
	BNE  ips4Loop

	// 4 Montgomery reduction steps on R8..R16 -> S' = (R12..R15) + R16 * 2^256
	MOVD $QINVNEG, R1
	LDP  ·frModulus+0(SB), (R2, R3)
	LDP  ·frModulus+16(SB), (R4, R5)
	MUL  R8, R1, R6
	MAC_LIMB_0(R6)
	MUL  R9, R1, R6
	MAC_LIMB_1(R6)
	MUL  R10, R1, R6
	MAC_LIMB_2(R6)
	MUL  R11, R1, R6
	MAC_LIMB_3(R6)

ips4ReduceLo:
	SUBS R2, R12, R0
	SBCS R3, R13, R6
	SBCS R4, R14, R7
	SBCS R5, R15, R8
	BCC  ips4ReduceLoDone
	MOVD R0, R12
	MOVD R6, R13
	MOVD R7, R14
	MOVD R8, R15
	B    ips4ReduceLo

ips4ReduceLoDone:
	CBNZ R16, ips4AddHi
	STP  (R12, R13), 0(R22)
	STP  (R14, R15), 16(R22)
	RET

ips4AddHi:
	MOVD R12, R19
	MOVD R13, R20
	MOVD R14, R23
	MOVD R15, R24
	MOVD R16, R25
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	LDP  ·frR2+0(SB), (R2, R3)
	LDP  ·frR2+16(SB), (R4, R5)
	MOVD R25, R1
	MUL_WORD_0()
	MOVD ZR, R1
	MUL_WORD_N()
	MUL_WORD_N()
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R19, R6, R6
	ADCS R20, R7, R7
	ADCS R23, R8, R8
	ADC  R24, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R22)
	STP  (R8, R9), 16(R22)
	RET

ips4StoreZero:
	STP (ZR, ZR), 0(R22)
	STP (ZR, ZR), 16(R22)
	RET

// func addScaledStrided4Asm(w, eq, scalar *fr.Element, n int)
// Computes w[4*i] = (w[4*i] + (*scalar) * eq[i]) mod q for 0 <= i < n.
// Caller passes &dst[col] as w.
TEXT ·addScaledStrided4Asm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD w+0(FP), R19
	MOVD eq+8(FP), R20
	MOVD scalar+16(FP), R21
	MOVD n+24(FP), R22
	CBZ  R22, ass4Done

	LDP  0(R21), (R23, R24)
	LDP  16(R21), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

ass4Loop:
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
	REDUCE_Q(R6, R7, R8, R9)

	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $128, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  ass4Loop

ass4Done:
	RET

// func mulPairsAsm(dst, src *fr.Element, n int)
// Computes dst[i] = (src[2*i] * src[2*i+1]) mod q for 0 <= i < n.
TEXT ·mulPairsAsm(SB), NOFRAME|NOSPLIT, $0-24
	MOVD dst+0(FP), R19
	MOVD src+8(FP), R20
	MOVD n+16(FP), R22
	CBZ  R22, mulPairsDone

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

mulPairsLoop:
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	MOVD 32(R20), R1
	MUL_WORD_0()
	MOVD 40(R20), R1
	MUL_WORD_N()
	MOVD 48(R20), R1
	MUL_WORD_N()
	MOVD 56(R20), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $32, R19
	ADD  $64, R20
	SUBS $1, R22
	BNE  mulPairsLoop

mulPairsDone:
	RET

// func mulByConstAsm(a, c *fr.Element, n int)
// Computes a[i] = (a[i] * (*c)) mod q for 0 <= i < n.
TEXT ·mulByConstAsm(SB), NOFRAME|NOSPLIT, $0-24
	MOVD a+0(FP), R19
	MOVD c+8(FP), R20
	MOVD n+16(FP), R22
	CBZ  R22, mulByConstDone

	LDP  0(R20), (R23, R24)
	LDP  16(R20), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

mulByConstLoop:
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
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $32, R19
	SUBS $1, R22
	BNE  mulByConstLoop

mulByConstDone:
	RET

// func halvesScaledAsm(l, r, v, scale *fr.Element, n int)
// Computes l[i] = (v[2*i] * (*scale)) mod q and r[i] = v[2*i+1] for 0 <= i < n.
TEXT ·halvesScaledAsm(SB), NOFRAME|NOSPLIT, $0-40
	MOVD l+0(FP), R19
	MOVD r+8(FP), R20
	MOVD v+16(FP), R21
	MOVD scale+24(FP), R0
	MOVD n+32(FP), R22
	CBZ  R22, halvesScaledDone

	LDP  0(R0), (R23, R24)
	LDP  16(R0), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

halvesScaledLoop:
	// Copy r[i] = v[2*i+1]
	LDP  32(R21), (R2, R3)
	STP  (R2, R3), 0(R20)
	LDP  48(R21), (R4, R5)
	STP  (R4, R5), 16(R20)

	// l[i] = v[2*i] * scale
	LDP  0(R21), (R2, R3)
	LDP  16(R21), (R4, R5)
	MOVD R23, R1
	MUL_WORD_0()
	MOVD R24, R1
	MUL_WORD_N()
	MOVD R25, R1
	MUL_WORD_N()
	MOVD R26, R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $64, R21
	SUBS $1, R22
	BNE  halvesScaledLoop

halvesScaledDone:
	RET

// func logUpLayerGruenEvalAsm(pLLo, pLHi, pRLo, pRHi, qLLo, qLHi, qRLo, qRHi, eq, lambda *fr.Element, n int, sum1, sumInf *fr.Element)
// Computes:
//   *sum1   = Σ eq[i] * ((pLHi[i] + lambda*qLHi[i])*qRHi[i] + pRHi[i]*qLHi[i])
//   *sumInf = Σ eq[i] * ((dpL + lambda*dqL)*dqR + dpR*dqL)
// where dpL = pLHi[i]-pLLo[i], dpR = pRHi[i]-pRLo[i], dqL = qLHi[i]-qLLo[i], dqR = qRHi[i]-qRLo[i].
TEXT ·logUpLayerGruenEvalAsm(SB), NOSPLIT, $208-104
	// Stack layout (0(RSP)..7(RSP) holds Go's saved LR):
	//     8(RSP)..39(RSP):  sum1
	//    40(RSP)..71(RSP):  sumInf
	//    72(RSP)..103(RSP): lambda
	//   104(RSP)..135(RSP): tmp1 / dqL
	//   136(RSP)..167(RSP): tmp2 / dqR
	//   168(RSP)..199(RSP): tmp3
	//   200(RSP)..207(RSP): qRHi pointer
	MOVD n+80(FP), R22
	STP  (ZR, ZR), 8(RSP)
	STP  (ZR, ZR), 24(RSP)
	STP  (ZR, ZR), 40(RSP)
	STP  (ZR, ZR), 56(RSP)
	CBZ  R22, logUpGruenStore

	MOVD pLLo+0(FP), R19
	MOVD pLHi+8(FP), R20
	MOVD pRLo+16(FP), R21
	MOVD pRHi+24(FP), R23
	MOVD qLLo+32(FP), R24
	MOVD qLHi+40(FP), R25
	MOVD qRLo+48(FP), R26
	MOVD qRHi+56(FP), R0
	MOVD R0, 200(RSP)
	MOVD eq+64(FP), R17
	MOVD lambda+72(FP), R0
	LDP  0(R0), (R2, R3)
	STP  (R2, R3), 72(RSP)
	LDP  16(R0), (R2, R3)
	STP  (R2, R3), 88(RSP)

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

logUpGruenLoop:
	// --- X = 1: ((pLHi + lambda*qLHi)*qRHi + pRHi*qLHi) * eq ---
	// t = lambda * qLHi (< 2q)
	LDP  0(R25), (R2, R3)
	LDP  16(R25), (R4, R5)
	MOVD 72(RSP), R1
	MUL_WORD_0()
	MOVD 80(RSP), R1
	MUL_WORD_N()
	MOVD 88(RSP), R1
	MUL_WORD_N()
	MOVD 96(RSP), R1
	MUL_WORD_N()

	// a = pLHi (< q) + t (< 2q) < 3q < 4q -> R2..R5
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5

	// Copy *qRHi to 104(RSP) and compute p1 = a * qRHi (< 2q)
	MOVD 200(RSP), R0
	LDP  0(R0), (R6, R7)
	STP  (R6, R7), 104(RSP)
	LDP  16(R0), (R6, R7)
	STP  (R6, R7), 120(RSP)
	MOVD 104(RSP), R1
	MUL_WORD_0()
	MOVD 112(RSP), R1
	MUL_WORD_N()
	MOVD 120(RSP), R1
	MUL_WORD_N()
	MOVD 128(RSP), R1
	MUL_WORD_N()
	// Save p1 (< 2q) to 104(RSP)
	STP  (R6, R7), 104(RSP)
	STP  (R8, R9), 120(RSP)

	// p2 = pRHi * qLHi (< 2q)
	LDP  0(R23), (R2, R3)
	LDP  16(R23), (R4, R5)
	MOVD 0(R25), R1
	MUL_WORD_0()
	MOVD 8(R25), R1
	MUL_WORD_N()
	MOVD 16(R25), R1
	MUL_WORD_N()
	MOVD 24(R25), R1
	MUL_WORD_N()

	// (p1 + p2) (< 4q) * eq (< q)
	LDP  104(RSP), (R2, R3)
	LDP  120(RSP), (R4, R5)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5
	MOVD 0(R17), R1
	MUL_WORD_0()
	MOVD 8(R17), R1
	MUL_WORD_N()
	MOVD 16(R17), R1
	MUL_WORD_N()
	MOVD 24(R17), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  8(RSP), (R2, R3)
	LDP  24(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 8(RSP)
	STP  (R8, R9), 24(RSP)

	// --- X = Inf: ((dpL + lambda*dqL)*dqR + dpR*dqL) * eq ---
	// dqL = (qLHi - qLLo) mod q -> 104(RSP)
	LDP  0(R25), (R2, R3)
	LDP  16(R25), (R4, R5)
	LDP  0(R24), (R6, R7)
	LDP  16(R24), (R8, R9)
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
	STP  (R2, R3), 104(RSP)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 120(RSP)

	// dqR = (qRHi - qRLo) mod q -> 136(RSP)
	MOVD 200(RSP), R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	LDP  0(R26), (R6, R7)
	LDP  16(R26), (R8, R9)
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
	STP  (R2, R3), 136(RSP)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 152(RSP)

	// t = dqL * lambda (< 2q) -> save to 168(RSP)
	LDP  104(RSP), (R2, R3)
	LDP  120(RSP), (R4, R5)
	MOVD 72(RSP), R1
	MUL_WORD_0()
	MOVD 80(RSP), R1
	MUL_WORD_N()
	MOVD 88(RSP), R1
	MUL_WORD_N()
	MOVD 96(RSP), R1
	MUL_WORD_N()
	STP  (R6, R7), 168(RSP)
	STP  (R8, R9), 184(RSP)

	// dpL = pLHi - pLLo + q (< 2q), then a = dpL + t (< 4q) -> R2..R5
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	LDP  0(R19), (R6, R7)
	LDP  16(R19), (R8, R9)
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R13, R2, R2
	ADCS R14, R3, R3
	ADCS R15, R4, R4
	ADC  R16, R5, R5
	LDP  168(RSP), (R6, R7)
	LDP  184(RSP), (R8, R9)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5

	// p1 = a (< 4q) * dqR (< q) -> save to 136(RSP)
	MOVD 136(RSP), R1
	MUL_WORD_0()
	MOVD 144(RSP), R1
	MUL_WORD_N()
	MOVD 152(RSP), R1
	MUL_WORD_N()
	MOVD 160(RSP), R1
	MUL_WORD_N()
	STP  (R6, R7), 136(RSP)
	STP  (R8, R9), 152(RSP)

	// dpR = pRHi - pRLo + q (< 2q) -> R2..R5
	LDP  0(R23), (R2, R3)
	LDP  16(R23), (R4, R5)
	LDP  0(R21), (R6, R7)
	LDP  16(R21), (R8, R9)
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R13, R2, R2
	ADCS R14, R3, R3
	ADCS R15, R4, R4
	ADC  R16, R5, R5

	// p2 = dpR (< 2q) * dqL (< q) (< 2q)
	MOVD 104(RSP), R1
	MUL_WORD_0()
	MOVD 112(RSP), R1
	MUL_WORD_N()
	MOVD 120(RSP), R1
	MUL_WORD_N()
	MOVD 128(RSP), R1
	MUL_WORD_N()

	// (p1 + p2) (< 4q) * eq (< q)
	LDP  136(RSP), (R2, R3)
	LDP  152(RSP), (R4, R5)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5
	MOVD 0(R17), R1
	MUL_WORD_0()
	MOVD 8(R17), R1
	MUL_WORD_N()
	MOVD 16(R17), R1
	MUL_WORD_N()
	MOVD 24(R17), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  40(RSP), (R2, R3)
	LDP  56(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 40(RSP)
	STP  (R8, R9), 56(RSP)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	ADD  $32, R23
	ADD  $32, R24
	ADD  $32, R25
	ADD  $32, R26
	MOVD 200(RSP), R0
	ADD  $32, R0
	MOVD R0, 200(RSP)
	ADD  $32, R17
	SUBS $1, R22
	BNE  logUpGruenLoop

logUpGruenStore:
	MOVD sum1+88(FP), R0
	MOVD sumInf+96(FP), R1
	LDP  8(RSP), (R2, R3)
	STP  (R2, R3), 0(R0)
	LDP  24(RSP), (R2, R3)
	STP  (R2, R3), 16(R0)
	LDP  40(RSP), (R2, R3)
	STP  (R2, R3), 0(R1)
	LDP  56(RSP), (R2, R3)
	STP  (R2, R3), 16(R1)
	RET

// Helper macro for gateGruenEvalAsm: computes v2 = 2*hi - lo + q (in (0, 3q)) into R2..R5.
// base holds &t[b], R25 holds stride (half*32).
#define LOAD_V2_LAZY(base) \
	ADD  R25, base, R0 \
	LDP  0(R0), (R2, R3) \
	LDP  16(R0), (R4, R5) \
	ADDS R2, R2, R2 \
	ADCS R3, R3, R3 \
	ADCS R4, R4, R4 \
	ADC  R5, R5, R5 \
	LDP  0(base), (R6, R7) \
	LDP  16(base), (R8, R9) \
	SUBS R6, R2, R2 \
	SBCS R7, R3, R3 \
	SBCS R8, R4, R4 \
	SBC  R9, R5, R5 \
	ADDS R13, R2, R2 \
	ADCS R14, R3, R3 \
	ADCS R15, R4, R4 \
	ADC  R16, R5, R5

// Helper macro for gateGruenEvalAsm: computes v2 = (2*hi - lo) mod q (< q) into R2..R5.
#define LOAD_V2_CANON(base) \
	ADD  R25, base, R0 \
	LDP  0(R0), (R2, R3) \
	LDP  16(R0), (R4, R5) \
	ADDS R2, R2, R2 \
	ADCS R3, R3, R3 \
	ADCS R4, R4, R4 \
	ADC  R5, R5, R5 \
	REDUCE_Q(R2, R3, R4, R5) \
	LDP  0(base), (R6, R7) \
	LDP  16(base), (R8, R9) \
	SUBS R6, R2, R2 \
	SBCS R7, R3, R3 \
	SBCS R8, R4, R4 \
	SBCS R9, R5, R5 \
	CSEL CS, ZR, R13, R6 \
	CSEL CS, ZR, R14, R7 \
	CSEL CS, ZR, R15, R8 \
	CSEL CS, ZR, R16, R9 \
	ADDS R2, R6, R2 \
	ADCS R3, R7, R3 \
	ADCS R4, R8, R4 \
	ADC  R5, R9, R5

// func gateGruenEvalAsm(args *gateGruenArgs)
// Struct layout of gateGruenArgs:
//   0:  ql   (*fr.Element)
//   8:  qr   (*fr.Element)
//   16: qm   (*fr.Element)
//   24: qo   (*fr.Element)
//   32: qcpi (*fr.Element)
//   40: a    (*fr.Element)
//   48: b    (*fr.Element)
//   56: c    (*fr.Element)
//   64: eq   (*fr.Element)
//   72: stride (int, half*32 bytes)
//   80: n      (int)
//   88: sum1   (*fr.Element)
//   96: sum2   (*fr.Element)
//  104: sumInf (*fr.Element)
TEXT ·gateGruenEvalAsm(SB), NOSPLIT, $272-8
	// Stack layout (0(RSP)..7(RSP) holds Go's saved LR):
	//     8(RSP)..39(RSP):  sum1
	//    40(RSP)..71(RSP):  sum2
	//    72(RSP)..103(RSP): sumInf
	//   104(RSP)..135(RSP): tmp1
	//   136(RSP)..167(RSP): vA2 / dA
	//   168(RSP)..199(RSP): vB2 / dB
	//   200(RSP)..231(RSP): vC2 / tmpB
	//   232(RSP)..239(RSP): c pointer
	//   240(RSP)..247(RSP): eq pointer
	//   248(RSP)..255(RSP): args pointer
	MOVD args+0(FP), R0
	MOVD R0, 248(RSP)
	MOVD 80(R0), R22
	STP  (ZR, ZR), 8(RSP)
	STP  (ZR, ZR), 24(RSP)
	STP  (ZR, ZR), 40(RSP)
	STP  (ZR, ZR), 56(RSP)
	STP  (ZR, ZR), 72(RSP)
	STP  (ZR, ZR), 88(RSP)
	CBZ  R22, gateGruenStore

	MOVD 0(R0), R19      // ql
	MOVD 8(R0), R20      // qr
	MOVD 16(R0), R21     // qm
	MOVD 24(R0), R23     // qo
	MOVD 32(R0), R24     // qcpi
	MOVD 40(R0), R26     // a
	MOVD 48(R0), R17     // b
	MOVD 56(R0), R1
	MOVD R1, 232(RSP)    // c
	MOVD 64(R0), R1
	MOVD R1, 240(RSP)    // eq
	MOVD 72(R0), R25     // stride = half * 32

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

gateGruenLoop:
	// ======================== X = 1 ========================
	// Copy b[bh] to 168(RSP) (used twice: qm*b and qr*b)
	ADD  R25, R17, R0
	LDP  0(R0), (R2, R3)
	STP  (R2, R3), 168(RSP)
	LDP  16(R0), (R2, R3)
	STP  (R2, R3), 184(RSP)

	// t = qm[bh] * b[bh] (< 2q)
	ADD  R25, R21, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	MOVD 168(RSP), R1
	MUL_WORD_0()
	MOVD 176(RSP), R1
	MUL_WORD_N()
	MOVD 184(RSP), R1
	MUL_WORD_N()
	MOVD 192(RSP), R1
	MUL_WORD_N()

	// t = t (< 2q) + ql[bh] (< q) < 3q -> R2..R5
	ADD  R25, R19, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5

	// Copy a[bh] to 136(RSP) and compute t1 = t * a[bh] (< 2q) -> REDUCE_Q -> 104(RSP)
	ADD  R25, R26, R0
	LDP  0(R0), (R6, R7)
	STP  (R6, R7), 136(RSP)
	LDP  16(R0), (R6, R7)
	STP  (R6, R7), 152(RSP)
	MOVD 136(RSP), R1
	MUL_WORD_0()
	MOVD 144(RSP), R1
	MUL_WORD_N()
	MOVD 152(RSP), R1
	MUL_WORD_N()
	MOVD 160(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 104(RSP)
	STP  (R8, R9), 120(RSP)

	// t2 = qr[bh] * b[bh] (< 2q) -> REDUCE_Q, add to 104(RSP) -> REDUCE_Q -> 104(RSP)
	ADD  R25, R20, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	MOVD 168(RSP), R1
	MUL_WORD_0()
	MOVD 176(RSP), R1
	MUL_WORD_N()
	MOVD 184(RSP), R1
	MUL_WORD_N()
	MOVD 192(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  104(RSP), (R2, R3)
	LDP  120(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 104(RSP)
	STP  (R8, R9), 120(RSP)

	// Copy c[bh] to 200(RSP), compute t3 = qo[bh] * c[bh] (< 2q)
	MOVD 232(RSP), R0
	ADD  R25, R0, R0
	LDP  0(R0), (R2, R3)
	STP  (R2, R3), 200(RSP)
	LDP  16(R0), (R2, R3)
	STP  (R2, R3), 216(RSP)
	ADD  R25, R23, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	MOVD 200(RSP), R1
	MUL_WORD_0()
	MOVD 208(RSP), R1
	MUL_WORD_N()
	MOVD 216(RSP), R1
	MUL_WORD_N()
	MOVD 224(RSP), R1
	MUL_WORD_N()

	// sum = t3 (< 2q) + (t1+t2) (< q) + qcpi[bh] (< q) < 4q -> R2..R5
	LDP  104(RSP), (R2, R3)
	LDP  120(RSP), (R4, R5)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5
	ADD  R25, R24, R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5

	// Copy *eq to 200(RSP) (reused across X=1, X=2, X=Inf)
	MOVD 240(RSP), R0
	LDP  0(R0), (R6, R7)
	STP  (R6, R7), 200(RSP)
	LDP  16(R0), (R6, R7)
	STP  (R6, R7), 216(RSP)

	// sum1 += sum (< 4q) * eq (< q)
	MOVD 200(RSP), R1
	MUL_WORD_0()
	MOVD 208(RSP), R1
	MUL_WORD_N()
	MOVD 216(RSP), R1
	MUL_WORD_N()
	MOVD 224(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  8(RSP), (R2, R3)
	LDP  24(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 8(RSP)
	STP  (R8, R9), 24(RSP)

	// ======================== X = 2 ========================
	// vA2 (< q) -> 136(RSP)
	LOAD_V2_CANON(R26)
	STP  (R2, R3), 136(RSP)
	STP  (R4, R5), 152(RSP)

	// vB2 (< q) -> 168(RSP)
	LOAD_V2_CANON(R17)
	STP  (R2, R3), 168(RSP)
	STP  (R4, R5), 184(RSP)

	// t = vQM2 (< 3q) * vB2 (< q) -> REDUCE_Q (< q) -> 104(RSP)
	LOAD_V2_LAZY(R21)
	MOVD 168(RSP), R1
	MUL_WORD_0()
	MOVD 176(RSP), R1
	MUL_WORD_N()
	MOVD 184(RSP), R1
	MUL_WORD_N()
	MOVD 192(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 104(RSP)
	STP  (R8, R9), 120(RSP)

	// t = vQL2 (< 3q) + 104(RSP) (< q) < 4q -> * vA2 (< q) -> REDUCE_Q -> 104(RSP)
	LOAD_V2_LAZY(R19)
	LDP  104(RSP), (R6, R7)
	LDP  120(RSP), (R8, R9)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5
	MOVD 136(RSP), R1
	MUL_WORD_0()
	MOVD 144(RSP), R1
	MUL_WORD_N()
	MOVD 152(RSP), R1
	MUL_WORD_N()
	MOVD 160(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 104(RSP)
	STP  (R8, R9), 120(RSP)

	// t2 = vQR2 (< 3q) * vB2 (< q) -> REDUCE_Q, add to 104(RSP) -> REDUCE_Q -> 104(RSP)
	LOAD_V2_LAZY(R20)
	MOVD 168(RSP), R1
	MUL_WORD_0()
	MOVD 176(RSP), R1
	MUL_WORD_N()
	MOVD 184(RSP), R1
	MUL_WORD_N()
	MOVD 192(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  104(RSP), (R2, R3)
	LDP  120(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 104(RSP)
	STP  (R8, R9), 120(RSP)

	// vC2 (< q) -> 136(RSP) (reusing vA2 slot)
	MOVD 232(RSP), R1
	ADD  R25, R1, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	ADDS R2, R2, R2
	ADCS R3, R3, R3
	ADCS R4, R4, R4
	ADC  R5, R5, R5
	REDUCE_Q(R2, R3, R4, R5)
	MOVD 232(RSP), R0
	LDP  0(R0), (R6, R7)
	LDP  16(R0), (R8, R9)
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
	STP  (R2, R3), 136(RSP)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 152(RSP)

	// t3 = vQO2 (< 3q) * vC2 (< q) -> REDUCE_Q, add to 104(RSP) -> REDUCE_Q -> 104(RSP)
	LOAD_V2_LAZY(R23)
	MOVD 136(RSP), R1
	MUL_WORD_0()
	MOVD 144(RSP), R1
	MUL_WORD_N()
	MOVD 152(RSP), R1
	MUL_WORD_N()
	MOVD 160(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  104(RSP), (R2, R3)
	LDP  120(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 104(RSP)
	STP  (R8, R9), 120(RSP)

	// sum = vQCPi2 (< 3q) + 104(RSP) (< q) < 4q -> * eq (200(RSP), < q) -> sum2 +=
	LOAD_V2_LAZY(R24)
	LDP  104(RSP), (R6, R7)
	LDP  120(RSP), (R8, R9)
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5
	MOVD 200(RSP), R1
	MUL_WORD_0()
	MOVD 208(RSP), R1
	MUL_WORD_N()
	MOVD 216(RSP), R1
	MUL_WORD_N()
	MOVD 224(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  40(RSP), (R2, R3)
	LDP  56(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 40(RSP)
	STP  (R8, R9), 56(RSP)

	// ======================== X = Inf ========================
	// dA = (a[bh] - a[b]) mod q -> 136(RSP)
	ADD  R25, R26, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	LDP  0(R26), (R6, R7)
	LDP  16(R26), (R8, R9)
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
	STP  (R2, R3), 136(RSP)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 152(RSP)

	// dB = (b[bh] - b[b]) mod q -> 168(RSP)
	ADD  R25, R17, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	LDP  0(R17), (R6, R7)
	LDP  16(R17), (R8, R9)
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
	STP  (R2, R3), 168(RSP)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 184(RSP)

	// dQM = qm[bh] - qm[b] + q (< 2q) -> R2..R5
	ADD  R25, R21, R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	LDP  0(R21), (R6, R7)
	LDP  16(R21), (R8, R9)
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R13, R2, R2
	ADCS R14, R3, R3
	ADCS R15, R4, R4
	ADC  R16, R5, R5

	// p = dQM (< 2q) * dA (< q) (< 2q)
	MOVD 136(RSP), R1
	MUL_WORD_0()
	MOVD 144(RSP), R1
	MUL_WORD_N()
	MOVD 152(RSP), R1
	MUL_WORD_N()
	MOVD 160(RSP), R1
	MUL_WORD_N()

	// p = p (< 2q) * dB (< q) (< 2q)
	MOVD R6, R2
	MOVD R7, R3
	MOVD R8, R4
	MOVD R9, R5
	MOVD 168(RSP), R1
	MUL_WORD_0()
	MOVD 176(RSP), R1
	MUL_WORD_N()
	MOVD 184(RSP), R1
	MUL_WORD_N()
	MOVD 192(RSP), R1
	MUL_WORD_N()

	// sumInf += p (< 2q) * eq (200(RSP), < q)
	MOVD R6, R2
	MOVD R7, R3
	MOVD R8, R4
	MOVD R9, R5
	MOVD 200(RSP), R1
	MUL_WORD_0()
	MOVD 208(RSP), R1
	MUL_WORD_N()
	MOVD 216(RSP), R1
	MUL_WORD_N()
	MOVD 224(RSP), R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)
	LDP  72(RSP), (R2, R3)
	LDP  88(RSP), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 72(RSP)
	STP  (R8, R9), 88(RSP)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	ADD  $32, R23
	ADD  $32, R24
	ADD  $32, R26
	ADD  $32, R17
	MOVD 232(RSP), R0
	ADD  $32, R0
	MOVD R0, 232(RSP)
	MOVD 240(RSP), R0
	ADD  $32, R0
	MOVD R0, 240(RSP)
	SUBS $1, R22
	BNE  gateGruenLoop

gateGruenStore:
	MOVD 248(RSP), R0
	MOVD 88(R0), R1      // sum1
	LDP  8(RSP), (R2, R3)
	STP  (R2, R3), 0(R1)
	LDP  24(RSP), (R2, R3)
	STP  (R2, R3), 16(R1)
	MOVD 96(R0), R1      // sum2
	LDP  40(RSP), (R2, R3)
	STP  (R2, R3), 0(R1)
	LDP  56(RSP), (R2, R3)
	STP  (R2, R3), 16(R1)
	MOVD 104(R0), R1     // sumInf
	LDP  72(RSP), (R2, R3)
	STP  (R2, R3), 0(R1)
	LDP  88(RSP), (R2, R3)
	STP  (R2, R3), 16(R1)
	RET

// func eqLevelSplitAsm(dst, prev, pt *fr.Element, m int)
// Computes for x in [0, m):
//   t = prev[x] * (*pt)
//   dst[x]   = prev[x] - t
//   dst[x+m] = t
// Precondition: m > 0, prev[x], *pt < q.
TEXT ·eqLevelSplitAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD dst+0(FP), R19
	MOVD prev+8(FP), R20
	MOVD pt+16(FP), R21
	MOVD m+24(FP), R22
	CBZ  R22, eqLevelSplitDone

	LDP  0(R21), (R23, R24)
	LDP  16(R21), (R25, R26)
	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)
	ADD  R22<<5, R19, R17    // R17 = &dst[m]

eqLevelSplitLoop:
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
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R17)
	STP  (R8, R9), 16(R17)

	// dst[x] = (prev[x] - t) mod q
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBCS R9, R5, R5
	CSEL CS, ZR, R13, R0
	CSEL CS, ZR, R14, R1
	CSEL CS, ZR, R15, R10
	CSEL CS, ZR, R16, R12
	ADDS R0, R2, R2
	ADCS R1, R3, R3
	ADCS R10, R4, R4
	ADC  R12, R5, R5
	STP  (R2, R3), 0(R19)
	STP  (R4, R5), 16(R19)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R17
	SUBS $1, R22
	BNE  eqLevelSplitLoop

eqLevelSplitDone:
	RET

// func wiringLeavesAsm(num, den, w, sigma, beta, gamma, id, one *fr.Element, n int)
// Computes for i in [0, n):
//   bw     = beta * w[i] + gamma
//   num[i] = bw + id
//   den[i] = bw + sigma[i]
//   id    += one
// Precondition: all inputs < q, n >= 0.
TEXT ·wiringLeavesAsm(SB), NOFRAME|NOSPLIT, $0-72
	MOVD num+0(FP), R19
	MOVD den+8(FP), R20
	MOVD w+16(FP), R21
	MOVD sigma+24(FP), R17
	MOVD beta+32(FP), R0
	LDP  0(R0), (R23, R24)
	LDP  16(R0), (R25, R26)
	MOVD gamma+40(FP), R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	FMOVD R2, F0
	FMOVD R3, F1
	FMOVD R4, F2
	FMOVD R5, F3
	MOVD id+48(FP), R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	FMOVD R2, F4
	FMOVD R3, F5
	FMOVD R4, F6
	FMOVD R5, F7
	MOVD one+56(FP), R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	FMOVD R2, F8
	FMOVD R3, F9
	FMOVD R4, F10
	FMOVD R5, F11
	MOVD n+64(FP), R22
	CBZ  R22, wiringLeavesDone

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

wiringLeavesLoop:
	// bw = montMul(w[i], beta) < q
	LDP  0(R21), (R2, R3)
	LDP  16(R21), (R4, R5)
	MOVD R23, R1
	MUL_WORD_0()
	MOVD R24, R1
	MUL_WORD_N()
	MOVD R25, R1
	MUL_WORD_N()
	MOVD R26, R1
	MUL_WORD_N()
	REDUCE_Q(R6, R7, R8, R9)

	// bw = (bw + gamma) mod q
	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	FMOVD R6, F12
	FMOVD R7, F13
	FMOVD R8, F14
	FMOVD R9, F15

	// num[i] = (bw + id) mod q
	FMOVD F4, R2
	FMOVD F5, R3
	FMOVD F6, R4
	FMOVD F7, R5
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R19)
	STP  (R8, R9), 16(R19)

	// id = (id + one) mod q
	FMOVD F8, R6
	FMOVD F9, R7
	FMOVD F10, R8
	FMOVD F11, R9
	ADDS R6, R2, R2
	ADCS R7, R3, R3
	ADCS R8, R4, R4
	ADC  R9, R5, R5
	REDUCE_Q(R2, R3, R4, R5)
	FMOVD R2, F4
	FMOVD R3, F5
	FMOVD R4, F6
	FMOVD R5, F7

	// den[i] = (bw + sigma[i]) mod q
	FMOVD F12, R6
	FMOVD F13, R7
	FMOVD F14, R8
	FMOVD F15, R9
	LDP  0(R17), (R2, R3)
	LDP  16(R17), (R4, R5)
	ADDS R2, R6, R6
	ADCS R3, R7, R7
	ADCS R4, R8, R8
	ADC  R5, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	STP  (R6, R7), 0(R20)
	STP  (R8, R9), 16(R20)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $32, R21
	ADD  $32, R17
	SUBS $1, R22
	BNE  wiringLeavesLoop

wiringLeavesDone:
	RET

// func logUpCombineLayerAsm(curP, curQ, nextP, nextQ *fr.Element, n int)
// Computes for x in [0, n):
//   curP[x] = nextP[2*x]*nextQ[2*x+1] + nextP[2*x+1]*nextQ[2*x] (single 512-bit reduction)
//   curQ[x] = nextQ[2*x]*nextQ[2*x+1]
// Precondition: all inputs < q, n >= 0.
TEXT ·logUpCombineLayerAsm(SB), NOFRAME|NOSPLIT, $0-40
	MOVD curP+0(FP), R19
	MOVD curQ+8(FP), R20
	MOVD nextP+16(FP), R21
	MOVD nextQ+24(FP), R17
	MOVD n+32(FP), R22
	CBZ  R22, logUpCombineDone

	LDP  ·frModulus+0(SB), (R2, R3)
	LDP  ·frModulus+16(SB), (R4, R5)
	FMOVD R2, F0
	FMOVD R3, F1
	FMOVD R4, F2
	FMOVD R5, F3
	MOVD $QINVNEG, R16

logUpCombineLoop:
	// acc = pL * qR + pR * qL (< 2*q^2 < 2^512)
	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15

	LDP  0(R21), (R2, R3)      // pL
	LDP  16(R21), (R4, R5)
	LDP  32(R17), (R23, R24)   // qR
	LDP  48(R17), (R25, R26)
	FMOVD R23, F4
	FMOVD R24, F5
	FMOVD R25, F6
	FMOVD R26, F7
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	LDP  32(R21), (R2, R3)     // pR
	LDP  48(R21), (R4, R5)
	LDP  0(R17), (R23, R24)    // qL
	LDP  16(R17), (R25, R26)
	FMOVD R23, F8
	FMOVD R24, F9
	FMOVD R25, F10
	FMOVD R26, F11
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	// Single 4-step Montgomery reduction -> R12..R15 < 2q
	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	MUL  R8, R16, R6
	MAC8_LIMB_0(R6)
	MUL  R9, R16, R6
	MAC8_LIMB_1(R6)
	MUL  R10, R16, R6
	MAC8_LIMB_2(R6)
	MUL  R11, R16, R6
	MAC8_LIMB_3(R6)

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

	// curQ[x] = qL * qR
	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15
	FMOVD F8, R2
	FMOVD F9, R3
	FMOVD F10, R4
	FMOVD F11, R5
	FMOVD F4, R23
	FMOVD F5, R24
	FMOVD F6, R25
	FMOVD F7, R26
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	FMOVD F0, R2
	FMOVD F1, R3
	FMOVD F2, R4
	FMOVD F3, R5
	MUL  R8, R16, R6
	MAC8_LIMB_0(R6)
	MUL  R9, R16, R6
	MAC8_LIMB_1(R6)
	MUL  R10, R16, R6
	MAC8_LIMB_2(R6)
	MUL  R11, R16, R6
	MAC8_LIMB_3(R6)

	SUBS R2, R12, R6
	SBCS R3, R13, R7
	SBCS R4, R14, R8
	SBCS R5, R15, R9
	CSEL CS, R6, R12, R12
	CSEL CS, R7, R13, R13
	STP  (R12, R13), 0(R20)
	CSEL CS, R8, R14, R14
	CSEL CS, R9, R15, R15
	STP  (R14, R15), 16(R20)

	ADD  $32, R19
	ADD  $32, R20
	ADD  $64, R21
	ADD  $64, R17
	SUBS $1, R22
	BNE  logUpCombineLoop

logUpCombineDone:
	RET

// func logUpBuildLeavesAsm(dstQ, id, col1, col2, beta, beta2, gamma *fr.Element, n int)
// Computes for i in [0, n):
//   dstQ[i] = gamma + id[i] + beta*col1[i] + beta2*col2[i] (single 512-bit reduction)
// Precondition: all inputs < q, n >= 0.
TEXT ·logUpBuildLeavesAsm(SB), NOFRAME|NOSPLIT, $0-64
	MOVD dstQ+0(FP), R19
	MOVD id+8(FP), R20
	MOVD col1+16(FP), R21
	MOVD col2+24(FP), R17
	MOVD beta+32(FP), R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	FMOVD R2, F0
	FMOVD R3, F1
	FMOVD R4, F2
	FMOVD R5, F3
	MOVD beta2+40(FP), R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	FMOVD R2, F4
	FMOVD R3, F5
	FMOVD R4, F6
	FMOVD R5, F7
	MOVD gamma+48(FP), R0
	LDP  0(R0), (R2, R3)
	LDP  16(R0), (R4, R5)
	FMOVD R2, F12
	FMOVD R3, F13
	FMOVD R4, F14
	FMOVD R5, F15
	MOVD n+56(FP), R22
	CBZ  R22, logUpBuildLeavesDone

	LDP  ·frModulus+0(SB), (R2, R3)
	LDP  ·frModulus+16(SB), (R4, R5)
	FMOVD R2, F8
	FMOVD R3, F9
	FMOVD R4, F10
	FMOVD R5, F11
	MOVD $QINVNEG, R16

logUpBuildLeavesLoop:
	MOVD ZR, R8
	MOVD ZR, R9
	MOVD ZR, R10
	MOVD ZR, R11
	MOVD ZR, R12
	MOVD ZR, R13
	MOVD ZR, R14
	MOVD ZR, R15

	LDP   0(R21), (R2, R3)
	LDP   16(R21), (R4, R5)
	FMOVD F0, R23
	FMOVD F1, R24
	FMOVD F2, R25
	FMOVD F3, R26
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	LDP   0(R17), (R2, R3)
	LDP   16(R17), (R4, R5)
	FMOVD F4, R23
	FMOVD F5, R24
	FMOVD F6, R25
	FMOVD F7, R26
	MAC8_LIMB_0(R23)
	MAC8_LIMB_1(R24)
	MAC8_LIMB_2(R25)
	MAC8_LIMB_3(R26)

	FMOVD F8, R2
	FMOVD F9, R3
	FMOVD F10, R4
	FMOVD F11, R5
	MUL  R8, R16, R6
	MAC8_LIMB_0(R6)
	MUL  R9, R16, R6
	MAC8_LIMB_1(R6)
	MUL  R10, R16, R6
	MAC8_LIMB_2(R6)
	MUL  R11, R16, R6
	MAC8_LIMB_3(R6)

	// Reduce R12..R15 to [0, q)
	SUBS R2, R12, R6
	SBCS R3, R13, R7
	SBCS R4, R14, R8
	SBCS R5, R15, R9
	CSEL CS, R6, R12, R12
	CSEL CS, R7, R13, R13
	CSEL CS, R8, R14, R14
	CSEL CS, R9, R15, R15

	// + id[i] mod q
	LDP  0(R20), (R6, R7)
	LDP  16(R20), (R8, R9)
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
	CSEL CS, R8, R14, R14
	CSEL CS, R9, R15, R15

	// + gamma mod q
	FMOVD F12, R6
	FMOVD F13, R7
	FMOVD F14, R8
	FMOVD F15, R9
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
	ADD  $32, R17
	SUBS $1, R22
	BNE  logUpBuildLeavesLoop

logUpBuildLeavesDone:
	RET
