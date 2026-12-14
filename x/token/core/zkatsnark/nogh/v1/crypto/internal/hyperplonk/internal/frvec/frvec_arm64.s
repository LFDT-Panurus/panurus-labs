/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

//go:build arm64 && !purego

#include "textflag.h"

#define QINVNEG 0xc2e1f593efffffff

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
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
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

// func productEvalRange0Asm(fLo, fHi, wLo, wHi *fr.Element, n int, out *fr.Element)
// Accumulates into out[0..2] (must be initialized, typically zero):
//   out[0] += Σ fLo[i] * wLo[i]
//   out[1] += Σ fHi[i] * wHi[i]
//   out[2] += Σ (2*fHi[i] - fLo[i]) * (2*wHi[i] - wLo[i])
TEXT ·productEvalRange0Asm(SB), NOSPLIT, $96-48
	// Stack layout (0(RSP)..7(RSP) holds Go's saved LR):
	//    8(RSP)..39(RSP):  acc0 (out[0])
	//   40(RSP)..71(RSP):  acc1 (out[1])
	//   72(RSP)..103(RSP): acc2 (out[2])
	MOVD fLo+0(FP), R19
	MOVD fHi+8(FP), R20
	MOVD wLo+16(FP), R21
	MOVD wHi+24(FP), R23
	MOVD n+32(FP), R22
	MOVD out+40(FP), R24
	CBZ  R22, prod0Done

	// Load initial out[0..2] to stack
	LDP  0(R24), (R0, R1)
	STP  (R0, R1), 8(RSP)
	LDP  16(R24), (R0, R1)
	STP  (R0, R1), 24(RSP)
	LDP  32(R24), (R0, R1)
	STP  (R0, R1), 40(RSP)
	LDP  48(R24), (R0, R1)
	STP  (R0, R1), 56(RSP)
	LDP  64(R24), (R0, R1)
	STP  (R0, R1), 72(RSP)
	LDP  80(R24), (R0, R1)
	STP  (R0, R1), 88(RSP)

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

prod0Loop:
	// 1. acc0 += fLo[i] * wLo[i]
	LDP  0(R19), (R2, R3)
	LDP  16(R19), (R4, R5)
	MOVD 0(R21), R1
	MUL_WORD_0()
	MOVD 8(R21), R1
	MUL_WORD_N()
	MOVD 16(R21), R1
	MUL_WORD_N()
	MOVD 24(R21), R1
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

	// 2. acc1 += fHi[i] * wHi[i]
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	MOVD 0(R23), R1
	MUL_WORD_0()
	MOVD 8(R23), R1
	MUL_WORD_N()
	MOVD 16(R23), R1
	MUL_WORD_N()
	MOVD 24(R23), R1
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

	// 3. f2 = 2*fHi[i] - fLo[i] + q  (in (0, 3q) < 4q) -> in R2..R5
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	ADDS R2, R2, R2
	ADCS R3, R3, R3
	ADCS R4, R4, R4
	ADC  R5, R5, R5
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

	// w2 = (2*wHi[i] - wLo[i]) mod q  (canonical < q) -> in R25, R26, R24, R17 (avoids Go arm64 REGTMP R27)
	LDP  0(R23), (R6, R7)
	LDP  16(R23), (R8, R9)
	ADDS R6, R6, R6
	ADCS R7, R7, R7
	ADCS R8, R8, R8
	ADC  R9, R9, R9
	REDUCE_Q(R6, R7, R8, R9)
	LDP  0(R21), (R0, R1)
	LDP  16(R21), (R10, R12)
	SUBS R0, R6, R6
	SBCS R1, R7, R7
	SBCS R10, R8, R8
	SBCS R12, R9, R9
	CSEL CS, ZR, R13, R0
	CSEL CS, ZR, R14, R1
	CSEL CS, ZR, R15, R10
	CSEL CS, ZR, R16, R12
	ADDS R6, R0, R25
	ADCS R7, R1, R26
	ADCS R8, R10, R24
	ADC  R9, R12, R17

	// prod = montMulLazy(f2 (<3q), w2 (<q)) < 2q
	MOVD R25, R1
	MUL_WORD_0()
	MOVD R26, R1
	MUL_WORD_N()
	MOVD R24, R1
	MUL_WORD_N()
	MOVD R17, R1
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
	SUBS $1, R22
	BNE  prod0Loop

	// Write back out[0..2]
	MOVD out+40(FP), R24
	LDP  8(RSP), (R0, R1)
	STP  (R0, R1), 0(R24)
	LDP  24(RSP), (R0, R1)
	STP  (R0, R1), 16(R24)
	LDP  40(RSP), (R0, R1)
	STP  (R0, R1), 32(R24)
	LDP  56(RSP), (R0, R1)
	STP  (R0, R1), 48(R24)
	LDP  72(RSP), (R0, R1)
	STP  (R0, R1), 64(R24)
	LDP  88(RSP), (R0, R1)
	STP  (R0, R1), 80(R24)

prod0Done:
	RET

// func layerGruenEvalAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)
// Computes:
//   *sum1   = Σ eq[i] * (l1Hi[i]*r1Hi[i] + l2Hi[i]*r2Hi[i])
//   *sumInf = Σ eq[i] * ((l1Hi[i]-l1Lo[i])*(r1Hi[i]-r1Lo[i]) + (l2Hi[i]-l2Lo[i])*(r2Hi[i]-r2Lo[i]))
TEXT ·layerGruenEvalAsm(SB), NOSPLIT, $144-96
	// Stack layout (0(RSP)..7(RSP) holds Go's saved LR):
	//    8(RSP)..39(RSP):  sum1
	//   40(RSP)..71(RSP):  sumInf
	//   72(RSP)..103(RSP): tmp1
	//  104(RSP)..135(RSP): tmp2
	//  136(RSP)..143(RSP): r2Hi pointer (avoids Go arm64 REGTMP R27)
	MOVD n+72(FP), R22
	STP  (ZR, ZR), 8(RSP)
	STP  (ZR, ZR), 24(RSP)
	STP  (ZR, ZR), 40(RSP)
	STP  (ZR, ZR), 56(RSP)
	CBZ  R22, layerGruenStore

	MOVD l1Lo+0(FP), R19
	MOVD l1Hi+8(FP), R20
	MOVD r1Lo+16(FP), R21
	MOVD r1Hi+24(FP), R23
	MOVD l2Lo+32(FP), R24
	MOVD l2Hi+40(FP), R25
	MOVD r2Lo+48(FP), R26
	MOVD r2Hi+56(FP), R0
	MOVD R0, 136(RSP)
	MOVD eq+64(FP), R17

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

layerGruenLoop:
	// --- X = 1: p1 = l1Hi * r1Hi, p2 = l2Hi * r2Hi, sum1 += (p1 + p2) * eq ---
	LDP  0(R20), (R2, R3)
	LDP  16(R20), (R4, R5)
	MOVD 0(R23), R1
	MUL_WORD_0()
	MOVD 8(R23), R1
	MUL_WORD_N()
	MOVD 16(R23), R1
	MUL_WORD_N()
	MOVD 24(R23), R1
	MUL_WORD_N()
	// Save p1 (< 2q) to 72(RSP)
	STP  (R6, R7), 72(RSP)
	STP  (R8, R9), 88(RSP)

	LDP  0(R25), (R2, R3)
	LDP  16(R25), (R4, R5)
	MOVD 136(RSP), R0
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
	// p1 (< 2q) + p2 (< 2q) < 4q -> directly feed into CIOS with eq (< q)!
	LDP  72(RSP), (R2, R3)
	LDP  88(RSP), (R4, R5)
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

	// --- X = Inf: dL1*dR1 + dL2*dR2, then * eq ---
	// dR1 = (r1Hi - r1Lo) mod q -> store to 72(RSP)
	LDP  0(R23), (R2, R3)
	LDP  16(R23), (R4, R5)
	LDP  0(R21), (R6, R7)
	LDP  16(R21), (R8, R9)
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
	STP  (R2, R3), 72(RSP)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 88(RSP)

	// dL1 = l1Hi - l1Lo + q (< 2q) -> R2..R5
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

	// q1 = montMulLazy(dL1 (<2q), dR1 (<q)) < 2q
	MOVD 72(RSP), R1
	MUL_WORD_0()
	MOVD 80(RSP), R1
	MUL_WORD_N()
	MOVD 88(RSP), R1
	MUL_WORD_N()
	MOVD 96(RSP), R1
	MUL_WORD_N()
	// Save q1 (< 2q) to 72(RSP)
	STP  (R6, R7), 72(RSP)
	STP  (R8, R9), 88(RSP)

	// dR2 = (r2Hi - r2Lo) mod q -> store to 104(RSP)
	MOVD 136(RSP), R0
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
	STP  (R2, R3), 104(RSP)
	ADCS R4, R8, R4
	ADC  R5, R9, R5
	STP  (R4, R5), 120(RSP)

	// dL2 = l2Hi - l2Lo + q (< 2q) -> R2..R5
	LDP  0(R25), (R2, R3)
	LDP  16(R25), (R4, R5)
	LDP  0(R24), (R6, R7)
	LDP  16(R24), (R8, R9)
	SUBS R6, R2, R2
	SBCS R7, R3, R3
	SBCS R8, R4, R4
	SBC  R9, R5, R5
	ADDS R13, R2, R2
	ADCS R14, R3, R3
	ADCS R15, R4, R4
	ADC  R16, R5, R5

	// q2 = montMulLazy(dL2 (<2q), dR2 (<q)) < 2q
	MOVD 104(RSP), R1
	MUL_WORD_0()
	MOVD 112(RSP), R1
	MUL_WORD_N()
	MOVD 120(RSP), R1
	MUL_WORD_N()
	MOVD 128(RSP), R1
	MUL_WORD_N()

	// q1 (< 2q) + q2 (< 2q) < 4q -> directly feed into CIOS with eq (< q)!
	LDP  72(RSP), (R2, R3)
	LDP  88(RSP), (R4, R5)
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
	MOVD 136(RSP), R0
	ADD  $32, R0
	MOVD R0, 136(RSP)
	ADD  $32, R17
	SUBS $1, R22
	BNE  layerGruenLoop

layerGruenStore:
	MOVD sum1+80(FP), R0
	MOVD sumInf+88(FP), R1
	LDP  8(RSP), (R2, R3)
	STP  (R2, R3), 0(R0)
	LDP  24(RSP), (R2, R3)
	STP  (R2, R3), 16(R0)
	LDP  40(RSP), (R2, R3)
	STP  (R2, R3), 0(R1)
	LDP  56(RSP), (R2, R3)
	STP  (R2, R3), 16(R1)
	RET

// func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)
// Computes *out = (Σ_{i=0}^{n-1} a[i] * b[i]) mod q.
TEXT ·innerProdAsm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD a+0(FP), R19
	MOVD b+8(FP), R20
	MOVD n+16(FP), R22
	MOVD out+24(FP), R21

	MOVD ZR, R23
	MOVD ZR, R24
	MOVD ZR, R25
	MOVD ZR, R26
	CBZ  R22, ipStore

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

ipLoop:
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
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R23, R6, R23
	ADCS R24, R7, R24
	ADCS R25, R8, R25
	ADC  R26, R9, R26
	REDUCE_Q(R23, R24, R25, R26)

	ADD  $32, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  ipLoop

ipStore:
	STP (R23, R24), 0(R21)
	STP (R25, R26), 16(R21)
	RET

// func innerProdStrided4Asm(t, eq *fr.Element, n int, out *fr.Element)
// Computes *out = (Σ_{i=0}^{n-1} t[4*i] * eq[i]) mod q.
// Caller passes &table[col] as t.
TEXT ·innerProdStrided4Asm(SB), NOFRAME|NOSPLIT, $0-32
	MOVD t+0(FP), R19
	MOVD eq+8(FP), R20
	MOVD n+16(FP), R22
	MOVD out+24(FP), R21

	MOVD ZR, R23
	MOVD ZR, R24
	MOVD ZR, R25
	MOVD ZR, R26
	CBZ  R22, ips4Store

	MOVD $QINVNEG, R11
	LDP  ·frModulus+0(SB), (R13, R14)
	LDP  ·frModulus+16(SB), (R15, R16)

ips4Loop:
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
	REDUCE_Q(R6, R7, R8, R9)
	ADDS R23, R6, R23
	ADCS R24, R7, R24
	ADCS R25, R8, R25
	ADC  R26, R9, R26
	REDUCE_Q(R23, R24, R25, R26)

	ADD  $128, R19
	ADD  $32, R20
	SUBS $1, R22
	BNE  ips4Loop

ips4Store:
	STP (R23, R24), 0(R21)
	STP (R25, R26), 16(R21)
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
