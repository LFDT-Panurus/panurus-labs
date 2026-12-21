//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

// BN254 scalar field modulus q = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
// qInvNeg = -q^{-1} mod 2^64 = 0xc2e1f593efffffff
#define QINVNEG 0xc2e1f593efffffff

// REDUCE_2Q reduces (A0..A3) in [0, 4q) to [0, 2q) in place using T0..T3.
#define REDUCE_2Q(A0, A1, A2, A3, T0, T1, T2, T3) \
	MOVQ A0, T0; SUBQ ·frModulus2+0(SB), T0; \
	MOVQ A1, T1; SBBQ ·frModulus2+8(SB), T1; \
	MOVQ A2, T2; SBBQ ·frModulus2+16(SB), T2; \
	MOVQ A3, T3; SBBQ ·frModulus2+24(SB), T3; \
	CMOVQCC T0, A0; \
	CMOVQCC T1, A1; \
	CMOVQCC T2, A2; \
	CMOVQCC T3, A3

// REDUCE_Q reduces (A0..A3) in [0, 2q) to canonical [0, q) in place using T0..T3.
#define REDUCE_Q(A0, A1, A2, A3, T0, T1, T2, T3) \
	MOVQ A0, T0; SUBQ ·frModulus+0(SB), T0; \
	MOVQ A1, T1; SBBQ ·frModulus+8(SB), T1; \
	MOVQ A2, T2; SBBQ ·frModulus+16(SB), T2; \
	MOVQ A3, T3; SBBQ ·frModulus+24(SB), T3; \
	CMOVQCC T0, A0; \
	CMOVQCC T1, A1; \
	CMOVQCC T2, A2; \
	CMOVQCC T3, A3

// MONT_REDUCE_STEP performs (t + m*q) >> 64 where m = T0 * QINVNEG mod 2^64.
// Output: T1..T4 = new t0..t3. Clobbers AX, BX, DX, BP, T0.
#define MONT_REDUCE_STEP(T0, T1, T2, T3, T4) \
	MOVQ  $QINVNEG, DX; \
	IMULQ T0, DX; \
	XORQ  BP, BP; \
	MULXQ ·frModulus+0(SB), AX, BX;  ADCXQ AX, T0; ADOXQ BX, T1; \
	MULXQ ·frModulus+8(SB), AX, BX;  ADCXQ AX, T1; ADOXQ BX, T2; \
	MULXQ ·frModulus+16(SB), AX, BX; ADCXQ AX, T2; ADOXQ BX, T3; \
	MULXQ ·frModulus+24(SB), AX, BX; ADCXQ AX, T3; ADOXQ BX, T4; ADCXQ BP, T4

#define CIOS_STEP_0(XP, YP) \
	MOVQ  0(YP), DX; \
	MULXQ 0(XP), R8, R9; \
	MULXQ 8(XP), AX, R10;  ADDQ AX, R9; \
	MULXQ 16(XP), AX, R11; ADCQ AX, R10; \
	MULXQ 24(XP), AX, CX;  ADCQ AX, R11; ADCQ $0, CX; \
	MONT_REDUCE_STEP(R8, R9, R10, R11, CX)

#define CIOS_STEP_N(XP, YOFF, YP, T0, T1, T2, T3, T4) \
	MOVQ  YOFF(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, T0; ADOXQ BX, T1; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, T1; ADOXQ BX, T2; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, T2; ADOXQ BX, T3; \
	MULXQ 24(XP), AX, T4; ADCXQ AX, T3; ADOXQ BP, T4; ADCXQ BP, T4; \
	MONT_REDUCE_STEP(T0, T1, T2, T3, T4)

// MONT_MUL_MEM computes canonical montMul(*XP, *YP) in [0, q) into (CX, R8, R9, R10).
// Preserves XP, YP, SI, DI, R12..R15. Clobbers AX, BX, CX, DX, BP, R8..R11.
#define MONT_MUL_MEM(XP, YP) \
	CIOS_STEP_0(XP, YP); \
	CIOS_STEP_N(XP, 8, YP, R9, R10, R11, CX, R8); \
	CIOS_STEP_N(XP, 16, YP, R10, R11, CX, R8, R9); \
	CIOS_STEP_N(XP, 24, YP, R11, CX, R8, R9, R10); \
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)

// MUL_ACC_512_SP computes 512-bit product (*XP) * (*YP) and adds it into the
// 8-limb accumulator at (OFF)(SP)..(OFF+56)(SP).
// Invariant: upper 4 limbs at (OFF+32)(SP) remain < 2^255 (bit 63 of limb 7 is 0),
// subtracting 2*q only on the rare (~5%) iteration when bit 63 becomes 1.
// Preserves XP, YP, SI, DI, R12..R15. Clobbers AX, BX, CX, DX, BP, R8..R11.
#define MUL_ACC_512_SP(XP, YP, OFF, LBL) \
	/* Word 0 of Y -> (R8, R9, R10, R11, CX) = x * y0 */ \
	MOVQ  0(YP), DX; \
	MULXQ 0(XP), R8, R9; \
	MULXQ 8(XP), AX, R10;  ADDQ AX, R9; \
	MULXQ 16(XP), AX, R11; ADCQ AX, R10; \
	MULXQ 24(XP), AX, CX;  ADCQ AX, R11; ADCQ $0, CX; \
	ADDQ R8, (OFF+0)(SP); \
	ADCQ $0, R9; ADCQ $0, R10; ADCQ $0, R11; ADCQ $0, CX; \
	/* Word 1 of Y -> add to (R9, R10, R11, CX, R8) */ \
	MOVQ  8(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, R9;  ADOXQ BX, R10; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, R10; ADOXQ BX, R11; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 24(XP), AX, R8; ADCXQ AX, CX;  ADOXQ BP, R8; ADCXQ BP, R8; \
	ADDQ R9, (OFF+8)(SP); \
	ADCQ $0, R10; ADCQ $0, R11; ADCQ $0, CX; ADCQ $0, R8; \
	/* Word 2 of Y -> add to (R10, R11, CX, R8, R9) */ \
	MOVQ  16(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;  ADCXQ AX, R10; ADOXQ BX, R11; \
	MULXQ 8(XP), AX, BX;  ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 16(XP), AX, BX; ADCXQ AX, CX;  ADOXQ BX, R8; \
	MULXQ 24(XP), AX, R9; ADCXQ AX, R8;  ADOXQ BP, R9; ADCXQ BP, R9; \
	ADDQ R10, (OFF+16)(SP); \
	ADCQ $0, R11; ADCQ $0, CX; ADCQ $0, R8; ADCQ $0, R9; \
	/* Word 3 of Y -> add to (R11, CX, R8, R9, R10) */ \
	MOVQ  24(YP), DX; \
	XORQ  BP, BP; \
	MULXQ 0(XP), AX, BX;   ADCXQ AX, R11; ADOXQ BX, CX; \
	MULXQ 8(XP), AX, BX;   ADCXQ AX, CX;  ADOXQ BX, R8; \
	MULXQ 16(XP), AX, BX;  ADCXQ AX, R8;  ADOXQ BX, R9; \
	MULXQ 24(XP), AX, R10; ADCXQ AX, R9;  ADOXQ BP, R10; ADCXQ BP, R10; \
	ADDQ R11, (OFF+24)(SP); \
	ADCQ (OFF+32)(SP), CX; \
	ADCQ (OFF+40)(SP), R8; \
	ADCQ (OFF+48)(SP), R9; \
	ADCQ (OFF+56)(SP), R10; \
	TESTQ R10, R10; \
	JNS  LBL; \
	SUBQ ·frModulus2+0(SB), CX; \
	SBBQ ·frModulus2+8(SB), R8; \
	SBBQ ·frModulus2+16(SB), R9; \
	SBBQ ·frModulus2+24(SB), R10; \
LBL: \
	MOVQ CX, (OFF+32)(SP); MOVQ R8, (OFF+40)(SP); MOVQ R9, (OFF+48)(SP); MOVQ R10, (OFF+56)(SP)

// FINALIZE_512_SP reduces the 8-limb accumulator at (OFF)(SP) by R^{-1} mod q
// into canonical [0, q) at *OUTP:
//   result = (reduceQ(S_hi) + montReduce(S_lo)) mod q.
#define FINALIZE_512_SP(OFF, OUTP) \
	MOVQ (OFF+32)(SP), AX; MOVQ (OFF+40)(SP), BX; MOVQ (OFF+48)(SP), DX; MOVQ (OFF+56)(SP), BP; \
	REDUCE_2Q(AX, BX, DX, BP, R8, R9, R10, R11); \
	REDUCE_Q(AX, BX, DX, BP, R8, R9, R10, R11); \
	MOVQ AX, (OFF+32)(SP); MOVQ BX, (OFF+40)(SP); MOVQ DX, (OFF+48)(SP); MOVQ BP, (OFF+56)(SP); \
	MOVQ (OFF+0)(SP), R8; \
	MOVQ (OFF+8)(SP), R9; \
	MOVQ (OFF+16)(SP), R10; \
	MOVQ (OFF+24)(SP), R11; \
	XORQ CX, CX; \
	MONT_REDUCE_STEP(R8, R9, R10, R11, CX); \
	XORQ R8, R8; \
	MONT_REDUCE_STEP(R9, R10, R11, CX, R8); \
	XORQ R9, R9; \
	MONT_REDUCE_STEP(R10, R11, CX, R8, R9); \
	XORQ R10, R10; \
	MONT_REDUCE_STEP(R11, CX, R8, R9, R10); \
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP); \
	ADDQ (OFF+32)(SP), CX; \
	ADCQ (OFF+40)(SP), R8; \
	ADCQ (OFF+48)(SP), R9; \
	ADCQ (OFF+56)(SP), R10; \
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP); \
	MOVQ CX, 0(OUTP); MOVQ R8, 8(OUTP); MOVQ R9, 16(OUTP); MOVQ R10, 24(OUTP)

// LAZY_SUB_PLUS_Q_SP computes (*AP - *BP + q) in [1, 2q-1] < 4q -> (DOFF)(SP).
// Valid input to MONT_MUL_MEM without borrow-masking.
#define LAZY_SUB_PLUS_Q_SP(AP, BP_PTR, DOFF) \
	MOVQ 0(AP), AX;  SUBQ 0(BP_PTR), AX; \
	MOVQ 8(AP), BX;  SBBQ 8(BP_PTR), BX; \
	MOVQ 16(AP), CX; SBBQ 16(BP_PTR), CX; \
	MOVQ 24(AP), DX; SBBQ 24(BP_PTR), DX; \
	ADDQ ·frModulus+0(SB), AX;  ADCQ ·frModulus+8(SB), BX; \
	ADCQ ·frModulus+16(SB), CX; ADCQ ·frModulus+24(SB), DX; \
	MOVQ AX, (DOFF+0)(SP); MOVQ BX, (DOFF+8)(SP); MOVQ CX, (DOFF+16)(SP); MOVQ DX, (DOFF+24)(SP)

// SUB_TO_SP computes (*AP - *BP) mod q -> (DOFF)(SP).
// Clobbers AX, BX, CX, DX, BP, R8..R11.
#define SUB_TO_SP(AP, BP_PTR, DOFF) \
	MOVQ 0(AP), AX;  SUBQ 0(BP_PTR), AX; \
	MOVQ 8(AP), BX;  SBBQ 8(BP_PTR), BX; \
	MOVQ 16(AP), CX; SBBQ 16(BP_PTR), CX; \
	MOVQ 24(AP), DX; SBBQ 24(BP_PTR), DX; \
	SBBQ BP, BP; \
	MOVQ ·frModulus+0(SB), R8;  ANDQ BP, R8; \
	MOVQ ·frModulus+8(SB), R9;  ANDQ BP, R9; \
	MOVQ ·frModulus+16(SB), R10; ANDQ BP, R10; \
	MOVQ ·frModulus+24(SB), R11; ANDQ BP, R11; \
	ADDQ R8, AX; ADCQ R9, BX; ADCQ R10, CX; ADCQ R11, DX; \
	MOVQ AX, (DOFF+0)(SP); MOVQ BX, (DOFF+8)(SP); MOVQ CX, (DOFF+16)(SP); MOVQ DX, (DOFF+24)(SP)

// TWO_HI_MINUS_LO_SP computes (2*(*HIP) - *LOP) mod q -> (DOFF)(SP).
#define TWO_HI_MINUS_LO_SP(HIP, LOP, DOFF) \
	MOVQ 0(HIP), AX;  ADDQ AX, AX; \
	MOVQ 8(HIP), BX;  ADCQ BX, BX; \
	MOVQ 16(HIP), CX; ADCQ CX, CX; \
	MOVQ 24(HIP), DX; ADCQ DX, DX; \
	REDUCE_Q(AX, BX, CX, DX, R8, R9, R10, R11); \
	SUBQ 0(LOP), AX; SBBQ 8(LOP), BX; SBBQ 16(LOP), CX; SBBQ 24(LOP), DX; \
	SBBQ BP, BP; \
	MOVQ ·frModulus+0(SB), R8;  ANDQ BP, R8; \
	MOVQ ·frModulus+8(SB), R9;  ANDQ BP, R9; \
	MOVQ ·frModulus+16(SB), R10; ANDQ BP, R10; \
	MOVQ ·frModulus+24(SB), R11; ANDQ BP, R11; \
	ADDQ R8, AX; ADCQ R9, BX; ADCQ R10, CX; ADCQ R11, DX; \
	MOVQ AX, (DOFF+0)(SP); MOVQ BX, (DOFF+8)(SP); MOVQ CX, (DOFF+16)(SP); MOVQ DX, (DOFF+24)(SP)

// func innerProdAsm(a, b *fr.Element, n int, out *fr.Element)
TEXT ·innerProdAsm(SB), NOSPLIT, $64-32
	MOVQ a+0(FP), DI
	MOVQ b+8(FP), SI
	MOVQ n+16(FP), R15
	XORQ AX, AX
	MOVQ AX, 0(SP);  MOVQ AX, 8(SP);  MOVQ AX, 16(SP); MOVQ AX, 24(SP)
	MOVQ AX, 32(SP); MOVQ AX, 40(SP); MOVQ AX, 48(SP); MOVQ AX, 56(SP)
	TESTQ R15, R15
	JZ   ipDone

ipLoop:
	MUL_ACC_512_SP(DI, SI, 0, ipNoRed)
	ADDQ $32, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  ipLoop

ipDone:
	MOVQ out+24(FP), R14
	FINALIZE_512_SP(0, R14)
	RET

// func innerProdStrided4Asm(t, eq *fr.Element, n int, out *fr.Element)
TEXT ·innerProdStrided4Asm(SB), NOSPLIT, $64-32
	MOVQ t+0(FP), DI
	MOVQ eq+8(FP), SI
	MOVQ n+16(FP), R15
	XORQ AX, AX
	MOVQ AX, 0(SP);  MOVQ AX, 8(SP);  MOVQ AX, 16(SP); MOVQ AX, 24(SP)
	MOVQ AX, 32(SP); MOVQ AX, 40(SP); MOVQ AX, 48(SP); MOVQ AX, 56(SP)
	TESTQ R15, R15
	JZ   ips4Done

ips4Loop:
	MUL_ACC_512_SP(DI, SI, 0, ips4NoRed)
	ADDQ $128, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  ips4Loop

ips4Done:
	MOVQ out+24(FP), R14
	FINALIZE_512_SP(0, R14)
	RET

// func productEval2Asm(fLo, fHi, wLo, wHi *fr.Element, n int, out *fr.Element)
// Computes out = sum_i (2*fHi[i] - fLo[i]) * (2*wHi[i] - wLo[i]).
TEXT ·productEval2Asm(SB), NOSPLIT, $136-48
	MOVQ fLo+0(FP), DI
	MOVQ fHi+8(FP), SI
	MOVQ wLo+16(FP), R12
	MOVQ wHi+24(FP), R13
	MOVQ n+32(FP), AX
	MOVQ AX, 128(SP)
	XORQ AX, AX
	MOVQ AX, 0(SP);  MOVQ AX, 8(SP);  MOVQ AX, 16(SP); MOVQ AX, 24(SP)
	MOVQ AX, 32(SP); MOVQ AX, 40(SP); MOVQ AX, 48(SP); MOVQ AX, 56(SP)
	CMPQ 128(SP), $0
	JE   pe2Done

pe2Loop:
	TWO_HI_MINUS_LO_SP(SI, DI, 64)
	TWO_HI_MINUS_LO_SP(R13, R12, 96)
	LEAQ 64(SP), R14
	LEAQ 96(SP), R15
	MUL_ACC_512_SP(R14, R15, 0, pe2NoRed)
	ADDQ $32, DI
	ADDQ $32, SI
	ADDQ $32, R12
	ADDQ $32, R13
	DECQ 128(SP)
	JNZ  pe2Loop

pe2Done:
	MOVQ out+40(FP), R14
	FINALIZE_512_SP(0, R14)
	RET

// func productEval12Asm(fLo, fHi, wLo, wHi *fr.Element, n int, s1, s2 *fr.Element)
// Computes s1 = sum_i fHi[i]*wHi[i] and s2 = sum_i (2*fHi[i]-fLo[i])*(2*wHi[i]-wLo[i]).
TEXT ·productEval12Asm(SB), NOSPLIT, $200-56
	MOVQ fLo+0(FP), DI
	MOVQ fHi+8(FP), SI
	MOVQ wLo+16(FP), R12
	MOVQ wHi+24(FP), R13
	MOVQ n+32(FP), AX
	MOVQ AX, 192(SP)
	XORQ AX, AX
	MOVQ AX, 0(SP);   MOVQ AX, 8(SP);   MOVQ AX, 16(SP);  MOVQ AX, 24(SP)
	MOVQ AX, 32(SP);  MOVQ AX, 40(SP);  MOVQ AX, 48(SP);  MOVQ AX, 56(SP)
	MOVQ AX, 64(SP);  MOVQ AX, 72(SP);  MOVQ AX, 80(SP);  MOVQ AX, 88(SP)
	MOVQ AX, 96(SP);  MOVQ AX, 104(SP); MOVQ AX, 112(SP); MOVQ AX, 120(SP)
	CMPQ 192(SP), $0
	JE   pe12Done

pe12Loop:
	MUL_ACC_512_SP(SI, R13, 0, pe12NoRed1)
	TWO_HI_MINUS_LO_SP(SI, DI, 128)
	TWO_HI_MINUS_LO_SP(R13, R12, 160)
	LEAQ 128(SP), R14
	LEAQ 160(SP), R15
	MUL_ACC_512_SP(R14, R15, 64, pe12NoRed2)
	ADDQ $32, DI
	ADDQ $32, SI
	ADDQ $32, R12
	ADDQ $32, R13
	DECQ 192(SP)
	JNZ  pe12Loop

pe12Done:
	MOVQ s1+40(FP), R14
	FINALIZE_512_SP(0, R14)
	MOVQ s2+48(FP), R14
	FINALIZE_512_SP(64, R14)
	RET

// func foldAsm(lo, hi, r *fr.Element, n int)
// Computes lo[i] = lo[i] + (hi[i] - lo[i]) * r for 0 <= i < n.
TEXT ·foldAsm(SB), NOSPLIT, $32-32
	MOVQ lo+0(FP), DI
	MOVQ hi+8(FP), SI
	MOVQ r+16(FP), R14
	MOVQ n+24(FP), R15
	TESTQ R15, R15
	JZ   foldDone

foldLoop:
	LAZY_SUB_PLUS_Q_SP(SI, DI, 0)
	LEAQ 0(SP), R13
	MONT_MUL_MEM(R13, R14)
	ADDQ 0(DI), CX;  ADCQ 8(DI), R8; ADCQ 16(DI), R9; ADCQ 24(DI), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)
	ADDQ $32, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  foldLoop

foldDone:
	RET

// func foldPublicAsm(lo, hi, r *fr.Element, n int)
// Like foldAsm, skipping elements where hi[i] == lo[i].
TEXT ·foldPublicAsm(SB), NOSPLIT, $32-32
	MOVQ lo+0(FP), DI
	MOVQ hi+8(FP), SI
	MOVQ r+16(FP), R14
	MOVQ n+24(FP), R15
	TESTQ R15, R15
	JZ   foldPubDone

foldPubLoop:
	MOVQ 0(SI), AX;  XORQ 0(DI), AX
	MOVQ 8(SI), BX;  XORQ 8(DI), BX;  ORQ BX, AX
	MOVQ 16(SI), CX; XORQ 16(DI), CX; ORQ CX, AX
	MOVQ 24(SI), DX; XORQ 24(DI), DX; ORQ DX, AX
	JZ   foldPubSkip

	LAZY_SUB_PLUS_Q_SP(SI, DI, 0)
	LEAQ 0(SP), R13
	MONT_MUL_MEM(R13, R14)
	ADDQ 0(DI), CX;  ADCQ 8(DI), R8; ADCQ 16(DI), R9; ADCQ 24(DI), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)

foldPubSkip:
	ADDQ $32, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  foldPubLoop

foldPubDone:
	RET

// func eqLevelAsm(eq, pt *fr.Element, prevLen int)
// Expands eq[0..prevLen-1] in-place into eq[0..2*prevLen-1] backwards:
//   t = eq[i] * (*pt); eq[2*i] = eq[i] - t; eq[2*i+1] = t.
TEXT ·eqLevelAsm(SB), NOSPLIT, $0-24
	MOVQ eq+0(FP), DI
	MOVQ pt+8(FP), R14
	MOVQ prevLen+16(FP), R15
	TESTQ R15, R15
	JZ   eqLvlDone

	// Start at i = prevLen - 1: SI = &eq[i], R13 = &eq[2*i]
	LEAQ -1(R15), AX
	SHLQ $5, AX
	LEAQ (DI)(AX*1), SI
	LEAQ (DI)(AX*2), R13

eqLvlLoop:
	MONT_MUL_MEM(SI, R14)
	// Store t = (CX, R8, R9, R10) into eq[2*i+1] = 32(R13)
	MOVQ CX, 32(R13); MOVQ R8, 40(R13); MOVQ R9, 48(R13); MOVQ R10, 56(R13)
	// Compute eq[i] - t -> eq[2*i] = 0(R13)
	MOVQ 0(SI), AX;  SUBQ CX, AX
	MOVQ 8(SI), BX;  SBBQ R8, BX
	MOVQ 16(SI), DX; SBBQ R9, DX
	MOVQ 24(SI), R11; SBBQ R10, R11
	SBBQ BP, BP
	MOVQ ·frModulus+0(SB), CX;  ANDQ BP, CX
	MOVQ ·frModulus+8(SB), R8;  ANDQ BP, R8
	MOVQ ·frModulus+16(SB), R9; ANDQ BP, R9
	MOVQ ·frModulus+24(SB), R10; ANDQ BP, R10
	ADDQ CX, AX; ADCQ R8, BX; ADCQ R9, DX; ADCQ R10, R11
	MOVQ AX, 0(R13); MOVQ BX, 8(R13); MOVQ DX, 16(R13); MOVQ R11, 24(R13)

	SUBQ $32, SI
	SUBQ $64, R13
	DECQ R15
	JNZ  eqLvlLoop

eqLvlDone:
	RET

// func addEqLastLevelAsm(dst, sub, last *fr.Element, half int)
// For i in [0, half): t = sub[i]*(*last); dst[2*i] += sub[i]-t; dst[2*i+1] += t.
TEXT ·addEqLastLevelAsm(SB), NOSPLIT, $32-32
	MOVQ dst+0(FP), DI
	MOVQ sub+8(FP), SI
	MOVQ last+16(FP), R14
	MOVQ half+24(FP), R15
	TESTQ R15, R15
	JZ   addEqLastDone

addEqLastLoop:
	MONT_MUL_MEM(SI, R14)
	MOVQ CX, 0(SP); MOVQ R8, 8(SP); MOVQ R9, 16(SP); MOVQ R10, 24(SP)

	// dst[2*i+1] += t
	ADDQ 32(DI), CX; ADCQ 40(DI), R8; ADCQ 48(DI), R9; ADCQ 56(DI), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 32(DI); MOVQ R8, 40(DI); MOVQ R9, 48(DI); MOVQ R10, 56(DI)

	// diff = sub[i] - t
	MOVQ 0(SI), AX;  SUBQ 0(SP), AX
	MOVQ 8(SI), BX;  SBBQ 8(SP), BX
	MOVQ 16(SI), CX; SBBQ 16(SP), CX
	MOVQ 24(SI), DX; SBBQ 24(SP), DX
	SBBQ BP, BP
	MOVQ ·frModulus+0(SB), R8;  ANDQ BP, R8
	MOVQ ·frModulus+8(SB), R9;  ANDQ BP, R9
	MOVQ ·frModulus+16(SB), R10; ANDQ BP, R10
	MOVQ ·frModulus+24(SB), R11; ANDQ BP, R11
	ADDQ R8, AX; ADCQ R9, BX; ADCQ R10, CX; ADCQ R11, DX

	// dst[2*i] += diff
	ADDQ 0(DI), AX; ADCQ 8(DI), BX; ADCQ 16(DI), CX; ADCQ 24(DI), DX
	REDUCE_Q(AX, BX, CX, DX, R8, R9, R10, R11)
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ CX, 16(DI); MOVQ DX, 24(DI)

	ADDQ $64, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  addEqLastLoop

addEqLastDone:
	RET

// func addScaledStrided4Asm(w, eq, scalar *fr.Element, n int)
TEXT ·addScaledStrided4Asm(SB), NOSPLIT, $0-32
	MOVQ w+0(FP), DI
	MOVQ eq+8(FP), SI
	MOVQ scalar+16(FP), R14
	MOVQ n+24(FP), R15
	TESTQ R15, R15
	JZ   as4Done

as4Loop:
	MONT_MUL_MEM(SI, R14)
	ADDQ 0(DI), CX; ADCQ 8(DI), R8; ADCQ 16(DI), R9; ADCQ 24(DI), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)
	ADDQ $128, DI
	ADDQ $32, SI
	DECQ R15
	JNZ  as4Loop

as4Done:
	RET

// func mulPairsAsm(dst, src *fr.Element, n int)
TEXT ·mulPairsAsm(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ n+16(FP), R15
	TESTQ R15, R15
	JZ   mpDone

mpLoop:
	LEAQ 32(SI), R14
	MONT_MUL_MEM(SI, R14)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)
	ADDQ $32, DI
	ADDQ $64, SI
	DECQ R15
	JNZ  mpLoop

mpDone:
	RET

// func mulByConstAsm(a, c *fr.Element, n int)
TEXT ·mulByConstAsm(SB), NOSPLIT, $0-24
	MOVQ a+0(FP), DI
	MOVQ c+8(FP), R14
	MOVQ n+16(FP), R15
	TESTQ R15, R15
	JZ   mbcDone

mbcLoop:
	MONT_MUL_MEM(DI, R14)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)
	ADDQ $32, DI
	DECQ R15
	JNZ  mbcLoop

mbcDone:
	RET

// func halvesScaledAsm(l, r, v, scale *fr.Element, n int)
TEXT ·halvesScaledAsm(SB), NOSPLIT, $0-40
	MOVQ l+0(FP), DI
	MOVQ r+8(FP), R13
	MOVQ v+16(FP), SI
	MOVQ scale+24(FP), R14
	MOVQ n+32(FP), R15
	TESTQ R15, R15
	JZ   hsDone

hsLoop:
	MONT_MUL_MEM(SI, R14)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)
	MOVQ 32(SI), AX; MOVQ 40(SI), BX; MOVQ 48(SI), CX; MOVQ 56(SI), DX
	MOVQ AX, 0(R13); MOVQ BX, 8(R13); MOVQ CX, 16(R13); MOVQ DX, 24(R13)
	ADDQ $32, DI
	ADDQ $32, R13
	ADDQ $64, SI
	DECQ R15
	JNZ  hsLoop

hsDone:
	RET

// func eqLevelSplitAsm(dst, prev, pt *fr.Element, m int)
TEXT ·eqLevelSplitAsm(SB), NOSPLIT, $0-32
	MOVQ dst+0(FP), DI
	MOVQ prev+8(FP), SI
	MOVQ pt+16(FP), R14
	MOVQ m+24(FP), R15
	TESTQ R15, R15
	JZ   eqSplitDone

	MOVQ R15, R13
	SHLQ $5, R13
	ADDQ DI, R13 // R13 = &dst[m]

eqSplitLoop:
	MONT_MUL_MEM(SI, R14)
	MOVQ CX, 0(R13); MOVQ R8, 8(R13); MOVQ R9, 16(R13); MOVQ R10, 24(R13)
	MOVQ 0(SI), AX;  SUBQ CX, AX
	MOVQ 8(SI), BX;  SBBQ R8, BX
	MOVQ 16(SI), DX; SBBQ R9, DX
	MOVQ 24(SI), R11; SBBQ R10, R11
	SBBQ BP, BP
	MOVQ ·frModulus+0(SB), CX;  ANDQ BP, CX
	MOVQ ·frModulus+8(SB), R8;  ANDQ BP, R8
	MOVQ ·frModulus+16(SB), R9; ANDQ BP, R9
	MOVQ ·frModulus+24(SB), R10; ANDQ BP, R10
	ADDQ CX, AX; ADCQ R8, BX; ADCQ R9, DX; ADCQ R10, R11
	MOVQ AX, 0(DI); MOVQ BX, 8(DI); MOVQ DX, 16(DI); MOVQ R11, 24(DI)
	ADDQ $32, DI
	ADDQ $32, R13
	ADDQ $32, SI
	DECQ R15
	JNZ  eqSplitLoop

eqSplitDone:
	RET

// func wiringLeavesAsm(num, den, w, sigma, beta, gamma, id, one *fr.Element, n int)
TEXT ·wiringLeavesAsm(SB), NOSPLIT, $32-72
	MOVQ num+0(FP), DI
	MOVQ den+8(FP), R12
	MOVQ w+16(FP), SI
	MOVQ sigma+24(FP), R13
	MOVQ n+64(FP), R15
	TESTQ R15, R15
	JZ   wlDone

wlLoop:
	MOVQ beta+32(FP), R14
	MONT_MUL_MEM(SI, R14)
	MOVQ gamma+40(FP), R14
	ADDQ 0(R14), CX; ADCQ 8(R14), R8; ADCQ 16(R14), R9; ADCQ 24(R14), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(SP); MOVQ R8, 8(SP); MOVQ R9, 16(SP); MOVQ R10, 24(SP)

	// num[i] = bw + id
	MOVQ id+48(FP), R14
	ADDQ 0(R14), CX; ADCQ 8(R14), R8; ADCQ 16(R14), R9; ADCQ 24(R14), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)

	// den[i] = bw + sigma[i]
	MOVQ 0(SP), CX; MOVQ 8(SP), R8; MOVQ 16(SP), R9; MOVQ 24(SP), R10
	ADDQ 0(R13), CX; ADCQ 8(R13), R8; ADCQ 16(R13), R9; ADCQ 24(R13), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(R12); MOVQ R8, 8(R12); MOVQ R9, 16(R12); MOVQ R10, 24(R12)

	// id += one
	MOVQ one+56(FP), R14
	MOVQ id+48(FP), BP
	MOVQ 0(BP), CX;  ADDQ 0(R14), CX
	MOVQ 8(BP), R8;  ADCQ 8(R14), R8
	MOVQ 16(BP), R9; ADCQ 16(R14), R9
	MOVQ 24(BP), R10; ADCQ 24(R14), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, R11)
	MOVQ CX, 0(BP); MOVQ R8, 8(BP); MOVQ R9, 16(BP); MOVQ R10, 24(BP)

	ADDQ $32, DI
	ADDQ $32, R12
	ADDQ $32, SI
	ADDQ $32, R13
	DECQ R15
	JNZ  wlLoop

wlDone:
	RET

// func logUpCombineLayerAsm(curP, curQ, nextP, nextQ *fr.Element, n int)
TEXT ·logUpCombineLayerAsm(SB), NOSPLIT, $32-40
	MOVQ curP+0(FP), DI
	MOVQ curQ+8(FP), R12
	MOVQ nextP+16(FP), SI
	MOVQ nextQ+24(FP), R13
	MOVQ n+32(FP), R15
	TESTQ R15, R15
	JZ   luCombDone

luCombLoop:
	// a = pL * qR -> 0(SP)
	LEAQ 32(R13), R14
	MONT_MUL_MEM(SI, R14)
	MOVQ CX, 0(SP); MOVQ R8, 8(SP); MOVQ R9, 16(SP); MOVQ R10, 24(SP)

	// b = pR * qL; curP[x] = a + b
	LEAQ 32(SI), R14
	MONT_MUL_MEM(R14, R13)
	ADDQ 0(SP), CX; ADCQ 8(SP), R8; ADCQ 16(SP), R9; ADCQ 24(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)

	// curQ[x] = qL * qR
	LEAQ 32(R13), R14
	MONT_MUL_MEM(R13, R14)
	MOVQ CX, 0(R12); MOVQ R8, 8(R12); MOVQ R9, 16(R12); MOVQ R10, 24(R12)

	ADDQ $32, DI
	ADDQ $32, R12
	ADDQ $64, SI
	ADDQ $64, R13
	DECQ R15
	JNZ  luCombLoop

luCombDone:
	RET

// func logUpBuildLeavesAsm(dstQ, id, col1, col2, beta, beta2, gamma *fr.Element, n int)
// Computes dstQ[i] = gamma + id[i] + beta*col1[i] + beta2*col2[i].
TEXT ·logUpBuildLeavesAsm(SB), NOSPLIT, $32-64
	MOVQ dstQ+0(FP), DI
	MOVQ id+8(FP), R12
	MOVQ col1+16(FP), SI
	MOVQ col2+24(FP), R13
	MOVQ n+56(FP), R15
	TESTQ R15, R15
	JZ   luBuildDone

luBuildLoop:
	MOVQ beta+32(FP), R14
	MONT_MUL_MEM(SI, R14)
	MOVQ gamma+48(FP), R14
	ADDQ 0(R14), CX; ADCQ 8(R14), R8; ADCQ 16(R14), R9; ADCQ 24(R14), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	ADDQ 0(R12), CX; ADCQ 8(R12), R8; ADCQ 16(R12), R9; ADCQ 24(R12), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(SP); MOVQ R8, 8(SP); MOVQ R9, 16(SP); MOVQ R10, 24(SP)

	MOVQ beta2+40(FP), R14
	MONT_MUL_MEM(R13, R14)
	ADDQ 0(SP), CX; ADCQ 8(SP), R8; ADCQ 16(SP), R9; ADCQ 24(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 0(DI); MOVQ R8, 8(DI); MOVQ R9, 16(DI); MOVQ R10, 24(DI)

	ADDQ $32, DI
	ADDQ $32, R12
	ADDQ $32, SI
	ADDQ $32, R13
	DECQ R15
	JNZ  luBuildLoop

luBuildDone:
	RET

// func layerGruenEvalAsm(l1Lo, l1Hi, r1Lo, r1Hi, l2Lo, l2Hi, r2Lo, r2Hi, eq *fr.Element, n int, sum1, sumInf *fr.Element)
// Stack layout (240 bytes):
//   0(SP)..63(SP)   : acc1 (512-bit)
//   64(SP)..127(SP) : accInf (512-bit)
//   128(SP)..159(SP): tmpA (32 B)
//   160(SP)..191(SP): tmpB (32 B)
//   192(SP)..223(SP): tmpC (32 B)
//   224(SP)         : byte offset (i * 32)
//   232(SP)         : remaining count
TEXT ·layerGruenEvalAsm(SB), NOSPLIT, $240-96
	MOVQ n+72(FP), AX
	MOVQ AX, 232(SP)
	XORQ AX, AX
	MOVQ AX, 224(SP)
	MOVQ AX, 0(SP);   MOVQ AX, 8(SP);   MOVQ AX, 16(SP);  MOVQ AX, 24(SP)
	MOVQ AX, 32(SP);  MOVQ AX, 40(SP);  MOVQ AX, 48(SP);  MOVQ AX, 56(SP)
	MOVQ AX, 64(SP);  MOVQ AX, 72(SP);  MOVQ AX, 80(SP);  MOVQ AX, 88(SP)
	MOVQ AX, 96(SP);  MOVQ AX, 104(SP); MOVQ AX, 112(SP); MOVQ AX, 120(SP)
	CMPQ 232(SP), $0
	JE   lgDone

lgLoop:
	MOVQ 224(SP), R12

	// X = 1: (l1Hi*r1Hi + l2Hi*r2Hi) * eq -> acc1
	MOVQ l1Hi+8(FP), DI;  ADDQ R12, DI
	MOVQ r1Hi+24(FP), SI; ADDQ R12, SI
	MONT_MUL_MEM(DI, SI)
	MOVQ CX, 128(SP); MOVQ R8, 136(SP); MOVQ R9, 144(SP); MOVQ R10, 152(SP)

	MOVQ l2Hi+40(FP), DI; ADDQ R12, DI
	MOVQ r2Hi+56(FP), SI; ADDQ R12, SI
	MONT_MUL_MEM(DI, SI)
	ADDQ 128(SP), CX; ADCQ 136(SP), R8; ADCQ 144(SP), R9; ADCQ 152(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 128(SP); MOVQ R8, 136(SP); MOVQ R9, 144(SP); MOVQ R10, 152(SP)

	LEAQ 128(SP), R14
	MOVQ eq+64(FP), R15; ADDQ R12, R15
	MUL_ACC_512_SP(R14, R15, 0, lgNoRed1)

	// X = inf: ((l1Hi-l1Lo)*(r1Hi-r1Lo) + (l2Hi-l2Lo)*(r2Hi-r2Lo)) * eq -> accInf
	MOVQ l1Hi+8(FP), DI;  ADDQ R12, DI
	MOVQ l1Lo+0(FP), SI;  ADDQ R12, SI
	SUB_TO_SP(DI, SI, 128)
	MOVQ r1Hi+24(FP), DI; ADDQ R12, DI
	MOVQ r1Lo+16(FP), SI; ADDQ R12, SI
	SUB_TO_SP(DI, SI, 160)
	LEAQ 128(SP), R14
	LEAQ 160(SP), R15
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	MOVQ l2Hi+40(FP), DI; ADDQ R12, DI
	MOVQ l2Lo+32(FP), SI; ADDQ R12, SI
	SUB_TO_SP(DI, SI, 128)
	MOVQ r2Hi+56(FP), DI; ADDQ R12, DI
	MOVQ r2Lo+48(FP), SI; ADDQ R12, SI
	SUB_TO_SP(DI, SI, 160)
	LEAQ 128(SP), R14
	LEAQ 160(SP), R15
	MONT_MUL_MEM(R14, R15)
	ADDQ 192(SP), CX; ADCQ 200(SP), R8; ADCQ 208(SP), R9; ADCQ 216(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 128(SP); MOVQ R8, 136(SP); MOVQ R9, 144(SP); MOVQ R10, 152(SP)

	LEAQ 128(SP), R14
	MOVQ eq+64(FP), R15; ADDQ R12, R15
	MUL_ACC_512_SP(R14, R15, 64, lgNoRed2)

	ADDQ $32, R12
	MOVQ R12, 224(SP)
	DECQ 232(SP)
	JNZ  lgLoop

lgDone:
	MOVQ sum1+80(FP), R14
	FINALIZE_512_SP(0, R14)
	MOVQ sumInf+88(FP), R14
	FINALIZE_512_SP(64, R14)
	RET

// func logUpLayerGruenEvalAsm(pLLo, pLHi, pRLo, pRHi, qLLo, qLHi, qRLo, qRHi, eq, lambda *fr.Element, n int, sum1, sumInf *fr.Element)
// Stack layout (304 bytes):
//   0(SP)..63(SP)   : acc1 (512-bit)
//   64(SP)..127(SP) : accInf (512-bit)
//   128(SP)..159(SP): dpL / t1 (32 B)
//   160(SP)..191(SP): dpR / t2 (32 B)
//   192(SP)..223(SP): dqL (32 B)
//   224(SP)..255(SP): dqR (32 B)
//   256(SP)..287(SP): tmp (32 B)
//   288(SP)         : byte offset (i * 32)
//   296(SP)         : remaining count
TEXT ·logUpLayerGruenEvalAsm(SB), NOSPLIT, $304-104
	MOVQ n+80(FP), AX
	MOVQ AX, 296(SP)
	XORQ AX, AX
	MOVQ AX, 288(SP)
	MOVQ AX, 0(SP);   MOVQ AX, 8(SP);   MOVQ AX, 16(SP);  MOVQ AX, 24(SP)
	MOVQ AX, 32(SP);  MOVQ AX, 40(SP);  MOVQ AX, 48(SP);  MOVQ AX, 56(SP)
	MOVQ AX, 64(SP);  MOVQ AX, 72(SP);  MOVQ AX, 80(SP);  MOVQ AX, 88(SP)
	MOVQ AX, 96(SP);  MOVQ AX, 104(SP); MOVQ AX, 112(SP); MOVQ AX, 120(SP)
	CMPQ 296(SP), $0
	JE   lulgDone

lulgLoop:
	MOVQ 288(SP), R12

	// X = 1: ((lambda*qLHi + pLHi)*qRHi + pRHi*qLHi) * eq -> acc1
	MOVQ qLHi+40(FP), DI; ADDQ R12, DI
	MOVQ lambda+72(FP), SI
	MONT_MUL_MEM(DI, SI)
	MOVQ pLHi+8(FP), R14; ADDQ R12, R14
	ADDQ 0(R14), CX; ADCQ 8(R14), R8; ADCQ 16(R14), R9; ADCQ 24(R14), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 128(SP); MOVQ R8, 136(SP); MOVQ R9, 144(SP); MOVQ R10, 152(SP)

	LEAQ 128(SP), R14
	MOVQ qRHi+56(FP), R15; ADDQ R12, R15
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 128(SP); MOVQ R8, 136(SP); MOVQ R9, 144(SP); MOVQ R10, 152(SP)

	MOVQ pRHi+24(FP), R14; ADDQ R12, R14
	MOVQ qLHi+40(FP), R15; ADDQ R12, R15
	MONT_MUL_MEM(R14, R15)
	ADDQ 128(SP), CX; ADCQ 136(SP), R8; ADCQ 144(SP), R9; ADCQ 152(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 128(SP); MOVQ R8, 136(SP); MOVQ R9, 144(SP); MOVQ R10, 152(SP)

	LEAQ 128(SP), R14
	MOVQ eq+64(FP), R15; ADDQ R12, R15
	MUL_ACC_512_SP(R14, R15, 0, lulgNoRed1)

	// X = inf: ((lambda*dqL + dpL)*dqR + dpR*dqL) * eq -> accInf
	MOVQ pLHi+8(FP), DI;  ADDQ R12, DI
	MOVQ pLLo+0(FP), SI;  ADDQ R12, SI
	SUB_TO_SP(DI, SI, 128) // dpL
	MOVQ pRHi+24(FP), DI; ADDQ R12, DI
	MOVQ pRLo+16(FP), SI; ADDQ R12, SI
	SUB_TO_SP(DI, SI, 160) // dpR
	MOVQ qLHi+40(FP), DI; ADDQ R12, DI
	MOVQ qLLo+32(FP), SI; ADDQ R12, SI
	SUB_TO_SP(DI, SI, 192) // dqL
	MOVQ qRHi+56(FP), DI; ADDQ R12, DI
	MOVQ qRLo+48(FP), SI; ADDQ R12, SI
	SUB_TO_SP(DI, SI, 224) // dqR

	LEAQ 192(SP), R14
	MOVQ lambda+72(FP), R15
	MONT_MUL_MEM(R14, R15)
	ADDQ 128(SP), CX; ADCQ 136(SP), R8; ADCQ 144(SP), R9; ADCQ 152(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 256(SP); MOVQ R8, 264(SP); MOVQ R9, 272(SP); MOVQ R10, 280(SP)

	LEAQ 256(SP), R14
	LEAQ 224(SP), R15
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 256(SP); MOVQ R8, 264(SP); MOVQ R9, 272(SP); MOVQ R10, 280(SP)

	LEAQ 160(SP), R14
	LEAQ 192(SP), R15
	MONT_MUL_MEM(R14, R15)
	ADDQ 256(SP), CX; ADCQ 264(SP), R8; ADCQ 272(SP), R9; ADCQ 280(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 256(SP); MOVQ R8, 264(SP); MOVQ R9, 272(SP); MOVQ R10, 280(SP)

	LEAQ 256(SP), R14
	MOVQ eq+64(FP), R15; ADDQ R12, R15
	MUL_ACC_512_SP(R14, R15, 64, lulgNoRed2)

	ADDQ $32, R12
	MOVQ R12, 288(SP)
	DECQ 296(SP)
	JNZ  lulgLoop

lulgDone:
	MOVQ sum1+88(FP), R14
	FINALIZE_512_SP(0, R14)
	MOVQ sumInf+96(FP), R14
	FINALIZE_512_SP(64, R14)
	RET

// func gateGruenEvalAsm(args *gateGruenArgs)
// gateGruenArgs offsets:
//   0: ql, 8: qr, 16: qm, 24: qo, 32: qcpi, 40: a, 48: b, 56: c, 64: eq
//   72: stride, 80: n, 88: sum1, 96: sum2, 104: sumInf
// Stack layout (368 bytes):
//   0(SP)..63(SP)    : acc1 (512-bit)
//   64(SP)..127(SP)  : acc2 (512-bit)
//   128(SP)..191(SP) : accInf (512-bit)
//   192(SP)..223(SP) : res / tmp1 (32 B)
//   224(SP)..255(SP) : vA2 / dA (32 B)
//   256(SP)..287(SP) : vB2 / dB (32 B)
//   288(SP)..319(SP) : vQM2 / dQM (32 B)
//   320(SP)..351(SP) : tmp2 (32 B)
//   352(SP)          : byte offset (i * 32)
//   360(SP)          : remaining count
TEXT ·gateGruenEvalAsm(SB), NOSPLIT, $368-8
	MOVQ args+0(FP), R13
	MOVQ 80(R13), AX
	MOVQ AX, 360(SP)
	XORQ AX, AX
	MOVQ AX, 352(SP)
	MOVQ AX, 0(SP);   MOVQ AX, 8(SP);   MOVQ AX, 16(SP);  MOVQ AX, 24(SP)
	MOVQ AX, 32(SP);  MOVQ AX, 40(SP);  MOVQ AX, 48(SP);  MOVQ AX, 56(SP)
	MOVQ AX, 64(SP);  MOVQ AX, 72(SP);  MOVQ AX, 80(SP);  MOVQ AX, 88(SP)
	MOVQ AX, 96(SP);  MOVQ AX, 104(SP); MOVQ AX, 112(SP); MOVQ AX, 120(SP)
	MOVQ AX, 128(SP); MOVQ AX, 136(SP); MOVQ AX, 144(SP); MOVQ AX, 152(SP)
	MOVQ AX, 160(SP); MOVQ AX, 168(SP); MOVQ AX, 176(SP); MOVQ AX, 184(SP)
	CMPQ 360(SP), $0
	JE   ggDone

ggLoop:
	MOVQ 352(SP), R12 // lo offset = i*32
	MOVQ 72(R13), SI  // stride
	ADDQ R12, SI      // hi offset = i*32 + stride

	// --- X = 1: ((qm*b + ql)*a + qr*b + qo*c + qcpi) * eq -> acc1 ---
	MOVQ 16(R13), R14; ADDQ SI, R14 // &qm[bh]
	MOVQ 48(R13), R15; ADDQ SI, R15 // &b[bh]
	MONT_MUL_MEM(R14, R15)
	MOVQ 0(R13), R14;  ADDQ SI, R14 // &ql[bh]
	ADDQ 0(R14), CX; ADCQ 8(R14), R8; ADCQ 16(R14), R9; ADCQ 24(R14), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	LEAQ 192(SP), R14
	MOVQ 40(R13), R15; ADDQ SI, R15 // &a[bh]
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	MOVQ 8(R13), R14;  ADDQ SI, R14 // &qr[bh]
	MOVQ 48(R13), R15; ADDQ SI, R15 // &b[bh]
	MONT_MUL_MEM(R14, R15)
	ADDQ 192(SP), CX; ADCQ 200(SP), R8; ADCQ 208(SP), R9; ADCQ 216(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	MOVQ 24(R13), R14; ADDQ SI, R14 // &qo[bh]
	MOVQ 56(R13), R15; ADDQ SI, R15 // &c[bh]
	MONT_MUL_MEM(R14, R15)
	ADDQ 192(SP), CX; ADCQ 200(SP), R8; ADCQ 208(SP), R9; ADCQ 216(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ 32(R13), R14; ADDQ SI, R14 // &qcpi[bh]
	ADDQ 0(R14), CX; ADCQ 8(R14), R8; ADCQ 16(R14), R9; ADCQ 24(R14), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	LEAQ 192(SP), R14
	MOVQ 64(R13), R15; ADDQ R12, R15 // &eq[b]
	MUL_ACC_512_SP(R14, R15, 0, ggNoRed1)

	// --- X = 2: v2 = 2*hi - lo for each column ---
	// Compute vA2 -> 224(SP), vB2 -> 256(SP), vQM2 -> 288(SP)
	MOVQ 40(R13), DI; ADDQ R12, DI; MOVQ 40(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 224) // vA2
	MOVQ 48(R13), DI; ADDQ R12, DI; MOVQ 48(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 256) // vB2
	MOVQ 16(R13), DI; ADDQ R12, DI; MOVQ 16(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 288) // vQM2

	// res = (vQM2 * vB2 + vQL2) * vA2
	LEAQ 288(SP), R14; LEAQ 256(SP), R15
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	MOVQ 0(R13), DI; ADDQ R12, DI; MOVQ 0(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 320) // vQL2
	MOVQ 192(SP), CX; MOVQ 200(SP), R8; MOVQ 208(SP), R9; MOVQ 216(SP), R10
	ADDQ 320(SP), CX; ADCQ 328(SP), R8; ADCQ 336(SP), R9; ADCQ 344(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	LEAQ 192(SP), R14; LEAQ 224(SP), R15
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	// res += vQR2 * vB2
	MOVQ 8(R13), DI; ADDQ R12, DI; MOVQ 8(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 320) // vQR2
	LEAQ 320(SP), R14; LEAQ 256(SP), R15
	MONT_MUL_MEM(R14, R15)
	ADDQ 192(SP), CX; ADCQ 200(SP), R8; ADCQ 208(SP), R9; ADCQ 216(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	// res += vQO2 * vC2
	MOVQ 24(R13), DI; ADDQ R12, DI; MOVQ 24(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 288) // vQO2 (reuse 288)
	MOVQ 56(R13), DI; ADDQ R12, DI; MOVQ 56(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 320) // vC2
	LEAQ 288(SP), R14; LEAQ 320(SP), R15
	MONT_MUL_MEM(R14, R15)
	ADDQ 192(SP), CX; ADCQ 200(SP), R8; ADCQ 208(SP), R9; ADCQ 216(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	// res += vQCPi2; acc2 += res * eq
	MOVQ 32(R13), DI; ADDQ R12, DI; MOVQ 32(R13), R14; ADDQ SI, R14
	TWO_HI_MINUS_LO_SP(R14, DI, 320) // vQCPi2
	MOVQ 192(SP), CX; MOVQ 200(SP), R8; MOVQ 208(SP), R9; MOVQ 216(SP), R10
	ADDQ 320(SP), CX; ADCQ 328(SP), R8; ADCQ 336(SP), R9; ADCQ 344(SP), R10
	REDUCE_Q(CX, R8, R9, R10, AX, BX, DX, BP)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	LEAQ 192(SP), R14
	MOVQ 64(R13), R15; ADDQ R12, R15 // &eq[b]
	MUL_ACC_512_SP(R14, R15, 64, ggNoRed2)

	// --- X = inf: dQM * dA * dB * eq -> accInf ---
	MOVQ 16(R13), DI; ADDQ R12, DI; MOVQ 16(R13), R14; ADDQ SI, R14
	SUB_TO_SP(R14, DI, 288) // dQM
	MOVQ 40(R13), DI; ADDQ R12, DI; MOVQ 40(R13), R14; ADDQ SI, R14
	SUB_TO_SP(R14, DI, 224) // dA
	MOVQ 48(R13), DI; ADDQ R12, DI; MOVQ 48(R13), R14; ADDQ SI, R14
	SUB_TO_SP(R14, DI, 256) // dB

	LEAQ 288(SP), R14; LEAQ 224(SP), R15
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	LEAQ 192(SP), R14; LEAQ 256(SP), R15
	MONT_MUL_MEM(R14, R15)
	MOVQ CX, 192(SP); MOVQ R8, 200(SP); MOVQ R9, 208(SP); MOVQ R10, 216(SP)

	LEAQ 192(SP), R14
	MOVQ 64(R13), R15; ADDQ R12, R15 // &eq[b]
	MUL_ACC_512_SP(R14, R15, 128, ggNoRed3)

	ADDQ $32, R12
	MOVQ R12, 352(SP)
	DECQ 360(SP)
	JNZ  ggLoop

ggDone:
	MOVQ 88(R13), R14
	FINALIZE_512_SP(0, R14)
	MOVQ 96(R13), R14
	FINALIZE_512_SP(64, R14)
	MOVQ 104(R13), R14
	FINALIZE_512_SP(128, R14)
	RET
