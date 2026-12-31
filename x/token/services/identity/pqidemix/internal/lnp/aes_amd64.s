//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

// KEYGEN_EVEN computes the next even round key into X0 using X2 and rcon,
// and stores it at OFF(DI). Clobbers X1, X3.
#define KEYGEN_EVEN(RCON, OFF) \
	AESKEYGENASSIST $RCON, X2, X1 \
	PSHUFD          $0xFF, X1, X1 \
	MOVO            X0, X3 \
	PSLLDQ          $4, X3 \
	PXOR            X3, X0 \
	PSLLDQ          $4, X3 \
	PXOR            X3, X0 \
	PSLLDQ          $4, X3 \
	PXOR            X3, X0 \
	PXOR            X1, X0 \
	MOVOU           X0, OFF(DI)

// KEYGEN_ODD computes the next odd round key into X2 using X0,
// and stores it at OFF(DI). Clobbers X1, X3.
#define KEYGEN_ODD(OFF) \
	AESKEYGENASSIST $0x00, X0, X1 \
	PSHUFD          $0xAA, X1, X1 \
	MOVO            X2, X3 \
	PSLLDQ          $4, X3 \
	PXOR            X3, X2 \
	PSLLDQ          $4, X3 \
	PXOR            X3, X2 \
	PSLLDQ          $4, X3 \
	PXOR            X3, X2 \
	PXOR            X1, X2 \
	MOVOU           X2, OFF(DI)

// func aes256ExpandKeyNI(key *[32]byte, rk *[15][16]byte)
TEXT ·aes256ExpandKeyNI(SB), NOSPLIT, $0-16
	MOVQ  key+0(FP), SI
	MOVQ  rk+8(FP), DI
	MOVOU 0(SI), X0
	MOVOU 16(SI), X2
	MOVOU X0, 0(DI)
	MOVOU X2, 16(DI)

	KEYGEN_EVEN(0x01, 32)
	KEYGEN_ODD(48)
	KEYGEN_EVEN(0x02, 64)
	KEYGEN_ODD(80)
	KEYGEN_EVEN(0x04, 96)
	KEYGEN_ODD(112)
	KEYGEN_EVEN(0x08, 128)
	KEYGEN_ODD(144)
	KEYGEN_EVEN(0x10, 160)
	KEYGEN_ODD(176)
	KEYGEN_EVEN(0x20, 192)
	KEYGEN_ODD(208)
	KEYGEN_EVEN(0x40, 224)
	PXOR X0, X0
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	RET

// AES256_ENC4 runs 14 AES-256 rounds on X0, X1, X2, X3 in parallel using rk in SI.
#define AES256_ROUND4(OFF) \
	MOVOU  OFF(SI), X5 \
	AESENC X5, X0 \
	AESENC X5, X1 \
	AESENC X5, X2 \
	AESENC X5, X3

// func aes256CTRBlocksNI(rk *[15][16]byte, dom, ctrLo uint64, out *byte, nblocks int)
// Generates nblocks (16 bytes each) of AES-256-CTR keystream with counter
// block = {le64(dom), be64(ctrLo + i)} for i = 0..nblocks-1.
TEXT ·aes256CTRBlocksNI(SB), NOSPLIT, $0-40
	MOVQ rk+0(FP), SI
	MOVQ dom+8(FP), R8
	MOVQ ctrLo+16(FP), R9
	MOVQ out+24(FP), DI
	MOVQ nblocks+32(FP), CX

	MOVOU 0(SI), X4            // rk[0]

	CMPQ CX, $4
	JL   ctr1_check

ctr4_loop:
	// Build 4 counter blocks in X0..X3: low 64 bits = dom, high 64 bits = bswap(ctrLo+k).
	MOVQ   R8, X0
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X0
	INCQ   R9

	MOVQ   R8, X1
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X1
	INCQ   R9

	MOVQ   R8, X2
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X2
	INCQ   R9

	MOVQ   R8, X3
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X3
	INCQ   R9

	PXOR X4, X0
	PXOR X4, X1
	PXOR X4, X2
	PXOR X4, X3

	AES256_ROUND4(16)
	AES256_ROUND4(32)
	AES256_ROUND4(48)
	AES256_ROUND4(64)
	AES256_ROUND4(80)
	AES256_ROUND4(96)
	AES256_ROUND4(112)
	AES256_ROUND4(128)
	AES256_ROUND4(144)
	AES256_ROUND4(160)
	AES256_ROUND4(176)
	AES256_ROUND4(192)
	AES256_ROUND4(208)

	MOVOU      224(SI), X5
	AESENCLAST X5, X0
	AESENCLAST X5, X1
	AESENCLAST X5, X2
	AESENCLAST X5, X3

	MOVOU X0, 0(DI)
	MOVOU X1, 16(DI)
	MOVOU X2, 32(DI)
	MOVOU X3, 48(DI)

	ADDQ $64, DI
	SUBQ $4, CX
	CMPQ CX, $4
	JGE  ctr4_loop

ctr1_check:
	TESTQ CX, CX
	JLE   ctr_done

ctr1_loop:
	MOVQ   R8, X0
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X0
	INCQ   R9

	PXOR       X4, X0
	MOVOU      16(SI), X5
	AESENC     X5, X0
	MOVOU      32(SI), X5
	AESENC     X5, X0
	MOVOU      48(SI), X5
	AESENC     X5, X0
	MOVOU      64(SI), X5
	AESENC     X5, X0
	MOVOU      80(SI), X5
	AESENC     X5, X0
	MOVOU      96(SI), X5
	AESENC     X5, X0
	MOVOU      112(SI), X5
	AESENC     X5, X0
	MOVOU      128(SI), X5
	AESENC     X5, X0
	MOVOU      144(SI), X5
	AESENC     X5, X0
	MOVOU      160(SI), X5
	AESENC     X5, X0
	MOVOU      176(SI), X5
	AESENC     X5, X0
	MOVOU      192(SI), X5
	AESENC     X5, X0
	MOVOU      208(SI), X5
	AESENC     X5, X0
	MOVOU      224(SI), X5
	AESENCLAST X5, X0
	MOVOU      X0, 0(DI)

	ADDQ $16, DI
	DECQ CX
	JNZ  ctr1_loop

ctr_done:
	PXOR X0, X0
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	PXOR X4, X4
	PXOR X5, X5
	RET

// Read-only constants for 16-block AVX-512 VAES-256-CTR.
DATA ·vaesInc03<>+0(SB)/8, $0
DATA ·vaesInc03<>+8(SB)/8, $0
DATA ·vaesInc03<>+16(SB)/8, $0
DATA ·vaesInc03<>+24(SB)/8, $1
DATA ·vaesInc03<>+32(SB)/8, $0
DATA ·vaesInc03<>+40(SB)/8, $2
DATA ·vaesInc03<>+48(SB)/8, $0
DATA ·vaesInc03<>+56(SB)/8, $3
GLOBL ·vaesInc03<>(SB), RODATA|NOPTR, $64

DATA ·vaesInc4<>+0(SB)/8, $0
DATA ·vaesInc4<>+8(SB)/8, $4
DATA ·vaesInc4<>+16(SB)/8, $0
DATA ·vaesInc4<>+24(SB)/8, $4
DATA ·vaesInc4<>+32(SB)/8, $0
DATA ·vaesInc4<>+40(SB)/8, $4
DATA ·vaesInc4<>+48(SB)/8, $0
DATA ·vaesInc4<>+56(SB)/8, $4
GLOBL ·vaesInc4<>(SB), RODATA|NOPTR, $64

// VPSHUFB mask: identity on bytes 0..7 (le64 dom), byte-swap on bytes 8..15 (be64 ctrLo).
DATA ·vaesBswapHi64<>+0(SB)/8, $0x0706050403020100
DATA ·vaesBswapHi64<>+8(SB)/8, $0x08090a0b0c0d0e0f
DATA ·vaesBswapHi64<>+16(SB)/8, $0x0706050403020100
DATA ·vaesBswapHi64<>+24(SB)/8, $0x08090a0b0c0d0e0f
DATA ·vaesBswapHi64<>+32(SB)/8, $0x0706050403020100
DATA ·vaesBswapHi64<>+40(SB)/8, $0x08090a0b0c0d0e0f
DATA ·vaesBswapHi64<>+48(SB)/8, $0x0706050403020100
DATA ·vaesBswapHi64<>+56(SB)/8, $0x08090a0b0c0d0e0f
GLOBL ·vaesBswapHi64<>(SB), RODATA|NOPTR, $64

#define VAES256_ROUND16(OFF) \
	VBROADCASTI32X4 OFF(SI), Z5 \
	VAESENC         Z5, Z0, Z0 \
	VAESENC         Z5, Z1, Z1 \
	VAESENC         Z5, Z2, Z2 \
	VAESENC         Z5, Z3, Z3

// func aes256CTRBlocksVAES(rk *[15][16]byte, dom, ctrLo uint64, out *byte, nblocks int)
// Generates nblocks (16 bytes each) of AES-256-CTR keystream using 512-bit VAES
// (16 blocks per pass) with SSE4.1/AES-NI tail for nblocks % 16.
TEXT ·aes256CTRBlocksVAES(SB), NOSPLIT, $0-40
	MOVQ rk+0(FP), SI
	MOVQ dom+8(FP), R8
	MOVQ ctrLo+16(FP), R9
	MOVQ out+24(FP), DI
	MOVQ nblocks+32(FP), CX

	VBROADCASTI32X4 0(SI), Z4            // rk[0]
	VMOVDQU64       ·vaesInc03<>(SB), Z6
	VMOVDQU64       ·vaesInc4<>(SB), Z7
	VMOVDQU64       ·vaesBswapHi64<>(SB), Z10

	CMPQ CX, $16
	JL   vaes_tail

vaes16_loop:
	VPBROADCASTQ R8, Z8
	VPBROADCASTQ R9, Z9
	VPUNPCKLQDQ  Z9, Z8, Z8              // [dom, ctrLo, dom, ctrLo, ...]
	VPADDQ       Z6, Z8, Z0              // +0..+3
	VPADDQ       Z7, Z0, Z1              // +4..+7
	VPADDQ       Z7, Z1, Z2              // +8..+11
	VPADDQ       Z7, Z2, Z3              // +12..+15

	VPSHUFB Z10, Z0, Z0
	VPSHUFB Z10, Z1, Z1
	VPSHUFB Z10, Z2, Z2
	VPSHUFB Z10, Z3, Z3

	VPXORQ Z4, Z0, Z0
	VPXORQ Z4, Z1, Z1
	VPXORQ Z4, Z2, Z2
	VPXORQ Z4, Z3, Z3

	VAES256_ROUND16(16)
	VAES256_ROUND16(32)
	VAES256_ROUND16(48)
	VAES256_ROUND16(64)
	VAES256_ROUND16(80)
	VAES256_ROUND16(96)
	VAES256_ROUND16(112)
	VAES256_ROUND16(128)
	VAES256_ROUND16(144)
	VAES256_ROUND16(160)
	VAES256_ROUND16(176)
	VAES256_ROUND16(192)
	VAES256_ROUND16(208)

	VBROADCASTI32X4 224(SI), Z5
	VAESENCLAST     Z5, Z0, Z0
	VAESENCLAST     Z5, Z1, Z1
	VAESENCLAST     Z5, Z2, Z2
	VAESENCLAST     Z5, Z3, Z3

	VMOVDQU64 Z0, 0(DI)
	VMOVDQU64 Z1, 64(DI)
	VMOVDQU64 Z2, 128(DI)
	VMOVDQU64 Z3, 192(DI)

	ADDQ $16, R9
	ADDQ $256, DI
	SUBQ $16, CX
	CMPQ CX, $16
	JGE  vaes16_loop

vaes_tail:
	VPXORQ Z0, Z0, Z0
	VPXORQ Z1, Z1, Z1
	VPXORQ Z2, Z2, Z2
	VPXORQ Z3, Z3, Z3
	VPXORQ Z4, Z4, Z4
	VPXORQ Z5, Z5, Z5
	VZEROUPPER

	TESTQ CX, CX
	JLE   vaes_done

	// Finish remaining 1..15 blocks with scalar AES-NI.
	MOVOU 0(SI), X4
	CMPQ  CX, $4
	JL    vaes_ctr1_check

vaes_ctr4_loop:
	MOVQ   R8, X0
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X0
	INCQ   R9

	MOVQ   R8, X1
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X1
	INCQ   R9

	MOVQ   R8, X2
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X2
	INCQ   R9

	MOVQ   R8, X3
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X3
	INCQ   R9

	PXOR X4, X0
	PXOR X4, X1
	PXOR X4, X2
	PXOR X4, X3

	AES256_ROUND4(16)
	AES256_ROUND4(32)
	AES256_ROUND4(48)
	AES256_ROUND4(64)
	AES256_ROUND4(80)
	AES256_ROUND4(96)
	AES256_ROUND4(112)
	AES256_ROUND4(128)
	AES256_ROUND4(144)
	AES256_ROUND4(160)
	AES256_ROUND4(176)
	AES256_ROUND4(192)
	AES256_ROUND4(208)

	MOVOU      224(SI), X5
	AESENCLAST X5, X0
	AESENCLAST X5, X1
	AESENCLAST X5, X2
	AESENCLAST X5, X3

	MOVOU X0, 0(DI)
	MOVOU X1, 16(DI)
	MOVOU X2, 32(DI)
	MOVOU X3, 48(DI)

	ADDQ $64, DI
	SUBQ $4, CX
	CMPQ CX, $4
	JGE  vaes_ctr4_loop

vaes_ctr1_check:
	TESTQ CX, CX
	JLE   vaes_clear_sse

vaes_ctr1_loop:
	MOVQ   R8, X0
	MOVQ   R9, AX
	BSWAPQ AX
	PINSRQ $1, AX, X0
	INCQ   R9

	PXOR       X4, X0
	MOVOU      16(SI), X5
	AESENC     X5, X0
	MOVOU      32(SI), X5
	AESENC     X5, X0
	MOVOU      48(SI), X5
	AESENC     X5, X0
	MOVOU      64(SI), X5
	AESENC     X5, X0
	MOVOU      80(SI), X5
	AESENC     X5, X0
	MOVOU      96(SI), X5
	AESENC     X5, X0
	MOVOU      112(SI), X5
	AESENC     X5, X0
	MOVOU      128(SI), X5
	AESENC     X5, X0
	MOVOU      144(SI), X5
	AESENC     X5, X0
	MOVOU      160(SI), X5
	AESENC     X5, X0
	MOVOU      176(SI), X5
	AESENC     X5, X0
	MOVOU      192(SI), X5
	AESENC     X5, X0
	MOVOU      208(SI), X5
	AESENC     X5, X0
	MOVOU      224(SI), X5
	AESENCLAST X5, X0
	MOVOU      X0, 0(DI)

	ADDQ $16, DI
	DECQ CX
	JNZ  vaes_ctr1_loop

vaes_clear_sse:
	PXOR X0, X0
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	PXOR X4, X4
	PXOR X5, X5
vaes_done:
	RET
