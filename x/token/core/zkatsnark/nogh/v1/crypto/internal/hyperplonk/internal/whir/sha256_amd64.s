//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

// Byte-swap masks for PSHUFB:
// flip32Mask reverses bytes within each 32-bit lane (big-endian <-> little-endian uint32).
DATA flip32Mask<>+0x00(SB)/8, $0x0405060700010203
DATA flip32Mask<>+0x08(SB)/8, $0x0c0d0e0f08090a0b
GLOBL flip32Mask<>(SB), RODATA|NOPTR, $16

// rev16Mask reverses all 16 bytes of an XMM register (used by packStdLeaf16Asm
// to convert two little-endian uint64 limbs [lo, hi] into big-endian [bswap(hi), bswap(lo)]).
DATA rev16Mask<>+0x00(SB)/8, $0x08090a0b0c0d0e0f
DATA rev16Mask<>+0x08(SB)/8, $0x0001020304050607
GLOBL rev16Mask<>(SB), RODATA|NOPTR, $16

// func hasSHANIAsm() bool
// Checks CPUID leaf 7, subleaf 0, EBX bit 29 (SHA-NI).
TEXT ·hasSHANIAsm(SB), NOSPLIT, $0-1
	XORL AX, AX
	CPUID
	CMPL AX, $7
	JL   no_shani
	MOVL $7, AX
	XORL CX, CX
	CPUID
	SHRL $29, BX
	ANDL $1, BX
	MOVB BL, ret+0(FP)
	RET
no_shani:
	MOVB $0, ret+0(FP)
	RET

// Interleaved 2-way SHA-NI macros.
// Pure legacy SSE (zero VEX instructions) after an entry VZEROUPPER to avoid
// AVX-to-SSE state-transition stalls on Intel CPUs.
//
// Register allocation:
//   X0        : implicit SHA256RNDS2 input (W+K)
//   X1, X2    : Stream A state (X1 = ABEF = [F,E,B,A], X2 = CDGH = [H,G,D,C])
//   X3..X6    : Stream A message schedule W[0..15]
//   X7, X8    : Stream B state (X7 = ABEF, X8 = CDGH)
//   X9..X12   : Stream B message schedule W[0..15]
//   X13       : flip32Mask
//   X14, X15  : scratch (PALIGNR / W+K preload)
//   0(SP)..48(SP): saved X1, X2, X7, X8 across each 64-byte block

#define LOAD_AND_RNDS4(OFF, MA, MB, KOFF) \
	MOVOU       OFF(SI), MA; \
	MOVOU       OFF(DX), MB; \
	MOVOU       KOFF(R8), X15; \
	PSHUFB      X13, MA; \
	PSHUFB      X13, MB; \
	MOVOA       MA, X0; \
	MOVOA       MB, X14; \
	PADDD       X15, X0; \
	PADDD       X15, X14; \
	SHA256RNDS2 X0, X1, X2; \
	PSHUFD      $0x0e, X0, X0; \
	SHA256RNDS2 X0, X2, X1; \
	MOVOA       X14, X0; \
	SHA256RNDS2 X0, X7, X8; \
	PSHUFD      $0x0e, X0, X0; \
	SHA256RNDS2 X0, X8, X7

#define RNDS4_ONLY(MA, MB, KOFF) \
	MOVOU       KOFF(R8), X15; \
	MOVOA       MA, X0; \
	MOVOA       MB, X14; \
	PADDD       X15, X0; \
	PADDD       X15, X14; \
	SHA256RNDS2 X0, X1, X2; \
	PSHUFD      $0x0e, X0, X0; \
	SHA256RNDS2 X0, X2, X1; \
	MOVOA       X14, X0; \
	SHA256RNDS2 X0, X7, X8; \
	PSHUFD      $0x0e, X0, X0; \
	SHA256RNDS2 X0, X8, X7

#define MSG_UPDATE_BOTH(PREV_A, CUR_A, NEXT_A, PREV_B, CUR_B, NEXT_B) \
	MOVOA       CUR_A, X14; \
	MOVOA       CUR_B, X15; \
	PALIGNR     $4, PREV_A, X14; \
	PALIGNR     $4, PREV_B, X15; \
	PADDD       X14, NEXT_A; \
	PADDD       X15, NEXT_B; \
	SHA256MSG2  CUR_A, NEXT_A; \
	SHA256MSG2  CUR_B, NEXT_B; \
	SHA256MSG1  CUR_A, PREV_A; \
	SHA256MSG1  CUR_B, PREV_B

#define MSG_FINISH_BOTH(PREV_A, CUR_A, NEXT_A, PREV_B, CUR_B, NEXT_B) \
	MOVOA       CUR_A, X14; \
	MOVOA       CUR_B, X15; \
	PALIGNR     $4, PREV_A, X14; \
	PALIGNR     $4, PREV_B, X15; \
	PADDD       X14, NEXT_A; \
	PADDD       X15, NEXT_B; \
	SHA256MSG2  CUR_A, NEXT_A; \
	SHA256MSG2  CUR_B, NEXT_B

// func sha256TwoBlocksAsm(dstA, dstB, msgA, msgB *byte, nBlocks int)
TEXT ·sha256TwoBlocksAsm(SB), NOSPLIT, $64-40
	// Clear upper YMM/ZMM state once so legacy SSE + SHA-NI never stalls.
	VZEROUPPER

	MOVQ dstA+0(FP), DI
	MOVQ dstB+8(FP), BX
	MOVQ msgA+16(FP), SI
	MOVQ msgB+24(FP), DX
	MOVQ nBlocks+32(FP), CX

	LEAQ  ·sha256IV(SB), AX
	LEAQ  ·sha256K(SB), R8
	MOVOU flip32Mask<>+0(SB), X13

	// Load and pack initial SHA-256 state for stream A into X1 (ABEF), X2 (CDGH).
	MOVOU   0(AX), X1
	MOVOU   16(AX), X2
	PSHUFD  $0xb1, X1, X1
	PSHUFD  $0x1b, X2, X2
	MOVOA   X1, X14
	PALIGNR $0x08, X2, X1
	PBLENDW $0xf0, X14, X2

	// Copy initial state to stream B: X7 (ABEF), X8 (CDGH).
	MOVOA X1, X7
	MOVOA X2, X8

block_loop:
	// Save current block states on stack.
	MOVOU X1, 0(SP)
	MOVOU X2, 16(SP)
	MOVOU X7, 32(SP)
	MOVOU X8, 48(SP)

	// Rounds 0..3
	LOAD_AND_RNDS4(0, X3, X9, 0)

	// Rounds 4..7
	LOAD_AND_RNDS4(16, X4, X10, 16)
	SHA256MSG1 X4, X3
	SHA256MSG1 X10, X9

	// Rounds 8..11
	LOAD_AND_RNDS4(32, X5, X11, 32)
	SHA256MSG1 X5, X4
	SHA256MSG1 X11, X10

	// Rounds 12..15
	LOAD_AND_RNDS4(48, X6, X12, 48)
	MSG_UPDATE_BOTH(X5, X6, X3, X11, X12, X9)

	// Rounds 16..19
	RNDS4_ONLY(X3, X9, 64)
	MSG_UPDATE_BOTH(X6, X3, X4, X12, X9, X10)

	// Rounds 20..23
	RNDS4_ONLY(X4, X10, 80)
	MSG_UPDATE_BOTH(X3, X4, X5, X9, X10, X11)

	// Rounds 24..27
	RNDS4_ONLY(X5, X11, 96)
	MSG_UPDATE_BOTH(X4, X5, X6, X10, X11, X12)

	// Rounds 28..31
	RNDS4_ONLY(X6, X12, 112)
	MSG_UPDATE_BOTH(X5, X6, X3, X11, X12, X9)

	// Rounds 32..35
	RNDS4_ONLY(X3, X9, 128)
	MSG_UPDATE_BOTH(X6, X3, X4, X12, X9, X10)

	// Rounds 36..39
	RNDS4_ONLY(X4, X10, 144)
	MSG_UPDATE_BOTH(X3, X4, X5, X9, X10, X11)

	// Rounds 40..43
	RNDS4_ONLY(X5, X11, 160)
	MSG_UPDATE_BOTH(X4, X5, X6, X10, X11, X12)

	// Rounds 44..47
	RNDS4_ONLY(X6, X12, 176)
	MSG_UPDATE_BOTH(X5, X6, X3, X11, X12, X9)

	// Rounds 48..51
	RNDS4_ONLY(X3, X9, 192)
	MSG_UPDATE_BOTH(X6, X3, X4, X12, X9, X10)

	// Rounds 52..55
	RNDS4_ONLY(X4, X10, 208)
	MSG_FINISH_BOTH(X3, X4, X5, X9, X10, X11)

	// Rounds 56..59
	RNDS4_ONLY(X5, X11, 224)
	MSG_FINISH_BOTH(X4, X5, X6, X10, X11, X12)

	// Rounds 60..63
	RNDS4_ONLY(X6, X12, 240)

	// Add saved block states back (use MOVOU because Go stack is 8-byte aligned).
	MOVOU 0(SP), X14
	MOVOU 16(SP), X15
	PADDD X14, X1
	PADDD X15, X2
	MOVOU 32(SP), X14
	MOVOU 48(SP), X15
	PADDD X14, X7
	PADDD X15, X8

	ADDQ $64, SI
	ADDQ $64, DX
	DECQ CX
	JNZ  block_loop

	// Unpack and byte-swap stream A state to big-endian Digest at dstA.
	PSHUFD  $0x1b, X1, X1
	PSHUFD  $0xb1, X2, X2
	MOVOA   X1, X14
	PBLENDW $0xf0, X2, X1
	PALIGNR $0x08, X14, X2
	PSHUFB  X13, X1
	PSHUFB  X13, X2
	MOVOU   X1, 0(DI)
	MOVOU   X2, 16(DI)

	// Unpack and byte-swap stream B state to big-endian Digest at dstB.
	PSHUFD  $0x1b, X7, X7
	PSHUFD  $0xb1, X8, X8
	MOVOA   X7, X15
	PBLENDW $0xf0, X8, X7
	PALIGNR $0x08, X15, X8
	PSHUFB  X13, X7
	PSHUFB  X13, X8
	MOVOU   X7, 0(BX)
	MOVOU   X8, 16(BX)

	RET

// packStdLeaf16Asm writes 16 bit-reversed standard-form BN254 elements from c
// into dst in natural order as 32-byte big-endian encodings.
// Pure legacy SSE (MOVOU + PSHUFB) so it never dirties upper YMM state.
#define PACK_ELEM(SRC_OFF, DST_OFF) \
	MOVOU  (SRC_OFF+16)(SI), X0; \
	MOVOU  (SRC_OFF)(SI), X1; \
	PSHUFB X15, X0; \
	PSHUFB X15, X1; \
	MOVOU  X0, (DST_OFF)(DI); \
	MOVOU  X1, (DST_OFF+16)(DI)

// func packStdLeaf16Asm(dst *byte, c *fr.Element)
TEXT ·packStdLeaf16Asm(SB), NOSPLIT, $0-16
	MOVQ  dst+0(FP), DI
	MOVQ  c+8(FP), SI
	MOVOU rev16Mask<>+0(SB), X15

	PACK_ELEM(0*32, 0*32)
	PACK_ELEM(8*32, 1*32)
	PACK_ELEM(4*32, 2*32)
	PACK_ELEM(12*32, 3*32)
	PACK_ELEM(2*32, 4*32)
	PACK_ELEM(10*32, 5*32)
	PACK_ELEM(6*32, 6*32)
	PACK_ELEM(14*32, 7*32)
	PACK_ELEM(1*32, 8*32)
	PACK_ELEM(9*32, 9*32)
	PACK_ELEM(5*32, 10*32)
	PACK_ELEM(13*32, 11*32)
	PACK_ELEM(3*32, 12*32)
	PACK_ELEM(11*32, 13*32)
	PACK_ELEM(7*32, 14*32)
	PACK_ELEM(15*32, 15*32)

	RET
