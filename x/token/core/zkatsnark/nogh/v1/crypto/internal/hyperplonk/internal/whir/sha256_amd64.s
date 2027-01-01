//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"
#include "funcdata.h"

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

// func hashBitRevLeaves16Asm(level *Digest, cw *fr.Element, salt *byte, logNb, startLeafRev, endLeafRev int)
// Fused 2-way SHA-NI leaf hashing for k=4 standard-form leaves in [startLeafRev, endLeafRev).
// Preconditions:
//   - logNb >= 1
//   - startLeafRev and endLeafRev are even with startLeafRev < endLeafRev
//   - salt, if non-nil, is indexed sequentially by leafRev (32 bytes per leaf).
// Executes VZEROUPPER once at entry and issues PREFETCHW for bit-reversed level writes.
TEXT ·hashBitRevLeaves16Asm(SB), $1280-48
	NO_LOCAL_POINTERS
	VZEROUPPER

	MOVQ startLeafRev+32(FP), AX
	MOVQ endLeafRev+40(FP), DX
	CMPQ AX, DX
	JGE  hbl16_done
	MOVQ AX, 1248(SP) // leafRev

	// Precompute halfMask = 1 << (logNb - 1) and shiftRight = 64 - logNb.
	MOVQ logNb+24(FP), CX
	MOVQ $64, AX
	SUBQ CX, AX
	MOVQ AX, 1272(SP) // shiftRight = 64 - logNb
	DECQ CX
	MOVQ $1, AX
	SHLQ CX, AX
	MOVQ AX, 1264(SP) // halfMask = 1 << (logNb - 1)

	// Zero trailing 64-byte padding block of bufA (576..639) and bufB (1152..1215).
	PXOR  X0, X0
	MOVOU X0, (64+512)(SP)
	MOVOU X0, (64+528)(SP)
	MOVOU X0, (64+544)(SP)
	MOVOU X0, (64+560)(SP)
	MOVOU X0, (640+512)(SP)
	MOVOU X0, (640+528)(SP)
	MOVOU X0, (640+544)(SP)
	MOVOU X0, (640+560)(SP)

	// Initialize prefix, 0x80 padding byte, and big-endian bit-length in bufA and bufB.
	MOVQ salt+16(FP), AX
	TESTQ AX, AX
	JZ   hbl16_unsalted

	// Salted: prefix=0x12, dataOff=33, totalLen=545, bitLen=4360 (0x1108)
	MOVB $0x12, 64(SP)
	MOVB $0x12, 640(SP)
	MOVB $0x80, (64+545)(SP)
	MOVB $0x80, (640+545)(SP)
	MOVQ $0x0811000000000000, AX
	MOVQ AX, (64+568)(SP)
	MOVQ AX, (640+568)(SP)
	MOVQ $33, 1256(SP)
	JMP  hbl16_init_iv

hbl16_unsalted:
	// Unsalted: prefix=0x10, dataOff=1, totalLen=513, bitLen=4104 (0x1008)
	MOVB $0x10, 64(SP)
	MOVB $0x10, 640(SP)
	MOVB $0x80, (64+513)(SP)
	MOVB $0x80, (640+513)(SP)
	MOVQ $0x0810000000000000, AX
	MOVQ AX, (64+568)(SP)
	MOVQ AX, (640+568)(SP)
	MOVQ $1, 1256(SP)

hbl16_init_iv:
	LEAQ  ·sha256IV(SB), AX
	MOVOU 0(AX), X1
	MOVOU 16(AX), X2
	PSHUFD  $0xb1, X1, X1
	PSHUFD  $0x1b, X2, X2
	MOVOA   X1, X14
	PALIGNR $0x08, X2, X1
	PBLENDW $0xf0, X14, X2
	MOVOU X1, 1216(SP)
	MOVOU X2, 1232(SP)

	LEAQ  ·sha256K(SB), R8
	MOVOU flip32Mask<>+0(SB), X13

hbl16_pair_loop:
	// 1. Compute i0 = bitRev(leafRev, logNb), i1 = i0 ^ halfMask, and prefetch level[i0], level[i1].
	MOVQ 1248(SP), AX
	MOVQ AX, DX
	MOVQ $0x5555555555555555, R9
	SHRQ $1, DX
	ANDQ R9, AX
	ANDQ R9, DX
	SHLQ $1, AX
	ORQ  DX, AX

	MOVQ AX, DX
	MOVQ $0x3333333333333333, R9
	SHRQ $2, DX
	ANDQ R9, AX
	ANDQ R9, DX
	SHLQ $2, AX
	ORQ  DX, AX

	MOVQ AX, DX
	MOVQ $0x0f0f0f0f0f0f0f0f, R9
	SHRQ $4, DX
	ANDQ R9, AX
	ANDQ R9, DX
	SHLQ $4, AX
	ORQ  DX, AX

	BSWAPQ AX
	MOVQ 1272(SP), CX
	SHRQ CX, AX
	MOVQ AX, DX
	XORQ 1264(SP), DX
	SHLQ $5, AX
	SHLQ $5, DX
	MOVQ level+0(FP), R9
	LEAQ (R9)(AX*1), R10 // dstA = &level[i0]
	LEAQ (R9)(DX*1), R11 // dstB = &level[i1]
	PREFETCHT0 0(R10)
	PREFETCHT0 0(R11)

	// 2. Copy 32-byte salts sequentially (if salted).
	MOVQ salt+16(FP), R9
	TESTQ R9, R9
	JZ   hbl16_pack_leaves
	MOVQ 1248(SP), AX
	SHLQ $5, AX
	ADDQ AX, R9
	MOVOU 0(R9), X0
	MOVOU 16(R9), X1
	MOVOU X0, (64+1)(SP)
	MOVOU X1, (64+17)(SP)
	MOVOU 32(R9), X0
	MOVOU 48(R9), X1
	MOVOU X0, (640+1)(SP)
	MOVOU X1, (640+17)(SP)

hbl16_pack_leaves:
	// 3. Pack leaf A and leaf B into bufA[dataOff:] and bufB[dataOff:].
	MOVOU rev16Mask<>+0(SB), X15
	MOVQ 1248(SP), AX
	SHLQ $9, AX // leafRev * 512 bytes (16 * 32)
	MOVQ cw+8(FP), SI
	ADDQ AX, SI
	MOVQ 1256(SP), AX
	LEAQ 64(SP)(AX*1), DI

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

	ADDQ $512, SI
	LEAQ 640(SP)(AX*1), DI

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

	// 4. Run 9-block 2-way SHA-NI compression on bufA (64(SP)) and bufB (640(SP)).
	MOVOU 1216(SP), X1
	MOVOU 1232(SP), X2
	MOVOA X1, X7
	MOVOA X2, X8
	LEAQ  64(SP), SI
	LEAQ  640(SP), DX
	MOVQ  $9, CX

hbl16_block_loop:
	MOVOU X1, 0(SP)
	MOVOU X2, 16(SP)
	MOVOU X7, 32(SP)
	MOVOU X8, 48(SP)

	LOAD_AND_RNDS4(0, X3, X9, 0)

	LOAD_AND_RNDS4(16, X4, X10, 16)
	SHA256MSG1 X4, X3
	SHA256MSG1 X10, X9

	LOAD_AND_RNDS4(32, X5, X11, 32)
	SHA256MSG1 X5, X4
	SHA256MSG1 X11, X10

	LOAD_AND_RNDS4(48, X6, X12, 48)
	MSG_UPDATE_BOTH(X5, X6, X3, X11, X12, X9)

	RNDS4_ONLY(X3, X9, 64)
	MSG_UPDATE_BOTH(X6, X3, X4, X12, X9, X10)

	RNDS4_ONLY(X4, X10, 80)
	MSG_UPDATE_BOTH(X3, X4, X5, X9, X10, X11)

	RNDS4_ONLY(X5, X11, 96)
	MSG_UPDATE_BOTH(X4, X5, X6, X10, X11, X12)

	RNDS4_ONLY(X6, X12, 112)
	MSG_UPDATE_BOTH(X5, X6, X3, X11, X12, X9)

	RNDS4_ONLY(X3, X9, 128)
	MSG_UPDATE_BOTH(X6, X3, X4, X12, X9, X10)

	RNDS4_ONLY(X4, X10, 144)
	MSG_UPDATE_BOTH(X3, X4, X5, X9, X10, X11)

	RNDS4_ONLY(X5, X11, 160)
	MSG_UPDATE_BOTH(X4, X5, X6, X10, X11, X12)

	RNDS4_ONLY(X6, X12, 176)
	MSG_UPDATE_BOTH(X5, X6, X3, X11, X12, X9)

	RNDS4_ONLY(X3, X9, 192)
	MSG_UPDATE_BOTH(X6, X3, X4, X12, X9, X10)

	RNDS4_ONLY(X4, X10, 208)
	MSG_FINISH_BOTH(X3, X4, X5, X9, X10, X11)

	RNDS4_ONLY(X5, X11, 224)
	MSG_FINISH_BOTH(X4, X5, X6, X10, X11, X12)

	RNDS4_ONLY(X6, X12, 240)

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
	JNZ  hbl16_block_loop

	// 5. Unpack and store digests to dstA (R10) and dstB (R11).
	PSHUFD  $0x1b, X1, X1
	PSHUFD  $0xb1, X2, X2
	MOVOA   X1, X14
	PBLENDW $0xf0, X2, X1
	PALIGNR $0x08, X14, X2
	PSHUFB  X13, X1
	PSHUFB  X13, X2
	MOVOU   X1, 0(R10)
	MOVOU   X2, 16(R10)

	PSHUFD  $0x1b, X7, X7
	PSHUFD  $0xb1, X8, X8
	MOVOA   X7, X15
	PBLENDW $0xf0, X8, X7
	PALIGNR $0x08, X15, X8
	PSHUFB  X13, X7
	PSHUFB  X13, X8
	MOVOU   X7, 0(R11)
	MOVOU   X8, 16(R11)

	MOVQ 1248(SP), AX
	ADDQ $2, AX
	MOVQ AX, 1248(SP)
	CMPQ AX, endLeafRev+40(FP)
	JL   hbl16_pair_loop

hbl16_done:
	RET
