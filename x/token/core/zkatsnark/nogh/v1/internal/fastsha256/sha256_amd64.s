//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

DATA flip32Mask<>+0x00(SB)/8, $0x0405060700010203
DATA flip32Mask<>+0x08(SB)/8, $0x0c0d0e0f08090a0b
GLOBL flip32Mask<>(SB), RODATA|NOPTR, $16

// func hasSHANIAsm() bool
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

// Pipelined pure legacy SSE 1-way SHA-NI macros (zero VEX instructions after
// entry VZEROUPPER). Overlaps SHA256MSG1/SHA256MSG2 message-schedule updates
// with SHA256RNDS2 so message expansion runs in parallel with round execution.
//   X0        : implicit SHA256RNDS2 input (W+K)
//   X1, X2    : state (X1 = ABEF = [F,E,B,A], X2 = CDGH = [H,G,D,C])
//   X3..X6    : message schedule W[0..15]
//   X7, X8    : saved X1, X2 across each 64-byte block
//   X13       : flip32Mask
//   X14       : scratch (PALIGNR)

#define LOAD_RNDS4(OFF, M, KOFF) \
	MOVOU       OFF(SI), M; \
	PSHUFB      X13, M; \
	MOVOA       M, X0; \
	PADDD       KOFF(R8), X0; \
	SHA256RNDS2 X0, X1, X2; \
	PSHUFD      $0x0e, X0, X0; \
	SHA256RNDS2 X0, X2, X1

#define PIPE_RNDS4(CUR, NEXT, PREV1, KOFF) \
	MOVOA       CUR, X0; \
	PADDD       KOFF(R8), X0; \
	SHA256RNDS2 X0, X1, X2; \
	MOVOA       CUR, X14; \
	PALIGNR     $4, PREV1, X14; \
	PADDD       X14, NEXT; \
	SHA256MSG2  CUR, NEXT; \
	PSHUFD      $0x0e, X0, X0; \
	SHA256RNDS2 X0, X2, X1; \
	SHA256MSG1  CUR, PREV1

#define PIPE_RNDS4_FINAL(CUR, NEXT, PREV1, KOFF) \
	MOVOA       CUR, X0; \
	PADDD       KOFF(R8), X0; \
	SHA256RNDS2 X0, X1, X2; \
	MOVOA       CUR, X14; \
	PALIGNR     $4, PREV1, X14; \
	PADDD       X14, NEXT; \
	SHA256MSG2  CUR, NEXT; \
	PSHUFD      $0x0e, X0, X0; \
	SHA256RNDS2 X0, X2, X1

// func sha256BlocksSHANIAsm(state *[8]uint32, msg *byte, nBlocks int)
TEXT ·sha256BlocksSHANIAsm(SB), NOSPLIT, $0-24
	MOVQ  state+0(FP), DI
	MOVQ  msg+8(FP), SI
	MOVQ  nBlocks+16(FP), CX
	TESTQ CX, CX
	JLE   done

	// Clear upper YMM/ZMM state so pure legacy SSE instructions below never
	// incur Intel AVX-to-SSE transition penalties.
	VZEROUPPER

	LEAQ  ·sha256K(SB), R8
	MOVOU flip32Mask<>+0(SB), X13

	// Load state [A,B,C,D,E,F,G,H] into X1=ABEF=[F,E,B,A], X2=CDGH=[H,G,D,C].
	MOVOU      0(DI), X14      // [A, B, C, D]
	MOVOU      16(DI), X2      // [E, F, G, H]
	PSHUFD     $0x1b, X14, X14 // [D, C, B, A]
	PSHUFD     $0x1b, X2, X2   // [H, G, F, E]
	MOVOA      X2, X1          // [H, G, F, E]
	PUNPCKHQDQ X14, X1         // [F, E, B, A]
	PUNPCKLQDQ X14, X2         // [H, G, D, C]

loop:
	MOVOA X1, X7
	MOVOA X2, X8

	// Rounds 0..3
	LOAD_RNDS4(0, X3, 0)

	// Rounds 4..7
	LOAD_RNDS4(16, X4, 16)
	SHA256MSG1 X4, X3

	// Rounds 8..11
	LOAD_RNDS4(32, X5, 32)
	SHA256MSG1 X5, X4

	// Rounds 12..15 (interleave finish of X3=W[16..19] and start of X5=W[24..27])
	MOVOU       48(SI), X6
	PSHUFB      X13, X6
	MOVOA       X6, X0
	PADDD       48(R8), X0
	SHA256RNDS2 X0, X1, X2
	MOVOA       X6, X14
	PALIGNR     $4, X5, X14
	PADDD       X14, X3
	SHA256MSG2  X6, X3
	PSHUFD      $0x0e, X0, X0
	SHA256RNDS2 X0, X2, X1
	SHA256MSG1  X6, X5

	// Rounds 16..51 (fully pipelined)
	PIPE_RNDS4(X3, X4, X6, 64)
	PIPE_RNDS4(X4, X5, X3, 80)
	PIPE_RNDS4(X5, X6, X4, 96)
	PIPE_RNDS4(X6, X3, X5, 112)

	PIPE_RNDS4(X3, X4, X6, 128)
	PIPE_RNDS4(X4, X5, X3, 144)
	PIPE_RNDS4(X5, X6, X4, 160)
	PIPE_RNDS4(X6, X3, X5, 176)

	PIPE_RNDS4(X3, X4, X6, 192)

	// Rounds 52..59 (finish final two schedule quads, no further MSG1 needed)
	PIPE_RNDS4_FINAL(X4, X5, X3, 208)
	PIPE_RNDS4_FINAL(X5, X6, X4, 224)

	// Rounds 60..63
	MOVOA       X6, X0
	PADDD       240(R8), X0
	SHA256RNDS2 X0, X1, X2
	PSHUFD      $0x0e, X0, X0
	SHA256RNDS2 X0, X2, X1

	PADDD X7, X1
	PADDD X8, X2

	ADDQ $64, SI
	DECQ CX
	JNZ  loop

	// Unpack X1=[F, E, B, A], X2=[H, G, D, C] back to [A, B, C, D, E, F, G, H].
	MOVOA      X2, X14
	PUNPCKHQDQ X1, X14         // [D, C, B, A]
	PUNPCKLQDQ X1, X2          // [H, G, F, E]
	PSHUFD     $0x1b, X14, X14 // [A, B, C, D]
	PSHUFD     $0x1b, X2, X2   // [E, F, G, H]
	MOVOU      X14, 0(DI)
	MOVOU      X2, 16(DI)

done:
	RET

// Interleaved 2-way SHA-NI macros (pure legacy SSE after entry VZEROUPPER).
//   X0        : implicit SHA256RNDS2 input (W+K)
//   X1, X2    : Stream A state (ABEF, CDGH)
//   X3..X6    : Stream A message schedule W[0..15]
//   X7, X8    : Stream B state (ABEF, CDGH)
//   X9..X12   : Stream B message schedule W[0..15]
//   X13       : flip32Mask
//   X14, X15  : scratch
//   0(SP)..48(SP): saved X1, X2, X7, X8 across each 64-byte block

#define LOAD_AND_RNDS4_2X(OFF, MA, MB, KOFF) \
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

#define RNDS4_ONLY_2X(MA, MB, KOFF) \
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

#define MSG_UPDATE_2X(PREV_A, CUR_A, NEXT_A, PREV_B, CUR_B, NEXT_B) \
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

#define MSG_FINISH_2X(PREV_A, CUR_A, NEXT_A, PREV_B, CUR_B, NEXT_B) \
	MOVOA       CUR_A, X14; \
	MOVOA       CUR_B, X15; \
	PALIGNR     $4, PREV_A, X14; \
	PALIGNR     $4, PREV_B, X15; \
	PADDD       X14, NEXT_A; \
	PADDD       X15, NEXT_B; \
	SHA256MSG2  CUR_A, NEXT_A; \
	SHA256MSG2  CUR_B, NEXT_B

// func sha256TwoBlocksSHANIAsm(stateA, stateB *[8]uint32, msgA, msgB *byte, nBlocks int)
TEXT ·sha256TwoBlocksSHANIAsm(SB), NOSPLIT, $64-40
	MOVQ  stateA+0(FP), DI
	MOVQ  stateB+8(FP), BX
	MOVQ  msgA+16(FP), SI
	MOVQ  msgB+24(FP), DX
	MOVQ  nBlocks+32(FP), CX
	TESTQ CX, CX
	JLE   done2x

	VZEROUPPER

	LEAQ  ·sha256K(SB), R8
	MOVOU flip32Mask<>+0(SB), X13

	// Pack stateA into X1 (ABEF), X2 (CDGH).
	MOVOU      0(DI), X14
	MOVOU      16(DI), X2
	PSHUFD     $0x1b, X14, X14
	PSHUFD     $0x1b, X2, X2
	MOVOA      X2, X1
	PUNPCKHQDQ X14, X1
	PUNPCKLQDQ X14, X2

	// Pack stateB into X7 (ABEF), X8 (CDGH).
	MOVOU      0(BX), X14
	MOVOU      16(BX), X8
	PSHUFD     $0x1b, X14, X14
	PSHUFD     $0x1b, X8, X8
	MOVOA      X8, X7
	PUNPCKHQDQ X14, X7
	PUNPCKLQDQ X14, X8

loop2x:
	MOVOU X1, 0(SP)
	MOVOU X2, 16(SP)
	MOVOU X7, 32(SP)
	MOVOU X8, 48(SP)

	LOAD_AND_RNDS4_2X(0, X3, X9, 0)

	LOAD_AND_RNDS4_2X(16, X4, X10, 16)
	SHA256MSG1 X4, X3
	SHA256MSG1 X10, X9

	LOAD_AND_RNDS4_2X(32, X5, X11, 32)
	SHA256MSG1 X5, X4
	SHA256MSG1 X11, X10

	LOAD_AND_RNDS4_2X(48, X6, X12, 48)
	MSG_UPDATE_2X(X5, X6, X3, X11, X12, X9)

	RNDS4_ONLY_2X(X3, X9, 64)
	MSG_UPDATE_2X(X6, X3, X4, X12, X9, X10)

	RNDS4_ONLY_2X(X4, X10, 80)
	MSG_UPDATE_2X(X3, X4, X5, X9, X10, X11)

	RNDS4_ONLY_2X(X5, X11, 96)
	MSG_UPDATE_2X(X4, X5, X6, X10, X11, X12)

	RNDS4_ONLY_2X(X6, X12, 112)
	MSG_UPDATE_2X(X5, X6, X3, X11, X12, X9)

	RNDS4_ONLY_2X(X3, X9, 128)
	MSG_UPDATE_2X(X6, X3, X4, X12, X9, X10)

	RNDS4_ONLY_2X(X4, X10, 144)
	MSG_UPDATE_2X(X3, X4, X5, X9, X10, X11)

	RNDS4_ONLY_2X(X5, X11, 160)
	MSG_UPDATE_2X(X4, X5, X6, X10, X11, X12)

	RNDS4_ONLY_2X(X6, X12, 176)
	MSG_UPDATE_2X(X5, X6, X3, X11, X12, X9)

	RNDS4_ONLY_2X(X3, X9, 192)
	MSG_UPDATE_2X(X6, X3, X4, X12, X9, X10)

	RNDS4_ONLY_2X(X4, X10, 208)
	MSG_FINISH_2X(X3, X4, X5, X9, X10, X11)

	RNDS4_ONLY_2X(X5, X11, 224)
	MSG_FINISH_2X(X4, X5, X6, X10, X11, X12)

	RNDS4_ONLY_2X(X6, X12, 240)

	MOVOU 0(SP), X14
	PADDD X14, X1
	MOVOU 16(SP), X15
	PADDD X15, X2
	MOVOU 32(SP), X14
	PADDD X14, X7
	MOVOU 48(SP), X15
	PADDD X15, X8

	ADDQ $64, SI
	ADDQ $64, DX
	DECQ CX
	JNZ  loop2x

	// Unpack stateA.
	MOVOA      X2, X14
	PUNPCKHQDQ X1, X14
	PUNPCKLQDQ X1, X2
	PSHUFD     $0x1b, X14, X14
	PSHUFD     $0x1b, X2, X2
	MOVOU      X14, 0(DI)
	MOVOU      X2, 16(DI)

	// Unpack stateB.
	MOVOA      X8, X14
	PUNPCKHQDQ X7, X14
	PUNPCKLQDQ X7, X8
	PSHUFD     $0x1b, X14, X14
	PSHUFD     $0x1b, X8, X8
	MOVOU      X14, 0(BX)
	MOVOU      X8, 16(BX)

done2x:
	RET
