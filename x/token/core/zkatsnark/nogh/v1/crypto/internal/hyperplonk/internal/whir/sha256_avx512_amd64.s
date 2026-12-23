/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

//go:build amd64 && !purego

#include "textflag.h"

// 16-way AVX-512F + AVX-512BW SHA-256 multi-buffer kernel.
//
// Processes 16 independent pre-padded messages of nBlocks * 64 bytes in
// parallel using 512-bit ZMM registers (16 x uint32 lanes, one lane per
// message). Uses VPTERNLOGD for single-instruction Ch (0xCA), Maj (0xE8),
// and 3-input XOR (0x96), and VPRORD for single-instruction rotations.
//
// Register allocation inside the compression loop (zero stack spills):
//   Z0..Z7   = working state a, b, c, d, e, f, g, h
//   Z8..Z23  = rolling 16-word message schedule W[0..15]
//   Z24..Z31 = temporaries
//
// Stack frame (576 bytes, 64-byte aligned via R15):
//   0(R15)..511(R15)   : saved H0..H7 (8 x 64B ZMMs), reused for output transpose

// 4x4 uint32 transpose within each 128-bit lane for registers r0..r3,
// using Z24..Z27 as scratch.
#define TRANSPOSE_4X4_D(r0, r1, r2, r3) \
	VPUNPCKLDQ r1, r0, Z24; \
	VPUNPCKHDQ r1, r0, Z25; \
	VPUNPCKLDQ r3, r2, Z26; \
	VPUNPCKHDQ r3, r2, Z27; \
	VPUNPCKLQDQ Z26, Z24, r0; \
	VPUNPCKHQDQ Z26, Z24, r1; \
	VPUNPCKLQDQ Z27, Z25, r2; \
	VPUNPCKHQDQ Z27, Z25, r3

// 4x4 transpose of 128-bit lanes across registers a0..a3,
// using Z24..Z27 as scratch.
#define TRANSPOSE_4X4_L128(a0, a1, a2, a3) \
	VSHUFI32X4 $0x44, a1, a0, Z24; \
	VSHUFI32X4 $0xEE, a1, a0, Z25; \
	VSHUFI32X4 $0x44, a3, a2, Z26; \
	VSHUFI32X4 $0xEE, a3, a2, Z27; \
	VSHUFI32X4 $0x88, Z26, Z24, a0; \
	VSHUFI32X4 $0xDD, Z26, Z24, a1; \
	VSHUFI32X4 $0x88, Z27, Z25, a2; \
	VSHUFI32X4 $0xDD, Z27, Z25, a3

// One SHA-256 round without message schedule update.
// Inputs: a,b,c,d,e,f,g,h (ZMM), w (ZMM), kOff (byte offset into sha256K).
// Updates d += T1, h = T1 + T2 (caller rotates register names).
#define SHA256_ROUND(a, b, c, d, e, f, g, h, w, kOff) \
	VPBROADCASTD kOff(R8), Z24; \
	VPADDD w, Z24, Z24; \
	VPADDD h, Z24, Z24; \
	/* Sigma1(e) = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25) */ \
	VPRORD $6, e, Z25; \
	VPRORD $11, e, Z26; \
	VPRORD $25, e, Z27; \
	VPTERNLOGD $0x96, Z27, Z26, Z25; \
	VPADDD Z25, Z24, Z24; \
	/* Ch(e, f, g) = (e & f) ^ (~e & g): 0xCA with (dst=e, src1=f, src2=g) */ \
	VMOVDQA32 e, Z25; \
	VPTERNLOGD $0xCA, g, f, Z25; \
	VPADDD Z25, Z24, Z24; \
	/* Z24 = T1; d += T1 */ \
	VPADDD Z24, d, d; \
	/* Sigma0(a) = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22) */ \
	VPRORD $2, a, Z25; \
	VPRORD $13, a, Z26; \
	VPRORD $22, a, Z27; \
	VPTERNLOGD $0x96, Z27, Z26, Z25; \
	/* Maj(a, b, c): 0xE8 */ \
	VMOVDQA32 a, Z26; \
	VPTERNLOGD $0xE8, c, b, Z26; \
	VPADDD Z26, Z25, Z25; \
	/* h = T1 + T2 */ \
	VPADDD Z25, Z24, h

// Message schedule update: w0 += sigma0(w1) + w9 + sigma1(w14)
#define SHA256_MSG_SCHED(w0, w1, w9, w14) \
	/* sigma0(w1) = ROR(w1,7) ^ ROR(w1,18) ^ (w1 >> 3) */ \
	VPRORD $7, w1, Z28; \
	VPRORD $18, w1, Z29; \
	VPSRLD $3, w1, Z30; \
	VPTERNLOGD $0x96, Z30, Z29, Z28; \
	VPADDD Z28, w0, w0; \
	VPADDD w9, w0, w0; \
	/* sigma1(w14) = ROR(w14,17) ^ ROR(w14,19) ^ (w14 >> 10) */ \
	VPRORD $17, w14, Z28; \
	VPRORD $19, w14, Z29; \
	VPSRLD $10, w14, Z30; \
	VPTERNLOGD $0x96, Z30, Z29, Z28; \
	VPADDD Z28, w0, w0

// 8 rounds without message schedule update (for rounds 0..15 and 48..63)
#define SHA256_8ROUNDS(w0,w1,w2,w3,w4,w5,w6,w7, kBase) \
	SHA256_ROUND(Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, w0, (kBase+0)*4); \
	SHA256_ROUND(Z7, Z0, Z1, Z2, Z3, Z4, Z5, Z6, w1, (kBase+1)*4); \
	SHA256_ROUND(Z6, Z7, Z0, Z1, Z2, Z3, Z4, Z5, w2, (kBase+2)*4); \
	SHA256_ROUND(Z5, Z6, Z7, Z0, Z1, Z2, Z3, Z4, w3, (kBase+3)*4); \
	SHA256_ROUND(Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z3, w4, (kBase+4)*4); \
	SHA256_ROUND(Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z2, w5, (kBase+5)*4); \
	SHA256_ROUND(Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z1, w6, (kBase+6)*4); \
	SHA256_ROUND(Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z0, w7, (kBase+7)*4)

// 16 rounds with rolling message schedule update (updates W[0..15] in place)
#define SHA256_16ROUNDS_SCHED(kBase) \
	SHA256_MSG_SCHED(Z8,  Z9,  Z17, Z22); SHA256_ROUND(Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z8,  (kBase+0)*4); \
	SHA256_MSG_SCHED(Z9,  Z10, Z18, Z23); SHA256_ROUND(Z7, Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z9,  (kBase+1)*4); \
	SHA256_MSG_SCHED(Z10, Z11, Z19, Z8);  SHA256_ROUND(Z6, Z7, Z0, Z1, Z2, Z3, Z4, Z5, Z10, (kBase+2)*4); \
	SHA256_MSG_SCHED(Z11, Z12, Z20, Z9);  SHA256_ROUND(Z5, Z6, Z7, Z0, Z1, Z2, Z3, Z4, Z11, (kBase+3)*4); \
	SHA256_MSG_SCHED(Z12, Z13, Z21, Z10); SHA256_ROUND(Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z3, Z12, (kBase+4)*4); \
	SHA256_MSG_SCHED(Z13, Z14, Z22, Z11); SHA256_ROUND(Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z13, (kBase+5)*4); \
	SHA256_MSG_SCHED(Z14, Z15, Z23, Z12); SHA256_ROUND(Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z14, (kBase+6)*4); \
	SHA256_MSG_SCHED(Z15, Z16, Z8,  Z13); SHA256_ROUND(Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z15, (kBase+7)*4); \
	SHA256_MSG_SCHED(Z16, Z17, Z9,  Z14); SHA256_ROUND(Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z16, (kBase+8)*4); \
	SHA256_MSG_SCHED(Z17, Z18, Z10, Z15); SHA256_ROUND(Z7, Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z17, (kBase+9)*4); \
	SHA256_MSG_SCHED(Z18, Z19, Z11, Z16); SHA256_ROUND(Z6, Z7, Z0, Z1, Z2, Z3, Z4, Z5, Z18, (kBase+10)*4); \
	SHA256_MSG_SCHED(Z19, Z20, Z12, Z17); SHA256_ROUND(Z5, Z6, Z7, Z0, Z1, Z2, Z3, Z4, Z19, (kBase+11)*4); \
	SHA256_MSG_SCHED(Z20, Z21, Z13, Z18); SHA256_ROUND(Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z3, Z20, (kBase+12)*4); \
	SHA256_MSG_SCHED(Z21, Z22, Z14, Z19); SHA256_ROUND(Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z2, Z21, (kBase+13)*4); \
	SHA256_MSG_SCHED(Z22, Z23, Z15, Z20); SHA256_ROUND(Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z1, Z22, (kBase+14)*4); \
	SHA256_MSG_SCHED(Z23, Z8,  Z16, Z21); SHA256_ROUND(Z1, Z2, Z3, Z4, Z5, Z6, Z7, Z0, Z23, (kBase+15)*4)

DATA sha256BswapMask<>+0(SB)/8, $0x0405060700010203
DATA sha256BswapMask<>+8(SB)/8, $0x0c0d0e0f08090a0b
DATA sha256BswapMask<>+16(SB)/8, $0x0405060700010203
DATA sha256BswapMask<>+24(SB)/8, $0x0c0d0e0f08090a0b
DATA sha256BswapMask<>+32(SB)/8, $0x0405060700010203
DATA sha256BswapMask<>+40(SB)/8, $0x0c0d0e0f08090a0b
DATA sha256BswapMask<>+48(SB)/8, $0x0405060700010203
DATA sha256BswapMask<>+56(SB)/8, $0x0c0d0e0f08090a0b
GLOBL sha256BswapMask<>(SB), RODATA|NOPTR, $64

// func sha256SixteenBlocksAVX512Asm(dst *byte, msgs *byte, msgStride, nBlocks int)
//
// Computes SHA-256 of 16 independent pre-padded messages laid out at
// msgs + i*msgStride (i = 0..15), each of length nBlocks * 64 bytes,
// writing the 16 big-endian 32-byte digests contiguously to dst + i*32.
TEXT ·sha256SixteenBlocksAVX512Asm(SB), NOSPLIT, $576-32
	MOVQ dst+0(FP), DI
	MOVQ msgs+8(FP), SI
	MOVQ msgStride+16(FP), DX
	MOVQ nBlocks+24(FP), CX
	TESTQ CX, CX
	JLE sha256_16_ret

	// 64-byte align stack scratch pointer R15 inside the 1088-byte frame.
	LEAQ 63(SP), R15
	ANDQ $-64, R15

	LEAQ ·sha256IV+0(SB), R9
	LEAQ ·sha256K+0(SB), R8

	// Broadcast initial IV into H0..H7 (Z0..Z7) and save to 0(R15)..448(R15).
	VPBROADCASTD 0(R9),  Z0
	VPBROADCASTD 4(R9),  Z1
	VPBROADCASTD 8(R9),  Z2
	VPBROADCASTD 12(R9), Z3
	VPBROADCASTD 16(R9), Z4
	VPBROADCASTD 20(R9), Z5
	VPBROADCASTD 24(R9), Z6
	VPBROADCASTD 28(R9), Z7

	VMOVDQA32 Z0, 0(R15)
	VMOVDQA32 Z1, 64(R15)
	VMOVDQA32 Z2, 128(R15)
	VMOVDQA32 Z3, 192(R15)
	VMOVDQA32 Z4, 256(R15)
	VMOVDQA32 Z5, 320(R15)
	VMOVDQA32 Z6, 384(R15)
	VMOVDQA32 Z7, 448(R15)

	VMOVDQU32 sha256BswapMask<>(SB), Z31

sha256_16_block_loop:
	// Load 16 blocks (each 64 bytes) from SI + i*DX into Z8..Z23 and byte-swap.
	MOVQ SI, AX
	VMOVDQU32 (AX), Z8;  VPSHUFB Z31, Z8,  Z8;  ADDQ DX, AX
	VMOVDQU32 (AX), Z9;  VPSHUFB Z31, Z9,  Z9;  ADDQ DX, AX
	VMOVDQU32 (AX), Z10; VPSHUFB Z31, Z10, Z10; ADDQ DX, AX
	VMOVDQU32 (AX), Z11; VPSHUFB Z31, Z11, Z11; ADDQ DX, AX
	VMOVDQU32 (AX), Z12; VPSHUFB Z31, Z12, Z12; ADDQ DX, AX
	VMOVDQU32 (AX), Z13; VPSHUFB Z31, Z13, Z13; ADDQ DX, AX
	VMOVDQU32 (AX), Z14; VPSHUFB Z31, Z14, Z14; ADDQ DX, AX
	VMOVDQU32 (AX), Z15; VPSHUFB Z31, Z15, Z15; ADDQ DX, AX
	VMOVDQU32 (AX), Z16; VPSHUFB Z31, Z16, Z16; ADDQ DX, AX
	VMOVDQU32 (AX), Z17; VPSHUFB Z31, Z17, Z17; ADDQ DX, AX
	VMOVDQU32 (AX), Z18; VPSHUFB Z31, Z18, Z18; ADDQ DX, AX
	VMOVDQU32 (AX), Z19; VPSHUFB Z31, Z19, Z19; ADDQ DX, AX
	VMOVDQU32 (AX), Z20; VPSHUFB Z31, Z20, Z20; ADDQ DX, AX
	VMOVDQU32 (AX), Z21; VPSHUFB Z31, Z21, Z21; ADDQ DX, AX
	VMOVDQU32 (AX), Z22; VPSHUFB Z31, Z22, Z22; ADDQ DX, AX
	VMOVDQU32 (AX), Z23; VPSHUFB Z31, Z23, Z23

	// In-register 16x16 uint32 transpose -> Z8+k holds word k of all 16 messages.
	TRANSPOSE_4X4_D(Z8,  Z9,  Z10, Z11)
	TRANSPOSE_4X4_D(Z12, Z13, Z14, Z15)
	TRANSPOSE_4X4_D(Z16, Z17, Z18, Z19)
	TRANSPOSE_4X4_D(Z20, Z21, Z22, Z23)

	TRANSPOSE_4X4_L128(Z8,  Z12, Z16, Z20)
	TRANSPOSE_4X4_L128(Z9,  Z13, Z17, Z21)
	TRANSPOSE_4X4_L128(Z10, Z14, Z18, Z22)
	TRANSPOSE_4X4_L128(Z11, Z15, Z19, Z23)

	// Rounds 0..15 (no message schedule update)
	SHA256_8ROUNDS(Z8,  Z9,  Z10, Z11, Z12, Z13, Z14, Z15, 0)
	SHA256_8ROUNDS(Z16, Z17, Z18, Z19, Z20, Z21, Z22, Z23, 8)

	// Rounds 16..63 (rolling message schedule)
	SHA256_16ROUNDS_SCHED(16)
	SHA256_16ROUNDS_SCHED(32)
	SHA256_16ROUNDS_SCHED(48)

	// Add working state back to H0..H7 and save.
	VPADDD 0(R15),   Z0, Z0; VMOVDQA32 Z0, 0(R15)
	VPADDD 64(R15),  Z1, Z1; VMOVDQA32 Z1, 64(R15)
	VPADDD 128(R15), Z2, Z2; VMOVDQA32 Z2, 128(R15)
	VPADDD 192(R15), Z3, Z3; VMOVDQA32 Z3, 192(R15)
	VPADDD 256(R15), Z4, Z4; VMOVDQA32 Z4, 256(R15)
	VPADDD 320(R15), Z5, Z5; VMOVDQA32 Z5, 320(R15)
	VPADDD 384(R15), Z6, Z6; VMOVDQA32 Z6, 384(R15)
	VPADDD 448(R15), Z7, Z7; VMOVDQA32 Z7, 448(R15)

	ADDQ $64, SI
	DECQ CX
	JNZ sha256_16_block_loop

	// Byte-swap H0..H7 to big-endian and transpose 8x16 uint32 in-register,
	// writing all 16 contiguous 32-byte digests via 256-bit YMM stores.
	VPSHUFB Z31, Z0, Z0
	VPSHUFB Z31, Z1, Z1
	VPSHUFB Z31, Z2, Z2
	VPSHUFB Z31, Z3, Z3
	VPSHUFB Z31, Z4, Z4
	VPSHUFB Z31, Z5, Z5
	VPSHUFB Z31, Z6, Z6
	VPSHUFB Z31, Z7, Z7

	TRANSPOSE_4X4_D(Z0, Z1, Z2, Z3)
	TRANSPOSE_4X4_D(Z4, Z5, Z6, Z7)

	// Store digests 0,4,8,12 from (Z0, Z4)
	VSHUFI32X4 $0x44, Z4, Z0, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 0(DI);   VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 128(DI)
	VSHUFI32X4 $0xEE, Z4, Z0, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 256(DI); VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 384(DI)

	// Store digests 1,5,9,13 from (Z1, Z5)
	VSHUFI32X4 $0x44, Z5, Z1, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 32(DI);  VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 160(DI)
	VSHUFI32X4 $0xEE, Z5, Z1, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 288(DI); VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 416(DI)

	// Store digests 2,6,10,14 from (Z2, Z6)
	VSHUFI32X4 $0x44, Z6, Z2, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 64(DI);  VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 192(DI)
	VSHUFI32X4 $0xEE, Z6, Z2, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 320(DI); VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 448(DI)

	// Store digests 3,7,11,15 from (Z3, Z7)
	VSHUFI32X4 $0x44, Z7, Z3, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 96(DI);  VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 224(DI)
	VSHUFI32X4 $0xEE, Z7, Z3, Z8;  VSHUFI32X4 $0xD8, Z8, Z8, Z8
	VMOVDQU32 Y8, 352(DI); VEXTRACTI64X4 $1, Z8, Y9; VMOVDQU32 Y9, 480(DI)

	// Wipe stack scratch (H0..H7) before returning.
	VPXORD Z0, Z0, Z0
	VMOVDQA32 Z0, 0(R15)
	VMOVDQA32 Z0, 64(R15)
	VMOVDQA32 Z0, 128(R15)
	VMOVDQA32 Z0, 192(R15)
	VMOVDQA32 Z0, 256(R15)
	VMOVDQA32 Z0, 320(R15)
	VMOVDQA32 Z0, 384(R15)
	VMOVDQA32 Z0, 448(R15)

	VZEROUPPER
sha256_16_ret:
	RET

// 64-byte byte-reversal mask for AVX-512BW VPSHUFB (reverses each 16-byte lane).
DATA rev16Mask64<>+0(SB)/8,  $0x08090a0b0c0d0e0f
DATA rev16Mask64<>+8(SB)/8,  $0x0001020304050607
DATA rev16Mask64<>+16(SB)/8, $0x08090a0b0c0d0e0f
DATA rev16Mask64<>+24(SB)/8, $0x0001020304050607
DATA rev16Mask64<>+32(SB)/8, $0x08090a0b0c0d0e0f
DATA rev16Mask64<>+40(SB)/8, $0x0001020304050607
DATA rev16Mask64<>+48(SB)/8, $0x08090a0b0c0d0e0f
DATA rev16Mask64<>+56(SB)/8, $0x0001020304050607
GLOBL rev16Mask64<>(SB), RODATA|NOPTR, $64

// func packStdLeaf16AVX512Asm(dst *byte, c *fr.Element)
// Packs 16 standard-form BN254 fr.Elements at c into big-endian bytes at dst
// in 4-bit bit-reversed order [0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15] using
// 512-bit AVX-512F + AVX-512BW loads, VPSHUFB, and VSHUFI64X2.
TEXT ·packStdLeaf16AVX512Asm(SB), NOSPLIT, $0-16
	MOVQ dst+0(FP), DI
	MOVQ c+8(FP), SI
	VMOVDQU64 rev16Mask64<>+0(SB), Z15

	// Load 16 elements as 8 contiguous 64-byte ZMM pairs: Z0=[e0,e1] .. Z7=[e14,e15]
	VMOVDQU64 0(SI),   Z0
	VMOVDQU64 64(SI),  Z1
	VMOVDQU64 128(SI), Z2
	VMOVDQU64 192(SI), Z3
	VMOVDQU64 256(SI), Z4
	VMOVDQU64 320(SI), Z5
	VMOVDQU64 384(SI), Z6
	VMOVDQU64 448(SI), Z7

	// Byte-reverse each 32-byte fr.Element: VPSHUFB (rev 16B lanes) + VSHUFI64X2 $0xB1 (swap 16B halves)
	VPSHUFB Z15, Z0, Z0; VSHUFI64X2 $0xb1, Z0, Z0, Z0
	VPSHUFB Z15, Z1, Z1; VSHUFI64X2 $0xb1, Z1, Z1, Z1
	VPSHUFB Z15, Z2, Z2; VSHUFI64X2 $0xb1, Z2, Z2, Z2
	VPSHUFB Z15, Z3, Z3; VSHUFI64X2 $0xb1, Z3, Z3, Z3
	VPSHUFB Z15, Z4, Z4; VSHUFI64X2 $0xb1, Z4, Z4, Z4
	VPSHUFB Z15, Z5, Z5; VSHUFI64X2 $0xb1, Z5, Z5, Z5
	VPSHUFB Z15, Z6, Z6; VSHUFI64X2 $0xb1, Z6, Z6, Z6
	VPSHUFB Z15, Z7, Z7; VSHUFI64X2 $0xb1, Z7, Z7, Z7

	// Permute into 4-bit bit-reversed pairs and store 512 bytes
	VSHUFI64X2 $0x44, Z4, Z0, Z8;  VMOVDQU64 Z8,  0(DI)   // [e0, e8]
	VSHUFI64X2 $0x44, Z6, Z2, Z9;  VMOVDQU64 Z9,  64(DI)  // [e4, e12]
	VSHUFI64X2 $0x44, Z5, Z1, Z10; VMOVDQU64 Z10, 128(DI) // [e2, e10]
	VSHUFI64X2 $0x44, Z7, Z3, Z11; VMOVDQU64 Z11, 192(DI) // [e6, e14]
	VSHUFI64X2 $0xee, Z4, Z0, Z8;  VMOVDQU64 Z8,  256(DI) // [e1, e9]
	VSHUFI64X2 $0xee, Z6, Z2, Z9;  VMOVDQU64 Z9,  320(DI) // [e5, e13]
	VSHUFI64X2 $0xee, Z5, Z1, Z10; VMOVDQU64 Z10, 384(DI) // [e3, e11]
	VSHUFI64X2 $0xee, Z7, Z3, Z11; VMOVDQU64 Z11, 448(DI) // [e7, e15]

	VZEROUPPER
	RET

// func packStdLeaves16BatchAVX512Asm(msgs *byte, cw *fr.Element, salt *byte, stride int)
// Packs 16 consecutive leaves (each 16 standard-form fr.Elements = 512 bytes)
// into msgs + lane*stride + (salt != nil ? 33 : 1), copying the 32-byte salt to
// msgs + lane*stride + 1 when salt != nil. Avoids 16x Go->asm call and VZEROUPPER
// overhead in hashBitRevLeaves16AVX512.
TEXT ·packStdLeaves16BatchAVX512Asm(SB), NOSPLIT, $0-32
	MOVQ msgs+0(FP), DI
	MOVQ cw+8(FP), SI
	MOVQ salt+16(FP), R8
	MOVQ stride+24(FP), DX
	VMOVDQU64 rev16Mask64<>+0(SB), Z15
	MOVQ $16, CX
	TESTQ R8, R8
	JZ   packBatchUnsalted

packBatchSaltedLoop:
	VMOVDQU (R8), Y12
	VMOVDQU Y12, 1(DI)
	VMOVDQU64 0(SI),   Z0; VPSHUFB Z15, Z0, Z0; VSHUFI64X2 $0xb1, Z0, Z0, Z0
	VMOVDQU64 64(SI),  Z1; VPSHUFB Z15, Z1, Z1; VSHUFI64X2 $0xb1, Z1, Z1, Z1
	VMOVDQU64 128(SI), Z2; VPSHUFB Z15, Z2, Z2; VSHUFI64X2 $0xb1, Z2, Z2, Z2
	VMOVDQU64 192(SI), Z3; VPSHUFB Z15, Z3, Z3; VSHUFI64X2 $0xb1, Z3, Z3, Z3
	VMOVDQU64 256(SI), Z4; VPSHUFB Z15, Z4, Z4; VSHUFI64X2 $0xb1, Z4, Z4, Z4
	VMOVDQU64 320(SI), Z5; VPSHUFB Z15, Z5, Z5; VSHUFI64X2 $0xb1, Z5, Z5, Z5
	VMOVDQU64 384(SI), Z6; VPSHUFB Z15, Z6, Z6; VSHUFI64X2 $0xb1, Z6, Z6, Z6
	VMOVDQU64 448(SI), Z7; VPSHUFB Z15, Z7, Z7; VSHUFI64X2 $0xb1, Z7, Z7, Z7

	VSHUFI64X2 $0x44, Z4, Z0, Z8;  VMOVDQU64 Z8,  33(DI)
	VSHUFI64X2 $0x44, Z6, Z2, Z9;  VMOVDQU64 Z9,  97(DI)
	VSHUFI64X2 $0x44, Z5, Z1, Z10; VMOVDQU64 Z10, 161(DI)
	VSHUFI64X2 $0x44, Z7, Z3, Z11; VMOVDQU64 Z11, 225(DI)
	VSHUFI64X2 $0xee, Z4, Z0, Z8;  VMOVDQU64 Z8,  289(DI)
	VSHUFI64X2 $0xee, Z6, Z2, Z9;  VMOVDQU64 Z9,  353(DI)
	VSHUFI64X2 $0xee, Z5, Z1, Z10; VMOVDQU64 Z10, 417(DI)
	VSHUFI64X2 $0xee, Z7, Z3, Z11; VMOVDQU64 Z11, 481(DI)

	ADDQ DX, DI
	ADDQ $512, SI
	ADDQ $32, R8
	DECQ CX
	JNZ  packBatchSaltedLoop
	VZEROUPPER
	RET

packBatchUnsalted:
packBatchUnsaltedLoop:
	VMOVDQU64 0(SI),   Z0; VPSHUFB Z15, Z0, Z0; VSHUFI64X2 $0xb1, Z0, Z0, Z0
	VMOVDQU64 64(SI),  Z1; VPSHUFB Z15, Z1, Z1; VSHUFI64X2 $0xb1, Z1, Z1, Z1
	VMOVDQU64 128(SI), Z2; VPSHUFB Z15, Z2, Z2; VSHUFI64X2 $0xb1, Z2, Z2, Z2
	VMOVDQU64 192(SI), Z3; VPSHUFB Z15, Z3, Z3; VSHUFI64X2 $0xb1, Z3, Z3, Z3
	VMOVDQU64 256(SI), Z4; VPSHUFB Z15, Z4, Z4; VSHUFI64X2 $0xb1, Z4, Z4, Z4
	VMOVDQU64 320(SI), Z5; VPSHUFB Z15, Z5, Z5; VSHUFI64X2 $0xb1, Z5, Z5, Z5
	VMOVDQU64 384(SI), Z6; VPSHUFB Z15, Z6, Z6; VSHUFI64X2 $0xb1, Z6, Z6, Z6
	VMOVDQU64 448(SI), Z7; VPSHUFB Z15, Z7, Z7; VSHUFI64X2 $0xb1, Z7, Z7, Z7

	VSHUFI64X2 $0x44, Z4, Z0, Z8;  VMOVDQU64 Z8,  1(DI)
	VSHUFI64X2 $0x44, Z6, Z2, Z9;  VMOVDQU64 Z9,  65(DI)
	VSHUFI64X2 $0x44, Z5, Z1, Z10; VMOVDQU64 Z10, 129(DI)
	VSHUFI64X2 $0x44, Z7, Z3, Z11; VMOVDQU64 Z11, 193(DI)
	VSHUFI64X2 $0xee, Z4, Z0, Z8;  VMOVDQU64 Z8,  257(DI)
	VSHUFI64X2 $0xee, Z6, Z2, Z9;  VMOVDQU64 Z9,  321(DI)
	VSHUFI64X2 $0xee, Z5, Z1, Z10; VMOVDQU64 Z10, 385(DI)
	VSHUFI64X2 $0xee, Z7, Z3, Z11; VMOVDQU64 Z11, 449(DI)

	ADDQ DX, DI
	ADDQ $512, SI
	DECQ CX
	JNZ  packBatchUnsaltedLoop
	VZEROUPPER
	RET
