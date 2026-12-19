//go:build darwin && arm64 && metal && cgo

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static NSString *const kWhirMetalSource = @R"MSL(
#include <metal_stdlib>
using namespace metal;

// BN254 scalar field modulus q in 8 little-endian 32-bit limbs
// (identical memory layout to Go's [4]uint64 on little-endian arm64).
constant uint Q[8] = {
    0xf0000001u, 0x43e1f593u, 0x79b97091u, 0x2833e848u,
    0x8181585du, 0xb85045b6u, 0xe131a029u, 0x30644e72u
};
constant uint QINVNEG32 = 0xefffffffu; // -q[0]^{-1} mod 2^32

struct Fr {
    uint l[8];
};

inline Fr fr_add(Fr a, Fr b) {
    Fr r;
    ulong c = 0;
    for (int i = 0; i < 8; i++) {
        c += ulong(a.l[i]) + ulong(b.l[i]);
        r.l[i] = uint(c);
        c >>= 32;
    }
    Fr s;
    ulong borrow = 0;
    for (int i = 0; i < 8; i++) {
        ulong diff = ulong(r.l[i]) - ulong(Q[i]) - borrow;
        s.l[i] = uint(diff);
        borrow = (diff >> 63);
    }
    bool ge = (c != 0) || (borrow == 0);
    for (int i = 0; i < 8; i++) {
        r.l[i] = ge ? s.l[i] : r.l[i];
    }
    return r;
}

inline Fr fr_sub(Fr a, Fr b) {
    Fr r;
    ulong borrow = 0;
    for (int i = 0; i < 8; i++) {
        ulong diff = ulong(a.l[i]) - ulong(b.l[i]) - borrow;
        r.l[i] = uint(diff);
        borrow = (diff >> 63);
    }
    if (borrow != 0) {
        ulong c = 0;
        for (int i = 0; i < 8; i++) {
            c += ulong(r.l[i]) + ulong(Q[i]);
            r.l[i] = uint(c);
            c >>= 32;
        }
    }
    return r;
}

// 8-limb 32-bit CIOS Montgomery multiplication: (a * b * R^{-1}) mod q.
inline Fr fr_mul(Fr a, Fr b) {
    uint t[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 8; i++) {
        ulong bi = ulong(b.l[i]);
        ulong c = 0;
        for (int j = 0; j < 8; j++) {
            c += ulong(t[j]) + ulong(a.l[j]) * bi;
            t[j] = uint(c);
            c >>= 32;
        }
        c += ulong(t[8]);
        t[8] = uint(c);

        uint m = t[0] * QINVNEG32;
        ulong mc = ulong(t[0]) + ulong(m) * ulong(Q[0]);
        mc >>= 32;
        for (int j = 1; j < 8; j++) {
            mc += ulong(t[j]) + ulong(m) * ulong(Q[j]);
            t[j - 1] = uint(mc);
            mc >>= 32;
        }
        mc += ulong(t[8]);
        t[7] = uint(mc);
        t[8] = uint(mc >> 32);
    }
    Fr r;
    ulong borrow = 0;
    uint s[8];
    for (int i = 0; i < 8; i++) {
        ulong diff = ulong(t[i]) - ulong(Q[i]) - borrow;
        s[i] = uint(diff);
        borrow = (diff >> 63);
    }
    bool ge = (t[8] != 0) || (borrow == 0);
    for (int i = 0; i < 8; i++) {
        r.l[i] = ge ? s[i] : t[i];
    }
    return r;
}

inline Fr fr_from_mont(Fr a) {
    uint t[9] = {a.l[0], a.l[1], a.l[2], a.l[3], a.l[4], a.l[5], a.l[6], a.l[7], 0};
    for (int i = 0; i < 8; i++) {
        uint m = t[0] * QINVNEG32;
        ulong mc = ulong(t[0]) + ulong(m) * ulong(Q[0]);
        mc >>= 32;
        for (int j = 1; j < 8; j++) {
            mc += ulong(t[j]) + ulong(m) * ulong(Q[j]);
            t[j - 1] = uint(mc);
            mc >>= 32;
        }
        mc += ulong(t[8]);
        t[7] = uint(mc);
        t[8] = uint(mc >> 32);
    }
    Fr r;
    ulong borrow = 0;
    uint s[8];
    for (int i = 0; i < 8; i++) {
        ulong diff = ulong(t[i]) - ulong(Q[i]) - borrow;
        s[i] = uint(diff);
        borrow = (diff >> 63);
    }
    bool ge = (t[8] != 0) || (borrow == 0);
    for (int i = 0; i < 8; i++) {
        r.l[i] = ge ? s[i] : t[i];
    }
    return r;
}

kernel void hypercube_sub_stage(
    device Fr *c [[buffer(0)]],
    constant uint &halfLen [[buffer(1)]],
    uint gid [[thread_position_in_grid]])
{
    uint blk = gid / halfLen;
    uint off = gid - blk * halfLen;
    uint base = blk * (2u * halfLen);
    c[base + halfLen + off] = fr_sub(c[base + halfLen + off], c[base + off]);
}

kernel void hypercube_sub_tg512(
    device Fr *c [[buffer(0)]],
    uint tid [[thread_position_in_threadgroup]],
    uint tgid [[threadgroup_position_in_grid]])
{
    threadgroup Fr sh[512];
    uint base = tgid * 512u;
    sh[tid] = c[base + tid];
    sh[tid + 256u] = c[base + tid + 256u];
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint h = 256u; h >= 1u; h >>= 1) {
        uint blk = tid / h;
        uint off = tid - blk * h;
        uint idx = blk * (2u * h) + off;
        sh[idx + h] = fr_sub(sh[idx + h], sh[idx]);
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    c[base + tid] = sh[tid];
    c[base + tid + 256u] = sh[tid + 256u];
}

kernel void bitrev_and_from_mont(
    device const Fr *src [[buffer(0)]],
    device Fr *dst [[buffer(1)]],
    constant uint &logN [[buffer(2)]],
    constant uint &stdForm [[buffer(3)]],
    uint gid [[thread_position_in_grid]])
{
    uint rev = reverse_bits(gid) >> (32u - logN);
    Fr v = src[rev];
    if (stdForm != 0u) {
        v = fr_from_mont(v);
    }
    dst[gid] = v;
}

kernel void pruned_expand_stage(
    device Fr *coeffs [[buffer(0)]],
    device const Fr *tw [[buffer(1)]],
    constant uint &n [[buffer(2)]],
    constant uint &blkSize [[buffer(3)]],
    uint gid [[thread_position_in_grid]])
{
    uint b = gid / n;
    uint off = gid - b * n;
    uint base = b * blkSize;
    uint halfLen = blkSize >> 1;
    Fr v = coeffs[base + off];
    if (off == 0u) {
        coeffs[base + halfLen] = v;
    } else {
        coeffs[base + halfLen + off] = fr_mul(v, tw[off]);
    }
}

kernel void hypercube_sub_r4(
    device Fr *c [[buffer(0)]],
    constant uint &q [[buffer(1)]],
    uint gid [[thread_position_in_grid]])
{
    uint blk = gid / q;
    uint off = gid - blk * q;
    uint idx = blk * (4u * q) + off;
    Fr a0 = c[idx];
    Fr a1 = c[idx + q];
    Fr a2 = fr_sub(c[idx + 2u * q], a0);
    Fr a3 = fr_sub(c[idx + 3u * q], a1);
    c[idx + q]      = fr_sub(a1, a0);
    c[idx + 2u * q] = a2;
    c[idx + 3u * q] = fr_sub(a3, a2);
}

kernel void dif_stage_r4(
    device Fr *a [[buffer(0)]],
    device const Fr *tw1 [[buffer(1)]],
    device const Fr *tw2 [[buffer(2)]],
    constant uint &q [[buffer(3)]],
    uint gid [[thread_position_in_grid]])
{
    uint blk = gid / q;
    uint off = gid - blk * q;
    uint idx = blk * (4u * q) + off;
    Fr a0 = a[idx];
    Fr a1 = a[idx + q];
    Fr a2 = a[idx + 2u * q];
    Fr a3 = a[idx + 3u * q];

    Fr u0 = fr_add(a0, a2);
    Fr u2 = fr_sub(a0, a2);
    if (off != 0u) {
        u2 = fr_mul(u2, tw1[off]);
    }
    Fr u1 = fr_add(a1, a3);
    Fr u3 = fr_mul(fr_sub(a1, a3), tw1[off + q]);

    Fr y0 = fr_add(u0, u1);
    Fr y1 = fr_sub(u0, u1);
    Fr y2 = fr_add(u2, u3);
    Fr y3 = fr_sub(u2, u3);
    if (off != 0u) {
        Fr w2 = tw2[off];
        y1 = fr_mul(y1, w2);
        y3 = fr_mul(y3, w2);
    }

    a[idx]          = y0;
    a[idx + q]      = y1;
    a[idx + 2u * q] = y2;
    a[idx + 3u * q] = y3;
}

kernel void dif_stage_r2(
    device Fr *a [[buffer(0)]],
    device const Fr *tw [[buffer(1)]],
    constant uint &halfLen [[buffer(2)]],
    uint gid [[thread_position_in_grid]])
{
    uint blk = gid / halfLen;
    uint off = gid - blk * halfLen;
    uint idx = blk * (2u * halfLen) + off;
    Fr x = a[idx];
    Fr y = a[idx + halfLen];
    a[idx] = fr_add(x, y);
    Fr d = fr_sub(x, y);
    if (off != 0u) {
        d = fr_mul(d, tw[off]);
    }
    a[idx + halfLen] = d;
}

kernel void dif_fft_tg512(
    device Fr *a [[buffer(0)]],
    device const Fr *twFlat [[buffer(1)]],
    uint tid [[thread_position_in_threadgroup]],
    uint tgid [[threadgroup_position_in_grid]])
{
    threadgroup Fr sh[512];
    uint base = tgid * 512u;
    sh[tid] = a[base + tid];
    sh[tid + 256u] = a[base + tid + 256u];
    threadgroup_barrier(mem_flags::mem_threadgroup);

    uint twOff = 0u;
    for (uint h = 256u; h >= 1u; h >>= 1) {
        uint blk = tid / h;
        uint off = tid - blk * h;
        uint idx = blk * (2u * h) + off;
        Fr x = sh[idx];
        Fr y = sh[idx + h];
        sh[idx] = fr_add(x, y);
        Fr d = fr_sub(x, y);
        if (off != 0u) {
            d = fr_mul(d, twFlat[twOff + off]);
        }
        sh[idx + h] = d;
        twOff += h;
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    a[base + tid] = sh[tid];
    a[base + tid + 256u] = sh[tid + 256u];
}

constant uint SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline uint rotr32(uint x, uint n) { return (x >> n) | (x << (32u - n)); }

inline void sha256_compress(thread uint st[8], thread uint w[16]) {
    uint a = st[0], b = st[1], c = st[2], d = st[3];
    uint e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        uint wi;
        if (i < 16) {
            wi = w[i];
        } else {
            uint w15 = w[(i - 15) & 15];
            uint w2  = w[(i - 2)  & 15];
            uint s0 = rotr32(w15, 7u) ^ rotr32(w15, 18u) ^ (w15 >> 3u);
            uint s1 = rotr32(w2, 17u) ^ rotr32(w2, 19u)  ^ (w2 >> 10u);
            wi = w[i & 15] + s0 + w[(i - 7) & 15] + s1;
            w[i & 15] = wi;
        }
        uint S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint ch = (e & f) ^ ((~e) & g);
        uint t1 = h + S1 + ch + SHA256_K[i] + wi;
        uint S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint maj = (a & b) ^ (a & c) ^ (b & c);
        uint t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

kernel void hash_leaves_sha256(
    device const Fr *coeffs [[buffer(0)]],
    device const uchar *saltBuf [[buffer(1)]],
    device uchar *digests [[buffer(2)]],
    constant uint &foldK [[buffer(3)]],
    constant uint &logNb [[buffer(4)]],
    constant uint &hasSalt [[buffer(5)]],
    constant uint &stdForm [[buffer(6)]],
    uint leafIdx [[thread_position_in_grid]])
{
    uint foldSize = 1u << foldK;
    uint revLeaf = (logNb == 0u) ? 0u : (reverse_bits(leafIdx) >> (32u - logNb));
    uint elemBase = revLeaf * foldSize;

    ulong msgBytes = 1ul + (hasSalt ? 32ul : 0ul) + ulong(foldSize) * 32ul;
    uint st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    uint w16[16];
    uint wi = 0u;
    uint carry = (hasSalt != 0u) ? 0x12u : 0x10u; // prefixSaltedLeaf / prefixLeaf

    if (hasSalt != 0u) {
        ulong saltOff = ulong(leafIdx) * 32ul;
        for (uint k = 0u; k < 8u; k++) {
            ulong o = saltOff + ulong(4u * k);
            uint w = (uint(saltBuf[o]) << 24) | (uint(saltBuf[o + 1u]) << 16) |
                     (uint(saltBuf[o + 2u]) << 8) | uint(saltBuf[o + 3u]);
            w16[wi++] = (carry << 24) | (w >> 8);
            carry = w & 0xffu;
        }
    }

    for (uint j = 0u; j < foldSize; j++) {
        uint rj = (foldK == 0u) ? 0u : (reverse_bits(j) >> (32u - foldK));
        Fr v = coeffs[elemBase + rj];
        if (stdForm == 0u) {
            v = fr_from_mont(v);
        }
        for (int li = 7; li >= 0; li--) {
            uint w = v.l[li];
            w16[wi++] = (carry << 24) | (w >> 8);
            carry = w & 0xffu;
        }
        if (wi == 16u) {
            sha256_compress(st, w16);
            wi = 0u;
        }
    }

    w16[wi++] = (carry << 24) | 0x00800000u;
    if (wi > 14u) {
        while (wi < 16u) w16[wi++] = 0u;
        sha256_compress(st, w16);
        wi = 0u;
    }
    while (wi < 14u) w16[wi++] = 0u;
    ulong bitLen = msgBytes * 8ul;
    w16[14] = uint(bitLen >> 32);
    w16[15] = uint(bitLen);
    sha256_compress(st, w16);

    ulong outOff = ulong(leafIdx) * 32ul;
    for (int i = 0; i < 8; i++) {
        uint w = st[i];
        digests[outOff + ulong(4*i) + 0ul] = uchar(w >> 24);
        digests[outOff + ulong(4*i) + 1ul] = uchar(w >> 16);
        digests[outOff + ulong(4*i) + 2ul] = uchar(w >> 8);
        digests[outOff + ulong(4*i) + 3ul] = uchar(w);
    }
}
)MSL";

@interface WhirMetalCtx : NSObject
@property (strong) id<MTLDevice> device;
@property (strong) id<MTLCommandQueue> queue;
@property (strong) id<MTLComputePipelineState> psoHypercubeSub;
@property (strong) id<MTLComputePipelineState> psoHypercubeSubR4;
@property (strong) id<MTLComputePipelineState> psoHypercubeTG512;
@property (strong) id<MTLComputePipelineState> psoBitRevFromMont;
@property (strong) id<MTLComputePipelineState> psoPrunedExpand;
@property (strong) id<MTLComputePipelineState> psoDifR2;
@property (strong) id<MTLComputePipelineState> psoDifR4;
@property (strong) id<MTLComputePipelineState> psoDifTG512;
@property (strong) id<MTLComputePipelineState> psoHashLeaves;
@end

@implementation WhirMetalCtx
@end

static WhirMetalCtx *gCtx = nil;

static id<MTLComputePipelineState> makePSO(id<MTLDevice> dev, id<MTLLibrary> lib, NSString *name) {
    id<MTLFunction> fn = [lib newFunctionWithName:name];
    if (fn == nil) return nil;
    NSError *err = nil;
    return [dev newComputePipelineStateWithFunction:fn error:&err];
}

int whir_metal_init(void) {
    if (gCtx != nil) return 1;
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (dev == nil) return 0;
        id<MTLCommandQueue> q = [dev newCommandQueue];
        if (q == nil) return 0;
        NSError *err = nil;
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
        id<MTLLibrary> lib = [dev newLibraryWithSource:kWhirMetalSource options:opts error:&err];
        if (lib == nil) return 0;

        WhirMetalCtx *ctx = [[WhirMetalCtx alloc] init];
        ctx.device = dev;
        ctx.queue = q;
        ctx.psoHypercubeSub   = makePSO(dev, lib, @"hypercube_sub_stage");
        ctx.psoHypercubeSubR4 = makePSO(dev, lib, @"hypercube_sub_r4");
        ctx.psoHypercubeTG512 = makePSO(dev, lib, @"hypercube_sub_tg512");
        ctx.psoBitRevFromMont = makePSO(dev, lib, @"bitrev_and_from_mont");
        ctx.psoPrunedExpand   = makePSO(dev, lib, @"pruned_expand_stage");
        ctx.psoDifR2          = makePSO(dev, lib, @"dif_stage_r2");
        ctx.psoDifR4          = makePSO(dev, lib, @"dif_stage_r4");
        ctx.psoDifTG512       = makePSO(dev, lib, @"dif_fft_tg512");
        ctx.psoHashLeaves     = makePSO(dev, lib, @"hash_leaves_sha256");
        if (!ctx.psoHypercubeSub || !ctx.psoHypercubeSubR4 || !ctx.psoHypercubeTG512 || !ctx.psoBitRevFromMont ||
            !ctx.psoPrunedExpand || !ctx.psoDifR2 || !ctx.psoDifR4 || !ctx.psoDifTG512 || !ctx.psoHashLeaves) {
            return 0;
        }
        if (ctx.psoHypercubeTG512.maxTotalThreadsPerThreadgroup < 256 ||
            ctx.psoDifTG512.maxTotalThreadsPerThreadgroup < 256) {
            return 0;
        }
        gCtx = ctx;
        return 1;
    }
}

void *whir_metal_alloc_buf(size_t bytes, void **outPtr) {
    if (gCtx == nil || bytes == 0) return NULL;
    @autoreleasepool {
        id<MTLBuffer> buf = [gCtx.device newBufferWithLength:bytes options:MTLResourceStorageModeShared];
        if (buf == nil) return NULL;
        *outPtr = [buf contents];
        return (__bridge_retained void *)buf;
    }
}

void whir_metal_free_buf(void *bufHandle) {
    if (bufHandle == NULL) return;
    @autoreleasepool {
        id<MTLBuffer> buf = (__bridge_transfer id<MTLBuffer>)bufHandle;
        (void)buf;
    }
}

int whir_metal_encode_and_hash(
    void *coeffsHandle,
    void *scratchHandle,
    uint32_t n,
    uint32_t logN,
    uint32_t size,
    uint32_t logDomain,
    uint32_t stdForm,
    void **expandTwHandles,
    uint32_t numExpandStages,
    void **subTwHandles,
    uint32_t numGlobalDifStages,
    void *tg512TwHandle,
    void *saltHandle,
    void *digestHandle,
    uint32_t foldK,
    uint32_t doHash)
{
    if (gCtx == nil) return 0;
    @autoreleasepool {
        id<MTLBuffer> coeffsBuf = (__bridge id<MTLBuffer>)coeffsHandle;
        id<MTLBuffer> scratchBuf = (__bridge id<MTLBuffer>)scratchHandle;
        id<MTLBuffer> tg512TwBuf = (__bridge id<MTLBuffer>)tg512TwHandle;

        id<MTLCommandBuffer> cmd = [gCtx.queue commandBuffer];
        if (cmd == nil) return 0;
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (enc == nil) return 0;

        uint32_t h = n >> 1;
        while (h >= 1024u) {
            uint32_t q = h >> 1;
            [enc setComputePipelineState:gCtx.psoHypercubeSubR4];
            [enc setBuffer:scratchBuf offset:0 atIndex:0];
            [enc setBytes:&q length:sizeof(uint32_t) atIndex:1];
            uint32_t total = n >> 2;
            NSUInteger tg = MIN((NSUInteger)256, gCtx.psoHypercubeSubR4.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(total, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
            h >>= 2;
        }
        if (h >= 512u) {
            [enc setComputePipelineState:gCtx.psoHypercubeSub];
            [enc setBuffer:scratchBuf offset:0 atIndex:0];
            [enc setBytes:&h length:sizeof(uint32_t) atIndex:1];
            uint32_t total = n >> 1;
            NSUInteger tg = MIN((NSUInteger)256, gCtx.psoHypercubeSub.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(total, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        }
        if (n >= 512u) {
            [enc setComputePipelineState:gCtx.psoHypercubeTG512];
            [enc setBuffer:scratchBuf offset:0 atIndex:0];
            [enc dispatchThreadgroups:MTLSizeMake(n / 512u, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        }

        {
            [enc setComputePipelineState:gCtx.psoBitRevFromMont];
            [enc setBuffer:scratchBuf offset:0 atIndex:0];
            [enc setBuffer:coeffsBuf offset:0 atIndex:1];
            [enc setBytes:&logN length:sizeof(uint32_t) atIndex:2];
            [enc setBytes:&stdForm length:sizeof(uint32_t) atIndex:3];
            NSUInteger tg = MIN((NSUInteger)256, gCtx.psoBitRevFromMont.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(n, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        }

        for (uint32_t s = 0; s < numExpandStages; s++) {
            uint32_t blocks = 1u << s;
            uint32_t blkSize = size >> s;
            id<MTLBuffer> twBuf = (__bridge id<MTLBuffer>)expandTwHandles[s];
            [enc setComputePipelineState:gCtx.psoPrunedExpand];
            [enc setBuffer:coeffsBuf offset:0 atIndex:0];
            [enc setBuffer:twBuf offset:0 atIndex:1];
            [enc setBytes:&n length:sizeof(uint32_t) atIndex:2];
            [enc setBytes:&blkSize length:sizeof(uint32_t) atIndex:3];
            uint32_t total = blocks * n;
            NSUInteger tg = MIN((NSUInteger)256, gCtx.psoPrunedExpand.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(total, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        }

        uint32_t s = 0;
        for (; s + 1 < numGlobalDifStages; s += 2) {
            uint32_t q = (n >> 2) >> s;
            id<MTLBuffer> tw1Buf = (__bridge id<MTLBuffer>)subTwHandles[s];
            id<MTLBuffer> tw2Buf = (__bridge id<MTLBuffer>)subTwHandles[s + 1];
            [enc setComputePipelineState:gCtx.psoDifR4];
            [enc setBuffer:coeffsBuf offset:0 atIndex:0];
            [enc setBuffer:tw1Buf offset:0 atIndex:1];
            [enc setBuffer:tw2Buf offset:0 atIndex:2];
            [enc setBytes:&q length:sizeof(uint32_t) atIndex:3];
            uint32_t total = size >> 2;
            NSUInteger tg = MIN((NSUInteger)256, gCtx.psoDifR4.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(total, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        }
        if (s < numGlobalDifStages) {
            uint32_t halfLen = (n >> 1) >> s;
            id<MTLBuffer> twBuf = (__bridge id<MTLBuffer>)subTwHandles[s];
            [enc setComputePipelineState:gCtx.psoDifR2];
            [enc setBuffer:coeffsBuf offset:0 atIndex:0];
            [enc setBuffer:twBuf offset:0 atIndex:1];
            [enc setBytes:&halfLen length:sizeof(uint32_t) atIndex:2];
            uint32_t total = size >> 1;
            NSUInteger tg = MIN((NSUInteger)256, gCtx.psoDifR2.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(total, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        }

        {
            [enc setComputePipelineState:gCtx.psoDifTG512];
            [enc setBuffer:coeffsBuf offset:0 atIndex:0];
            [enc setBuffer:tg512TwBuf offset:0 atIndex:1];
            [enc dispatchThreadgroups:MTLSizeMake(size / 512u, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        }

        if (doHash != 0u) {
            id<MTLBuffer> digestBuf = (__bridge id<MTLBuffer>)digestHandle;
            id<MTLBuffer> saltBuf = saltHandle != NULL ? (__bridge id<MTLBuffer>)saltHandle : digestBuf;
            uint32_t logNb = logDomain - foldK;
            uint32_t nbLeaves = 1u << logNb;
            uint32_t hasSalt = saltHandle != NULL ? 1u : 0u;
            [enc setComputePipelineState:gCtx.psoHashLeaves];
            [enc setBuffer:coeffsBuf offset:0 atIndex:0];
            [enc setBuffer:saltBuf offset:0 atIndex:1];
            [enc setBuffer:digestBuf offset:0 atIndex:2];
            [enc setBytes:&foldK length:sizeof(uint32_t) atIndex:3];
            [enc setBytes:&logNb length:sizeof(uint32_t) atIndex:4];
            [enc setBytes:&hasSalt length:sizeof(uint32_t) atIndex:5];
            [enc setBytes:&stdForm length:sizeof(uint32_t) atIndex:6];
            NSUInteger tg = MIN((NSUInteger)128, gCtx.psoHashLeaves.maxTotalThreadsPerThreadgroup);
            [enc dispatchThreads:MTLSizeMake(nbLeaves, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        }

        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        return ([cmd status] == MTLCommandBufferStatusCompleted) ? 1 : 0;
    }
}
