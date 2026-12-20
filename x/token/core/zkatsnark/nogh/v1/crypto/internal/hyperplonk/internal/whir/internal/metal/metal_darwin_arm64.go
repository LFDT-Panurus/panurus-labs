//go:build darwin && arm64 && metal && cgo

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package metal provides an optional Apple Silicon Metal GPU backend for WHIR
// RS encoding and Merkle leaf hashing. Enabled only with -tags metal.
package metal

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Metal -framework Foundation
#include <stdint.h>
#include <stddef.h>

int   whir_metal_init(void);
void *whir_metal_alloc_buf(size_t bytes, void **outPtr);
void  whir_metal_free_buf(void *bufHandle);
int   whir_metal_encode_and_hash(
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
    uint32_t doHash,
    uint32_t doTree);
*/
import "C"

import (
	"math/bits"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

type buffer struct {
	handle unsafe.Pointer
	ptr    unsafe.Pointer
	bytes  int
}

func newBuffer(bytes int) *buffer {
	var ptr unsafe.Pointer
	h := C.whir_metal_alloc_buf(C.size_t(bytes), &ptr)
	if h == nil {
		return nil
	}

	return &buffer{handle: h, ptr: ptr, bytes: bytes}
}

func (b *buffer) frSlice(n int) []fr.Element {
	return unsafe.Slice((*fr.Element)(b.ptr), n)
}

func (b *buffer) byteSlice(n int) []byte {
	return unsafe.Slice((*byte)(b.ptr), n)
}

func (b *buffer) digestSlice(n int) [][32]byte {
	return unsafe.Slice((*[32]byte)(b.ptr), n)
}

type workspace struct {
	scratch *buffer
	salt    *buffer
	digest  *buffer
}

func (w *workspace) ensure(n, saltBytes, digestBytes int) bool {
	needScratch := n * 32
	if w.scratch == nil || w.scratch.bytes < needScratch {
		if w.scratch != nil {
			C.whir_metal_free_buf(w.scratch.handle)
		}
		w.scratch = newBuffer(needScratch)
		if w.scratch == nil {
			return false
		}
	}
	if saltBytes > 0 && (w.salt == nil || w.salt.bytes < saltBytes) {
		if w.salt != nil {
			C.whir_metal_free_buf(w.salt.handle)
		}
		w.salt = newBuffer(saltBytes)
		if w.salt == nil {
			return false
		}
	}
	if digestBytes > 0 && (w.digest == nil || w.digest.bytes < digestBytes) {
		if w.digest != nil {
			C.whir_metal_free_buf(w.digest.handle)
		}
		w.digest = newBuffer(digestBytes)
		if w.digest == nil {
			return false
		}
	}

	return true
}

type twiddleSet struct {
	subHandles []unsafe.Pointer
	tg512      *buffer
}

type expandKey struct {
	logDomain int
	n         int
}

var (
	initOnce sync.Once
	ready    bool

	wsMu   sync.Mutex
	wsFree []*workspace

	coeffsMu   sync.Mutex
	coeffsFree = make(map[int][]*buffer)

	twMu     sync.Mutex
	subTw    = make(map[int]*twiddleSet)
	expandTw = make(map[expandKey][]unsafe.Pointer)
)

// Available reports whether the Metal GPU backend initialized successfully.
func Available() bool {
	initOnce.Do(func() {
		ready = C.whir_metal_init() != 0
	})

	return ready
}

func getWS() *workspace {
	wsMu.Lock()
	if n := len(wsFree); n > 0 {
		ws := wsFree[n-1]
		wsFree[n-1] = nil
		wsFree = wsFree[:n-1]
		wsMu.Unlock()

		return ws
	}
	wsMu.Unlock()

	return &workspace{}
}

func (ws *workspace) totalBytes() int {
	var total int
	if ws.scratch != nil {
		total += ws.scratch.bytes
	}
	if ws.salt != nil {
		total += ws.salt.bytes
	}
	if ws.digest != nil {
		total += ws.digest.bytes
	}

	return total
}

func putWS(ws *workspace) {
	// Cap retained workspaces by memory footprint so large domains cannot
	// pin gigabytes of unified GPU memory across concurrent provers.
	const maxRetainedWSBytes = 64 << 20 // 64 MiB
	limit := 16
	if ws.totalBytes() >= maxRetainedWSBytes {
		limit = 2
	}
	wsMu.Lock()
	if len(wsFree) < limit {
		wsFree = append(wsFree, ws)
		wsMu.Unlock()

		return
	}
	wsMu.Unlock()
	if ws.scratch != nil {
		C.whir_metal_free_buf(ws.scratch.handle)
	}
	if ws.salt != nil {
		C.whir_metal_free_buf(ws.salt.handle)
	}
	if ws.digest != nil {
		C.whir_metal_free_buf(ws.digest.handle)
	}
}

func getCoeffsBuf(size int) *buffer {
	coeffsMu.Lock()
	if list := coeffsFree[size]; len(list) > 0 {
		b := list[len(list)-1]
		list[len(list)-1] = nil
		coeffsFree[size] = list[:len(list)-1]
		coeffsMu.Unlock()

		return b
	}
	coeffsMu.Unlock()

	return newBuffer(size * 32)
}

func coeffsRetainLimit(size int) int {
	switch {
	case size >= 1<<23: // >= 256 MB each
		return 2
	case size >= 1<<21: // >= 64 MB each
		return 4
	default:
		return 8
	}
}

func wipeFrSlice(s []fr.Element) {
	par.Range(len(s), 1<<14, func(start, end int) {
		clear(s[start:end])
	})
}

func wipeBytes(s []byte) {
	par.Range(len(s), 1<<19, func(start, end int) {
		clear(s[start:end])
	})
}

func putCoeffsBuf(size int, b *buffer) {
	if b == nil {
		return
	}
	wipeFrSlice(b.frSlice(size))
	coeffsMu.Lock()
	if len(coeffsFree[size]) < coeffsRetainLimit(size) {
		coeffsFree[size] = append(coeffsFree[size], b)
		coeffsMu.Unlock()

		return
	}
	coeffsMu.Unlock()
	C.whir_metal_free_buf(b.handle)
}

func freeHandles(handles []unsafe.Pointer) {
	for _, h := range handles {
		if h != nil {
			C.whir_metal_free_buf(h)
		}
	}
}

func getSubTwiddles(n int, subTwiddles [][]fr.Element) *twiddleSet {
	logN := bits.TrailingZeros(uint(n))
	if len(subTwiddles) < logN {
		return nil
	}
	twMu.Lock()
	defer twMu.Unlock()
	if ts, ok := subTw[n]; ok {
		return ts
	}
	var subHandles []unsafe.Pointer
	stage := 0
	for h := n >> 1; h >= 512; h >>= 1 {
		tw := subTwiddles[stage]
		if len(tw) < h {
			freeHandles(subHandles)

			return nil
		}
		buf := newBuffer(len(tw) * 32)
		if buf == nil {
			freeHandles(subHandles)

			return nil
		}
		copy(buf.frSlice(len(tw)), tw)
		subHandles = append(subHandles, buf.handle)
		stage++
	}
	tgBuf := newBuffer(511 * 32)
	if tgBuf == nil {
		freeHandles(subHandles)

		return nil
	}
	dst := tgBuf.frSlice(511)
	off := 0
	for h := 256; h >= 1; h >>= 1 {
		if len(subTwiddles[stage]) < h {
			freeHandles(subHandles)
			C.whir_metal_free_buf(tgBuf.handle)

			return nil
		}
		copy(dst[off:off+h], subTwiddles[stage][:h])
		off += h
		stage++
	}
	ts := &twiddleSet{subHandles: subHandles, tg512: tgBuf}
	subTw[n] = ts

	return ts
}

func getExpandTwiddles(logDomain, n, k int, twPrefixFn func(logDom, n int) []fr.Element) []unsafe.Pointer {
	key := expandKey{logDomain: logDomain, n: n}
	twMu.Lock()
	defer twMu.Unlock()
	if handles, ok := expandTw[key]; ok {
		return handles
	}
	handles := make([]unsafe.Pointer, k)
	for s := range k {
		tw := twPrefixFn(logDomain-s, n)
		if len(tw) < n {
			freeHandles(handles[:s])

			return nil
		}
		buf := newBuffer(len(tw) * 32)
		if buf == nil {
			freeHandles(handles[:s])

			return nil
		}
		copy(buf.frSlice(len(tw)), tw)
		handles[s] = buf.handle
	}
	expandTw[key] = handles

	return handles
}

// EncodeBitRevAndHash executes WHIR RS encoding (and optional leaf hashing) on
// the Apple Silicon GPU via Metal, writing results into coeffsDst and levelDst.
func EncodeBitRevAndHash(
	table []fr.Element,
	coeffsDst []fr.Element,
	logDomain, foldK int,
	levelDst [][32]byte,
	saltBuf []byte,
	stdForm bool,
	subTwiddles [][]fr.Element,
	twPrefixFn func(logDom, n int) []fr.Element,
) bool {
	if logDomain < 0 || logDomain > 28 || len(coeffsDst) < (1<<logDomain) {
		return false
	}
	cw, rel, ok := EncodeBitRevAndHashZeroCopy(table, logDomain, foldK, levelDst, saltBuf, stdForm, subTwiddles, twPrefixFn)
	if !ok {
		return false
	}
	copy(coeffsDst, cw)
	rel()

	return true
}

// EncodeBitRevAndHashZeroCopy executes WHIR RS encoding (and optional leaf
// hashing) on the Apple Silicon GPU via Metal, returning a slice backed
// directly by unified GPU-shared memory along with a release function that
// wipes and returns the buffer to the Metal pool.
func EncodeBitRevAndHashZeroCopy(
	table []fr.Element,
	logDomain, foldK int,
	levelDst [][32]byte,
	saltBuf []byte,
	stdForm bool,
	subTwiddles [][]fr.Element,
	twPrefixFn func(logDom, n int) []fr.Element,
) ([]fr.Element, func(), bool) {
	cw, _, rel, ok := encodeBitRevZeroCopy(table, logDomain, foldK, levelDst, saltBuf, stdForm, false, subTwiddles, twPrefixFn)

	return cw, rel, ok
}

// EncodeBitRevAndBuildTreeZeroCopy executes WHIR RS encoding, Merkle leaf
// hashing, and full internal Merkle tree construction on the Apple Silicon GPU
// via Metal inside a single command buffer. It writes the complete 2*nbLeaves-1
// digest slab (matching merkle.go's buildMerkleLevelsFromSlab layout: leaves at
// [0:nbLeaves], each subsequent level concatenated up to the root at
// [2*nbLeaves-2]) into slabDst when non-nil, or allocates and returns a new
// slab when slabDst is nil. The returned codeword slice is backed directly by
// unified GPU-shared memory; calling the returned release function wipes and
// returns the buffer to the Metal pool.
func EncodeBitRevAndBuildTreeZeroCopy(
	table []fr.Element,
	logDomain, foldK int,
	slabDst [][32]byte,
	saltBuf []byte,
	stdForm bool,
	subTwiddles [][]fr.Element,
	twPrefixFn func(logDom, n int) []fr.Element,
) ([]fr.Element, [][32]byte, func(), bool) {
	return encodeBitRevZeroCopy(table, logDomain, foldK, slabDst, saltBuf, stdForm, true, subTwiddles, twPrefixFn)
}

func encodeBitRevZeroCopy(
	table []fr.Element,
	logDomain, foldK int,
	digestDst [][32]byte,
	saltBuf []byte,
	stdForm, buildTree bool,
	subTwiddles [][]fr.Element,
	twPrefixFn func(logDom, n int) []fr.Element,
) ([]fr.Element, [][32]byte, func(), bool) {
	n := len(table)
	if logDomain < 16 || logDomain > 28 {
		return nil, nil, nil, false
	}
	size := 1 << logDomain
	if n < 512 || size <= n || n&(n-1) != 0 || !Available() {
		return nil, nil, nil, false
	}

	var wantDigests int
	if buildTree || len(digestDst) > 0 {
		if foldK < 0 || foldK > logDomain {
			return nil, nil, nil, false
		}
		nbLeaves := size >> foldK
		if buildTree {
			wantDigests = 2*nbLeaves - 1
			if digestDst != nil && len(digestDst) != wantDigests {
				return nil, nil, nil, false
			}
		} else {
			wantDigests = nbLeaves
			if len(digestDst) != wantDigests {
				return nil, nil, nil, false
			}
		}
		if len(saltBuf) > 0 && len(saltBuf) != nbLeaves*32 {
			return nil, nil, nil, false
		}
	}

	numBlocks := size / n
	k := bits.TrailingZeros(uint(numBlocks))
	logN := bits.TrailingZeros(uint(n))

	ts := getSubTwiddles(n, subTwiddles)
	if ts == nil {
		return nil, nil, nil, false
	}
	expandHandles := getExpandTwiddles(logDomain, n, k, twPrefixFn)
	if expandHandles == nil {
		return nil, nil, nil, false
	}

	ws := getWS()
	defer func() {
		if ws.scratch != nil {
			if elems := min(n, ws.scratch.bytes/32); elems > 0 {
				wipeFrSlice(ws.scratch.frSlice(elems))
			}
		}
		if len(saltBuf) > 0 && ws.salt != nil {
			if sb := min(len(saltBuf), ws.salt.bytes); sb > 0 {
				wipeBytes(ws.salt.byteSlice(sb))
			}
		}
		putWS(ws)
	}()

	digestBytes := wantDigests * 32
	saltBytes := 0
	if wantDigests > 0 {
		saltBytes = len(saltBuf)
	}
	if !ws.ensure(n, saltBytes, digestBytes) {
		return nil, nil, nil, false
	}
	coeffsBuf := getCoeffsBuf(size)
	if coeffsBuf == nil {
		return nil, nil, nil, false
	}

	copy(ws.scratch.frSlice(n), table)

	var saltHandle, digestHandle unsafe.Pointer
	var doHash, doTree C.uint32_t
	if wantDigests > 0 {
		doHash = 1
		if buildTree {
			doTree = 1
		}
		digestHandle = ws.digest.handle
		if len(saltBuf) > 0 {
			copy(ws.salt.byteSlice(len(saltBuf)), saltBuf)
			saltHandle = ws.salt.handle
		}
	}

	var stdFlag C.uint32_t
	if stdForm {
		stdFlag = 1
	}
	var expPtr *unsafe.Pointer
	if len(expandHandles) > 0 {
		expPtr = &expandHandles[0]
	}
	var subPtr *unsafe.Pointer
	if len(ts.subHandles) > 0 {
		subPtr = &ts.subHandles[0]
	}

	suspended := par.Suspend()
	ok := C.whir_metal_encode_and_hash(
		coeffsBuf.handle,
		ws.scratch.handle,
		C.uint32_t(n),
		C.uint32_t(logN),
		C.uint32_t(size),
		C.uint32_t(logDomain),
		stdFlag,
		expPtr,
		C.uint32_t(len(expandHandles)),
		subPtr,
		C.uint32_t(len(ts.subHandles)),
		ts.tg512.handle,
		saltHandle,
		digestHandle,
		C.uint32_t(foldK),
		doHash,
		doTree,
	)
	par.Resume(suspended)
	if ok == 0 {
		putCoeffsBuf(size, coeffsBuf)

		return nil, nil, nil, false
	}

	if wantDigests > 0 {
		if digestDst == nil {
			digestDst = make([][32]byte, wantDigests)
		}
		copy(digestDst, ws.digest.digestSlice(wantDigests))
	}

	var released atomic.Bool
	release := func() {
		if released.CompareAndSwap(false, true) {
			putCoeffsBuf(size, coeffsBuf)
		}
	}

	return coeffsBuf.frSlice(size), digestDst, release, true
}
