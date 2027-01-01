/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package rnd is the single source of the prover's randomness: random rows,
// pad, blinding values, mask polynomial and leaf salts. It reads from
// crypto/rand. Tests may replace Reader to make proofs reproducible.
package rnd

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/bits"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

const maxRndPoolLog = 24 // up to 16 MB

var rndBufPools [maxRndPoolLog + 1]sync.Pool

func getRndBuf(n int) ([]byte, int) {
	if n >= 1024 && n <= 1<<maxRndPoolLog {
		b := bits.Len(uint(n - 1))
		if v := rndBufPools[b].Get(); v != nil {
			s := *v.(*[]byte)

			return s[:n], b
		}
		s := make([]byte, 1<<b)

		return s[:n], b
	}

	return make([]byte, n), -1
}

func putRndBuf(buf []byte, bucket int) {
	clear(buf)
	if bucket >= 0 {
		s := buf[:cap(buf)]
		rndBufPools[bucket].Put(&s)
	}
}

// Reader is where all prover randomness comes from.
var Reader io.Reader = rand.Reader

// Precomputed constants for allocation-free reduction of 48-byte big-endian
// unsigned integers modulo the bn254 scalar field modulus r.
var (
	// rMont = M(R) where R = 2^256 mod r. Multiplying a canonical standard-form
	// element x (< r) by rMont yields M(x).
	rMont = func() fr.Element {
		var b [fr.Bytes + 1]byte
		b[0] = 1
		var e fr.Element
		e.SetBytes(b[:])

		return e
	}()

	// two256MontR = M(2^256 * R). Multiplying a standard-form 128-bit integer hi
	// by two256MontR yields M(hi * 2^256).
	two256MontR = func() fr.Element {
		var e fr.Element
		e.Square(&rMont)

		return e
	}()

	// top4To252[k] = M(k * 2^252) for k in 0..15.
	top4To252 = func() [16]fr.Element {
		var tbl [16]fr.Element
		var b [fr.Bytes]byte
		for k := 1; k < len(tbl); k++ {
			b[0] = byte(k << 4)
			tbl[k].SetBytes(b[:])
		}

		return tbl
	}()
)

// reduce48 reduces a 48-byte big-endian unsigned integer modulo r without
// allocating a math/big.Int. Produces the exact same result as SetBytes(b[:48]).
func reduce48(b []byte) fr.Element {
	var hi, lo fr.Element
	hi[1] = binary.BigEndian.Uint64(b[0:8])
	hi[0] = binary.BigEndian.Uint64(b[8:16])
	hi.Mul(&hi, &two256MontR)

	top := b[16] >> 4
	lo[3] = binary.BigEndian.Uint64(b[16:24]) & 0x0fffffffffffffff
	lo[2] = binary.BigEndian.Uint64(b[24:32])
	lo[1] = binary.BigEndian.Uint64(b[32:40])
	lo[0] = binary.BigEndian.Uint64(b[40:48])
	lo.Mul(&lo, &rMont)
	if top != 0 {
		lo.Add(&lo, &top4To252[top])
	}
	lo.Add(&lo, &hi)

	return lo
}

// Element returns a field element that is uniform up to 2^-130: 48 random
// bytes reduced modulo the 254-bit field size.
func Element() (fr.Element, error) {
	var buf [48]byte
	if _, err := io.ReadFull(Reader, buf[:]); err != nil {
		clear(buf[:])

		return fr.Element{}, err
	}
	res := reduce48(buf[:])
	clear(buf[:])

	return res, nil
}

// BN254 scalar field modulus r in little-endian 64-bit limbs.
const (
	frMod0 = 0x43e1f593f0000001
	frMod1 = 0x2833e84879b97091
	frMod2 = 0xb85045b68181585d
	frMod3 = 0x30644e72e131a029
)

func lessThanModulus(w0, w1, w2, w3 uint64) bool {
	if w3 != frMod3 {
		return w3 < frMod3
	}
	if w2 != frMod2 {
		return w2 < frMod2
	}
	if w1 != frMod1 {
		return w1 < frMod1
	}

	return w0 < frMod0
}

var (
	aesChunkPool = sync.Pool{
		New: func() any { return new([16384]byte) },
	}
	// zeroBuf is a read-only zeroed buffer passed as src to cipher.Stream.XORKeyStream
	// so keystream generation never needs a separate clear(dst) pass beforehand.
	zeroBuf [16384]byte
)

// ParallelAESStream generates exact uniform random bn254 scalar field elements
// across disjoint worker ranges using a fresh per-call AES-256-CTR CSPRNG
// seeded from crypto/rand.Reader.
type ParallelAESStream struct {
	blk cipher.Block
}

// AESWorker generates exact uniform random field elements for a single
// disjoint worker range of a ParallelAESStream. Call Close when finished to
// wipe and return the chunk buffer.
type AESWorker struct {
	bufPtr *[16384]byte
	stream cipher.Stream
	pos    int
}

// NewParallelAESStream returns a per-call AES-256-CTR stream when Reader is
// crypto/rand.Reader, or (nil, nil) when a custom deterministic test Reader is
// installed (callers should fall back to Fill in that case).
func NewParallelAESStream() (*ParallelAESStream, error) {
	if Reader != rand.Reader {
		return nil, nil
	}
	var key [32]byte
	defer clear(key[:])
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}

	return &ParallelAESStream{blk: blk}, nil
}

// Worker returns an AESWorker whose 2^64-block counter space is disjoint for
// distinct start values.
func (p *ParallelAESStream) Worker(start uint64) *AESWorker {
	bufPtr := aesChunkPool.Get().(*[16384]byte)
	var iv [aes.BlockSize]byte
	binary.BigEndian.PutUint64(iv[0:8], start)

	return &AESWorker{
		bufPtr: bufPtr,
		stream: cipher.NewCTR(p.blk, iv[:]),
		pos:    len(bufPtr),
	}
}

// Next returns the next exact uniform random field element via 254-bit
// rejection sampling.
func (w *AESWorker) Next() fr.Element {
	buf := w.bufPtr[:]
	for {
		if w.pos+32 > len(buf) {
			w.stream.XORKeyStream(buf, zeroBuf[:])
			w.pos = 0
		}
		w0 := binary.LittleEndian.Uint64(buf[w.pos : w.pos+8])
		w1 := binary.LittleEndian.Uint64(buf[w.pos+8 : w.pos+16])
		w2 := binary.LittleEndian.Uint64(buf[w.pos+16 : w.pos+24])
		w3 := binary.LittleEndian.Uint64(buf[w.pos+24:w.pos+32]) & 0x3fffffffffffffff
		w.pos += 32
		if lessThanModulus(w0, w1, w2, w3) {
			return fr.Element{w0, w1, w2, w3}
		}
	}
}

// Close wipes and returns the worker's chunk buffer to the pool.
func (w *AESWorker) Close() {
	if w == nil || w.bufPtr == nil {
		return
	}
	clear(w.bufPtr[:])
	aesChunkPool.Put(w.bufPtr)
	w.bufPtr = nil
}

// fillAESCTR fills v with exact uniform random field elements using a fresh
// per-call AES-256-CTR stream seeded with 256 bits from crypto/rand.Reader
// and 254-bit rejection sampling (75.6% accept rate, zero field muls).
// Because Montgomery scaling x -> x*R mod r is a bijection on [0, r), an exact
// uniform 4-limb integer in [0, r) is already exact uniform in Montgomery form.
func fillAESCTR(v []fr.Element) error {
	var key [32]byte
	defer clear(key[:])
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	fillRange := func(start, end int) {
		bufPtr := aesChunkPool.Get().(*[16384]byte)
		defer func() {
			clear(bufPtr[:])
			aesChunkPool.Put(bufPtr)
		}()
		var iv [aes.BlockSize]byte
		// Give each worker range a disjoint 2^32-block counter space.
		binary.BigEndian.PutUint64(iv[0:8], uint64(start)) //nolint:gosec // start >= 0
		stream := cipher.NewCTR(blk, iv[:])
		buf := bufPtr[:]
		pos := len(buf)
		for i := start; i < end; {
			if pos+32 > len(buf) {
				stream.XORKeyStream(buf, zeroBuf[:])
				pos = 0
			}
			w0 := binary.LittleEndian.Uint64(buf[pos : pos+8])
			w1 := binary.LittleEndian.Uint64(buf[pos+8 : pos+16])
			w2 := binary.LittleEndian.Uint64(buf[pos+16 : pos+24])
			w3 := binary.LittleEndian.Uint64(buf[pos+24:pos+32]) & 0x3fffffffffffffff
			pos += 32
			if lessThanModulus(w0, w1, w2, w3) {
				v[i] = fr.Element{w0, w1, w2, w3}
				i++
			}
		}
	}
	workers := par.Workers()
	if len(v) < 2*1024 || workers <= 1 {
		fillRange(0, len(v))

		return nil
	}
	minChunk := max(1024, len(v)/(2*workers))
	par.Range(len(v), minChunk, fillRange)

	return nil
}

// Fill sets every element of v to a fresh random value, each as Element
// does. When Reader is crypto/rand.Reader, a fresh per-call AES-256-CTR CSPRNG
// seeded from crypto/rand expands the random bytes in L1D-resident chunks
// (in parallel when workers are available). Custom test Readers are read
// sequentially in exact order.
func Fill(v []fr.Element) error {
	if len(v) == 0 {
		return nil
	}
	if Reader == rand.Reader && len(v) >= 64 {
		return fillAESCTR(v)
	}
	if len(v) < 2*(1<<10) || par.Workers() <= 1 {
		const chunk = 1024
		var buf [48 * chunk]byte
		defer clear(buf[:])
		for off := 0; off < len(v); off += chunk {
			n := min(chunk, len(v)-off)
			raw := buf[:48*n]
			if _, err := io.ReadFull(Reader, raw); err != nil {
				return err
			}
			for i := range n {
				v[off+i] = reduce48(raw[48*i : 48*i+48])
			}
		}

		return nil
	}
	buf, bucket := getRndBuf(48 * len(v))
	defer putRndBuf(buf, bucket)
	if _, err := io.ReadFull(Reader, buf); err != nil {
		return err
	}
	par.Range(len(v), 1<<10, func(start, end int) {
		for i := start; i < end; i++ {
			v[i] = reduce48(buf[48*i : 48*i+48])
		}
	})

	return nil
}

// Bytes fills b with random bytes.
func Bytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if Reader == rand.Reader && len(b) >= 256 {
		var key [32]byte
		defer clear(key[:])
		if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
			return err
		}
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return err
		}
		const blockBytes = 4096 // multiple of aes.BlockSize (16)
		fillChunk := func(start, end int) {
			var iv [aes.BlockSize]byte
			binary.BigEndian.PutUint64(iv[8:], uint64(start)/aes.BlockSize) //nolint:gosec // start >= 0
			stream := cipher.NewCTR(blk, iv[:])
			sub := b[start:end]
			for off := 0; off < len(sub); off += len(zeroBuf) {
				n := min(len(zeroBuf), len(sub)-off)
				stream.XORKeyStream(sub[off:off+n], zeroBuf[:n])
			}
		}
		workers := par.Workers()
		if len(b) < 2*blockBytes || workers <= 1 {
			fillChunk(0, len(b))

			return nil
		}
		nBlocks := (len(b) + blockBytes - 1) / blockBytes
		minBlocks := max(1, nBlocks/(2*workers))
		par.Range(nBlocks, minBlocks, func(bStart, bEnd int) {
			s := bStart * blockBytes
			e := min(bEnd*blockBytes, len(b))
			fillChunk(s, e)
		})

		return nil
	}
	_, err := io.ReadFull(Reader, b)

	return err
}
