/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package rnd is the single source of the prover's randomness: random rows,
// pad, blinding values, mask polynomial and leaf salts. It reads from
// crypto/rand. Tests may replace Reader to make proofs reproducible.
package rnd

import (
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

// Fill sets every element of v to a fresh random value, each as Element
// does. The bytes are read in one call and in order; only the reduction
// modulo the field size is done in parallel.
func Fill(v []fr.Element) error {
	if len(v) == 0 {
		return nil
	}
	buf, bucket := getRndBuf(48 * len(v))
	defer putRndBuf(buf, bucket)
	if _, err := io.ReadFull(Reader, buf); err != nil {
		return err
	}
	if len(v) < 2*(1<<10) || par.Workers() <= 1 {
		for i := range v {
			v[i] = reduce48(buf[48*i : 48*i+48])
		}

		return nil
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
	_, err := io.ReadFull(Reader, b)

	return err
}
