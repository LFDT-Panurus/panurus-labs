/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package fastsha256 provides zero-allocation single- and two-part SHA-256
// hashing. On amd64 CPUs with SHA-NI, it uses pure legacy SSE SHA-NI assembly
// with an entry VZEROUPPER to avoid AVX-to-SSE state-transition stalls in Go's
// stdlib blockSHANI after AVX-512 execution.
package fastsha256

import (
	"crypto/sha256"
	"hash"
	"sync"
)

var stdHashPool = sync.Pool{
	New: func() any {
		return sha256.New()
	},
}

func sum256TwoStd(p1, p2 []byte) [sha256.Size]byte {
	h := stdHashPool.Get().(hash.Hash)
	h.Reset()
	_, _ = h.Write(p1)
	_, _ = h.Write(p2)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	stdHashPool.Put(h)

	return out
}
