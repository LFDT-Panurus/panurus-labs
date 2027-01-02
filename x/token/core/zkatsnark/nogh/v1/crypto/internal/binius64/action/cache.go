// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

// ArityKey uniquely identifies a compiled Binius64+1 ActionCircuit + ZKVerifier + ZKProver bundle.
type ArityKey struct {
	SnarkIn      int
	Out          int
	MaxBits      int
	LogInvRate   int
	SecurityBits int
}

const defaultCacheCap = 64

type cacheEntry struct {
	key    ArityKey
	bundle *Bundle
	pinned bool
}

// ArityCache is a thread-safe bounded cache of compiled ActionCircuit bundles.
// Hot arities ((1,1), (1,2), (2,1), (2,2), (4,4)) are pinned; additional arities are evicted FIFO
// when the cache reaches MaxEntries.
type ArityCache struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[ArityKey]*cacheEntry
	order      []ArityKey // non-pinned insertion order for FIFO eviction
	inflight   map[ArityKey]*inflightCall
}

type inflightCall struct {
	done   chan struct{}
	bundle *Bundle
	err    error
}

// NewArityCache creates an ArityCache with capacity maxEntries (defaults to 64 if <= 0).
func NewArityCache(maxEntries int) *ArityCache {
	if maxEntries <= 0 {
		maxEntries = defaultCacheCap
	}

	return &ArityCache{
		maxEntries: maxEntries,
		entries:    make(map[ArityKey]*cacheEntry, 16),
		inflight:   make(map[ArityKey]*inflightCall),
	}
}

func isPinnedKey(k ArityKey) bool {
	if k.LogInvRate != DefaultLogInvRate || k.SecurityBits != DefaultSecurityBits || k.MaxBits != 64 {
		return false
	}

	return (k.SnarkIn == 1 && k.Out == 1) ||
		(k.SnarkIn == 1 && k.Out == 2) ||
		(k.SnarkIn == 2 && k.Out == 1) ||
		(k.SnarkIn == 2 && k.Out == 2) ||
		(k.SnarkIn == 4 && k.Out == 4)
}

// GetOrBuild returns the cached Bundle for key, building it at most once concurrently if absent.
func (c *ArityCache) GetOrBuild(key ArityKey) (*Bundle, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		c.mu.Unlock()

		return e.bundle, nil
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		<-call.done

		return call.bundle, call.err
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	var (
		bundle *Bundle
		err    error
		done   bool
	)
	defer func() {
		if !done {
			c.mu.Lock()
			call.err = errors.New("binius64/action: bundle build panicked")
			close(call.done)
			delete(c.inflight, key)
			c.mu.Unlock()
		}
	}()

	bundle, err = NewBundle(key.SnarkIn, key.Out, key.MaxBits, key.LogInvRate, key.SecurityBits)

	c.mu.Lock()
	call.bundle = bundle
	call.err = err
	close(call.done)
	delete(c.inflight, key)
	done = true

	if err == nil {
		pinned := isPinnedKey(key)
		if len(c.entries) >= c.maxEntries {
			if len(c.order) > 0 {
				evict := c.order[0]
				c.order = c.order[1:]
				delete(c.entries, evict)
			} else {
				// Hard cap: do not exceed maxEntries even if all existing entries are pinned.
				c.mu.Unlock()

				return bundle, nil
			}
		}
		c.entries[key] = &cacheEntry{key: key, bundle: bundle, pinned: pinned}
		if !pinned {
			c.order = append(c.order, key)
		}
	}
	c.mu.Unlock()

	return bundle, err
}

// Has reports whether key is currently present in the cache.
func (c *ArityCache) Has(key ArityKey) bool {
	c.mu.Lock()
	_, ok := c.entries[key]
	c.mu.Unlock()

	return ok
}

// Len returns the number of cached bundles.
func (c *ArityCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.entries)
}
