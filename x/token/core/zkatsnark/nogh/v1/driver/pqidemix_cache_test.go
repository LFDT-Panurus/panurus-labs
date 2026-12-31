/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatchCacheFIFOAndConcurrency(t *testing.T) {
	// Zero/nil cache must be safe no-ops.
	assert.Nil(t, newMatchCache(0))
	var nilCache *matchCache
	assert.False(t, nilCache.has([32]byte{1}))
	nilCache.add([32]byte{1})

	c := newMatchCache(2)
	require.NotNil(t, c)
	k1 := [32]byte{1}
	k2 := [32]byte{2}
	k3 := [32]byte{3}

	assert.False(t, c.has(k1))
	c.add(k1)
	c.add(k2)
	// Duplicate add must not advance the eviction hand.
	c.add(k1)
	assert.True(t, c.has(k1))
	assert.True(t, c.has(k2))

	// Inserting k3 evicts the oldest entry (k1).
	c.add(k3)
	assert.False(t, c.has(k1))
	assert.True(t, c.has(k2))
	assert.True(t, c.has(k3))

	// Concurrent has/add under -race.
	c2 := newMatchCache(16)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 64 {
				k := [32]byte{byte(g & 0xff), byte(i & 0xff)}
				c2.add(k)
				_ = c2.has(k)
			}
		})
	}
	wg.Wait()
}
