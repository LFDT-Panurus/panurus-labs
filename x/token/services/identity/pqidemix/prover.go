/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"context"
	"runtime"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// errClosed is returned by the operations of a closed key manager.
var errClosed = errors.New("key manager closed")

// ProverLimiter bounds the number of presentations generated at the same
// time by all the key managers that share it. Each presentation allocates
// temporary proving buffers (the public matrices are shared by the process),
// so the limiter bounds concurrent CPU and memory usage. It is safe for
// concurrent use.
type ProverLimiter struct {
	slots chan struct{}
}

// NewProverLimiter returns a limiter that lets n presentations run at the same
// time. n <= 0 means DefaultProverLimit.
func NewProverLimiter(n int) *ProverLimiter {
	if n <= 0 {
		n = DefaultProverLimit()
	}

	return &ProverLimiter{slots: make(chan struct{}, n)}
}

// DefaultProverLimit returns GOMAXPROCS. Pure-Go pqidemix provers share
// read-only public parameters and statement caches with no global locks,
// so scaling to GOMAXPROCS utilizes all available cores.
func DefaultProverLimit() int {
	return max(runtime.GOMAXPROCS(0), 1)
}

// acquire waits for a slot. It fails if ctx is done or done is closed first.
func (l *ProverLimiter) acquire(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		return errClosed
	default:
	}
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return errors.Wrap(ctx.Err(), "waiting to generate the presentation")
	case <-done:
		return errClosed
	}
}

func (l *ProverLimiter) release() { <-l.slots }
