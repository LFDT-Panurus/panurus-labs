/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

var (
	defaultMaskPoolCapacity atomic.Int64

	// activeMaskPools tracks the number of proving keys with an enabled mask
	// pool so popMask is a single atomic load when the feature is unused.
	activeMaskPools atomic.Int64

	maskPoolMu sync.RWMutex
)

// SetDefaultMaskPoolCapacity sets the package-wide default mask pool capacity
// used by SetupWithOptions when SetupOptions.MaskPoolCapacity is 0.
// A capacity <= 0 disables the default mask pool (the initial default is 0).
func SetDefaultMaskPoolCapacity(capacity int) {
	if capacity < 0 {
		capacity = 0
	}
	defaultMaskPoolCapacity.Store(int64(capacity))
}

// DefaultMaskPoolCapacity returns the package-wide default mask pool capacity
// used by SetupWithOptions when SetupOptions.MaskPoolCapacity is 0.
func DefaultMaskPoolCapacity() int {
	return int(defaultMaskPoolCapacity.Load())
}

// SetParallelVerify toggles optional multi-core Round-0 WHIR query verification.
// Disabled by default.
func SetParallelVerify(enabled bool) {
	whir.SetParallelVerify(enabled)
}

// SetBatchVerifySHA256 toggles 2-way hardware SHA-256 batching during WHIR
// Merkle verification. Enabled by default when hardware SHA-256 is available.
func SetBatchVerifySHA256(enabled bool) {
	whir.SetBatchVerifySHA256(enabled)
}

// SetGPUMinDomainSize sets the minimum WHIR RS domain size for GPU offload.
// Setting minSize <= 0 disables GPU offload at runtime.
func SetGPUMinDomainSize(minSize int) {
	whir.SetGPUMinDomainSize(minSize)
}

// SetOctopusProofs toggles Octopus batched Merkle multi-proofs
// (versionV9/v11/v12/v13 compact wire format). Enabled by default.
func SetOctopusProofs(enabled bool) {
	whir.SetOctopusProofs(enabled)
}

// OctopusProofs reports whether Octopus batched Merkle multi-proofs are enabled.
func OctopusProofs() bool {
	return whir.OctopusProofs()
}

// SetBatchedStatement toggles single-absorb batched WHIR statement binding
// (versionV12/v13 wire format). Enabled by default.
func SetBatchedStatement(enabled bool) {
	whir.SetBatchedStatement(enabled)
}

// BatchedStatement reports whether batched WHIR statement binding is enabled.
func BatchedStatement() bool {
	return whir.BatchedStatement()
}

// SetLocalVKProofs toggles versionV13 proofs that omit Round-0 tree 0
// (verifying key) leaves and Octopus co-paths on the wire for pinned arities.
// Disabled by default.
func SetLocalVKProofs(enabled bool) {
	whir.SetLocalVKProofs(enabled)
}

// LocalVKProofs reports whether versionV13 local-VK proof omission is enabled.
func LocalVKProofs() bool {
	return whir.LocalVKProofs()
}

// EnterVerifySlot registers an active CPU-bound verifier in the shared par
// worker budget. Pair with LeaveVerifySlot.
func EnterVerifySlot() {
	par.Enter()
}

// LeaveVerifySlot balances a prior EnterVerifySlot call.
func LeaveVerifySlot() {
	par.Leave()
}

// TryClaimVerifyWorker attempts to claim 1 extra worker slot from the shared
// par budget for intra-request Sig || ZK overlap, with a monotonic cutoff
// (active <= max(1, GOMAXPROCS/4)):
//   - Guarantees strictly monotonic throughput across W (since L_seq / L_par <= 2,
//     throughput at W=limit/4 with 2 cores/worker stays below W=limit/2 sequential,
//     eliminating the W=16->24 throughput dip).
//   - Leaves >=50% of vCPUs free for Go GC mark workers during Sig || ZK overlap,
//     eliminating bimodal sequential fallbacks and keeping W=1..8 CV low.
//   - Prevents transient active-count dips at W >= limit/2 from leaking into
//     bimodal 3.2 ms / 5.7 ms latency splits.
//
// Pair a true return with ReleaseVerifyWorker.
func TryClaimVerifyWorker() bool {
	limit := runtime.GOMAXPROCS(0)
	if limit < 2 {
		return false
	}
	maxOverlapActive := max(1, limit/4)
	if par.ActiveProvers() > maxOverlapActive {
		return false
	}

	return par.Claim(1) == 1
}

// ReleaseVerifyWorker returns 1 worker slot previously obtained from
// TryClaimVerifyWorker.
func ReleaseVerifyWorker() {
	par.Release(1)
}

var defaultMaxFinalVars atomic.Int32

// SetDefaultMaxFinalVars configures the default WHIR MaxFinalVars used when
// SetupOptions.MaxFinalVars == 0. Valid values are 0..whir.MaxFinalVars (0
// selects the legacy folding-1 = 3 stopping threshold).
func SetDefaultMaxFinalVars(n int) error {
	if n < 0 || n > whir.MaxFinalVars {
		return errors.Wrapf(ErrInvalidMaxFinalVars, "got %d, want [0, %d]", n, whir.MaxFinalVars)
	}
	defaultMaxFinalVars.Store(int32(n))

	return nil
}

// DefaultMaxFinalVars returns the current default WHIR MaxFinalVars.
func DefaultMaxFinalVars() int {
	return int(defaultMaxFinalVars.Load())
}

// EnableMaskPool starts or resizes a bounded background pool of freshly
// sampled and committed WHIR opening masks for pk. Each pooled mask is strictly
// single-use and popped atomically by Prove. Calling EnableMaskPool with
// capacity <= 0 disables the pool and wipes any remaining pooled masks.
//
// Callers that enable a mask pool should call DisableMaskPool when pk is no
// longer needed so the background refill goroutine exits and all pooled mask
// material is wiped.
func (pk *ProvingKey) EnableMaskPool(capacity int) {
	if pk == nil || pk.Vk == nil {
		return
	}
	if capacity <= 0 {
		pk.DisableMaskPool()

		return
	}
	params, err := pk.Vk.params()
	if err != nil {
		return
	}

	maskPoolMu.Lock()
	prev := pk.maskPool
	if prev != nil && prev.capacity == capacity && prev.vkDigest == pk.Vk.Digest {
		maskPoolMu.Unlock()

		return
	}
	next := newMaskPool(params, pk.Vk.Digest, capacity)
	next.cleanup = runtime.AddCleanup(pk, stopMaskPoolCleanup, next)
	pk.maskPool = next
	activeMaskPools.Add(1)
	next.start()
	maskPoolMu.Unlock()

	if prev != nil {
		prev.cleanup.Stop()
		prev.stop()
	}
}

func stopMaskPoolCleanup(p *maskPool) {
	if p != nil {
		p.stop()
	}
}

// DisableMaskPool stops pk's background mask refill goroutine, waits for it to
// exit cleanly, and drains and wipes all remaining pooled masks. It is safe to
// call multiple times or on a proving key whose mask pool was never enabled.
func (pk *ProvingKey) DisableMaskPool() {
	if pk == nil {
		return
	}
	maskPoolMu.Lock()
	prev := pk.maskPool
	if prev != nil {
		pk.maskPool = nil
	}
	maskPoolMu.Unlock()

	if prev != nil {
		prev.cleanup.Stop()
		prev.stop()
	}
}

// popMask atomically removes and returns one precomputed (MaskSeed, *Committed)
// pair from pk's mask pool, or returns (nil, nil, false) if the pool is
// disabled or currently empty.
func (pk *ProvingKey) popMask() (*whir.MaskSeed, *whir.Committed, bool) {
	if pk == nil || pk.Vk == nil || activeMaskPools.Load() == 0 {
		return nil, nil, false
	}
	maskPoolMu.RLock()
	p := pk.maskPool
	maskPoolMu.RUnlock()
	if p == nil || p.vkDigest != pk.Vk.Digest {
		return nil, nil, false
	}

	return p.pop()
}

// maskPoolLen returns the number of currently buffered masks in pk's pool.
//
//lint:ignore U1000 used by tests
func (pk *ProvingKey) maskPoolLen() int {
	if pk == nil || activeMaskPools.Load() == 0 {
		return 0
	}
	maskPoolMu.RLock()
	p := pk.maskPool
	maskPoolMu.RUnlock()
	if p == nil {
		return 0
	}

	return p.len()
}

type pooledMask struct {
	seed *whir.MaskSeed
	c    *whir.Committed
}

func (m *pooledMask) release(params whir.Params) {
	if m.c != nil {
		m.c.ReleaseWithTables()
		m.c = nil
	}
	if m.seed != nil {
		m.seed.Release(params)
		m.seed = nil
	}
}

const (
	maskPoolClaimBackoff = 5 * time.Millisecond
	maskPoolErrorBackoff = 20 * time.Millisecond
)

type maskPool struct {
	params   whir.Params
	vkDigest [32]byte
	capacity int
	cleanup  runtime.Cleanup

	mu      sync.Mutex
	items   []pooledMask
	stopped bool

	notify chan struct{}
	stopCh chan struct{}
	doneCh chan struct{}
}

func newMaskPool(params whir.Params, vkDigest [32]byte, capacity int) *maskPool {
	return &maskPool{
		params:   params,
		vkDigest: vkDigest,
		capacity: capacity,
		items:    make([]pooledMask, 0, capacity),
		notify:   make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

func (p *maskPool) start() {
	go p.refillLoop()
}

func (p *maskPool) pop() (*whir.MaskSeed, *whir.Committed, bool) {
	p.mu.Lock()
	if p.stopped || len(p.items) == 0 {
		p.mu.Unlock()

		return nil, nil, false
	}
	last := len(p.items) - 1
	entry := p.items[last]
	p.items[last] = pooledMask{}
	p.items = p.items[:last]
	p.mu.Unlock()

	select {
	case p.notify <- struct{}{}:
	default:
	}

	return entry.seed, entry.c, true
}

//lint:ignore U1000 used by tests
func (p *maskPool) len() int {
	p.mu.Lock()
	n := len(p.items)
	p.mu.Unlock()

	return n
}

func (p *maskPool) needMore() (need, stopped bool) {
	p.mu.Lock()
	stopped = p.stopped
	need = !stopped && len(p.items) < p.capacity
	p.mu.Unlock()

	return need, stopped
}

func (p *maskPool) isStopped() bool {
	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()

	return stopped
}

func (p *maskPool) stop() {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		<-p.doneCh

		return
	}
	p.stopped = true
	activeMaskPools.Add(-1)
	close(p.stopCh)
	p.mu.Unlock()

	<-p.doneCh

	p.mu.Lock()
	for i := range p.items {
		p.items[i].release(p.params)
		p.items[i] = pooledMask{}
	}
	p.items = nil
	p.mu.Unlock()
}

func (p *maskPool) waitOrStop(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-p.stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (p *maskPool) refillLoop() {
	defer close(p.doneCh)

	for {
		need, stopped := p.needMore()
		if stopped {
			return
		}
		if !need {
			select {
			case <-p.stopCh:
				return
			case <-p.notify:
				continue
			}
		}

		if par.Claim(1) == 0 {
			if !p.waitOrStop(maskPoolClaimBackoff) {
				return
			}

			continue
		}

		entry, ok := p.produceOne()
		par.Release(1)
		if !ok {
			if p.isStopped() {
				return
			}
			if !p.waitOrStop(maskPoolErrorBackoff) {
				return
			}

			continue
		}

		p.mu.Lock()
		if p.stopped || len(p.items) >= p.capacity {
			p.mu.Unlock()
			entry.release(p.params)
			if p.isStopped() {
				return
			}

			continue
		}
		p.items = append(p.items, entry)
		p.mu.Unlock()
	}
}

func (p *maskPool) produceOne() (pooledMask, bool) {
	if p.isStopped() {
		return pooledMask{}, false
	}
	seed, err := whir.SampleMask(p.params)
	if err != nil {
		return pooledMask{}, false
	}
	if p.isStopped() {
		seed.Release(p.params)

		return pooledMask{}, false
	}
	mc, err := seed.Commit(p.params)
	if err != nil {
		seed.Release(p.params)

		return pooledMask{}, false
	}

	return pooledMask{seed: seed, c: mc}, true
}
