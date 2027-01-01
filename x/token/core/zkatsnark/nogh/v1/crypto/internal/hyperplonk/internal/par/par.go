/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package par runs loops over index ranges on all CPUs.
package par

import (
	"runtime"
	"sync"
	"sync/atomic"
)

type rangeJob struct {
	f        func(start, end int)
	n        int
	taskSize int
	next     atomic.Int64
	rem      atomic.Int64
	waiting  atomic.Bool
	doneCh   chan struct{}
	panicMu  sync.Mutex
	panicVal any
	hasPanic atomic.Bool
}

func (j *rangeJob) recordPanic(v any) {
	j.panicMu.Lock()
	if !j.hasPanic.Load() {
		j.panicVal = v
		j.hasPanic.Store(true)
	}
	j.panicMu.Unlock()
}

func (j *rangeJob) finishRef() {
	if j.rem.Add(-1) == 0 && j.waiting.Load() {
		select {
		case j.doneCh <- struct{}{}:
		default:
		}
	}
}

func (j *rangeJob) wait() {
	// Brief PAUSE spin without runtime.Gosched(): long enough (~12 us on
	// Sapphire Rapids) to absorb fast barrier completions without keeping all
	// 32 SMT threads hot during serial phases (which throttles Xeon Turbo and
	// causes SMT contention on the serial critical path).
	spinLimit := 32
	if p := activeProvers.Load(); p == 1 || p == 2 {
		spinLimit = 256
	}
	for range spinLimit {
		if j.rem.Load() == 0 {
			return
		}
		cpuPause()
	}
	j.waiting.Store(true)
	for j.rem.Load() > 0 {
		<-j.doneCh
	}
	j.waiting.Store(false)
	// Drain any stale wakeup token so the pooled job starts clean.
	select {
	case <-j.doneCh:
	default:
	}
}

type poolWorker struct {
	job    atomic.Pointer[rangeJob]
	wakeCh chan struct{}
	parked atomic.Bool
	_      [64]byte // prevent false sharing between worker slots
}

var (
	activeWorkers atomic.Int64
	activeProvers atomic.Int64
	activeMasks   atomic.Int64
	poolOnce      sync.Once
	poolWorkers   []poolWorker
	jobPool       = sync.Pool{
		New: func() any {
			return &rangeJob{doneCh: make(chan struct{}, 1)}
		},
	}
)

func runJob(job *rangeJob) {
	defer func() {
		if r := recover(); r != nil {
			job.recordPanic(r)
		}
	}()
	n := job.n
	ts := job.taskSize
	f := job.f
	for {
		if job.hasPanic.Load() {
			return
		}
		s := int(job.next.Add(int64(ts))) - ts
		if s >= n {
			return
		}
		e := min(s+ts, n)
		f(s, e)
	}
}

func initPool() {
	n := max(1, runtime.GOMAXPROCS(0))
	poolWorkers = make([]poolWorker, n)
	for i := range poolWorkers {
		w := &poolWorkers[i]
		w.wakeCh = make(chan struct{}, 1)
		go func(w *poolWorker) {
			for {
				var job *rangeJob
				// Brief PAUSE spin before parking (no runtime.Gosched()): covers
				// tight back-to-back barriers (~12 us on Sapphire Rapids) while
				// parking quickly during longer serial spans so Xeon Turbo and
				// SMT siblings stay uncontended.
				if p := activeProvers.Load(); p == 1 || p == 2 {
					for range 256 {
						if job = w.job.Load(); job != nil {
							break
						}
						cpuPause()
					}
				} else {
					job = w.job.Load()
				}
				if job == nil {
					w.parked.Store(true)
					if job = w.job.Load(); job == nil {
						<-w.wakeCh
						w.parked.Store(false)
						job = w.job.Load()
						if job == nil {
							continue
						}
					} else {
						w.parked.Store(false)
					}
				}
				func() {
					defer func() {
						w.job.Store(nil)
						job.finishRef()
					}()
					runJob(job)
				}()
			}
		}(w)
	}
}

// Enter records that the calling goroutine is performing CPU-bound work so
// nested par.Range / FFT calls avoid oversubscribing GOMAXPROCS. Pair with Leave.
func Enter() {
	activeProvers.Add(1)
	activeWorkers.Add(1)
}

// Leave balances a prior Enter call.
func Leave() {
	activeWorkers.Add(-1)
	activeProvers.Add(-1)
}

// ActiveProvers returns the number of goroutines currently inside an
// Enter/Leave region.
func ActiveProvers() int {
	return int(activeProvers.Load())
}

// TryClaimMask reserves a background mask-commit slot if activeProvers +
// activeMasks < GOMAXPROCS. Unlike Claim(1), it ignores transient par.Range
// workers so concurrent provers get deterministic mask overlap instead of
// losing a lottery to another prover's short par.Range call. Pair a true
// return with ReleaseMask.
func TryClaimMask() bool {
	limit := int64(runtime.GOMAXPROCS(0))
	for {
		p := activeProvers.Load()
		m := activeMasks.Load()
		if p*2 > limit || p+m >= limit {
			return false
		}
		if activeMasks.CompareAndSwap(m, m+1) {
			activeWorkers.Add(1)

			return true
		}
	}
}

// ReleaseMask releases a slot previously obtained from TryClaimMask.
func ReleaseMask() {
	activeWorkers.Add(-1)
	activeMasks.Add(-1)
}

// Suspend temporarily releases one active CPU worker slot while the calling
// goroutine blocks on external work (such as GPU execution), allowing other
// concurrent provers to claim the idle core. Pair with Resume.
func Suspend() bool {
	for {
		cur := activeWorkers.Load()
		if cur <= 0 {
			return false
		}
		if activeWorkers.CompareAndSwap(cur, cur-1) {
			activeProvers.Add(-1)

			return true
		}
	}
}

// Resume restores a worker slot previously released by Suspend.
func Resume(suspended bool) {
	if suspended {
		activeProvers.Add(1)
		activeWorkers.Add(1)
	}
}

// Claim reserves up to want additional worker slots from the GOMAXPROCS budget
// and returns the number granted (0..want). When multiple provers are active
// concurrently (Enter > 1), each prover is capped to its fractional fair share
// (ceil(GOMAXPROCS/activeProvers) - 1) so no prover can starve siblings while
// still allowing remainder cores (when GOMAXPROCS % activeProvers != 0) to be
// utilized instead of idling. Pair with Release.
func Claim(want int) int {
	if want <= 0 {
		return 0
	}
	limit := int64(runtime.GOMAXPROCS(0))
	if total := activeProvers.Load() + activeMasks.Load(); total > 1 {
		fairExtra := max(int64(0), (limit+total-1)/total-1)
		if int64(want) > fairExtra {
			want = int(fairExtra)
		}
		if want <= 0 {
			return 0
		}
	}
	for {
		cur := activeWorkers.Load()
		avail := limit - cur
		if avail <= 0 {
			return 0
		}
		take := min(int64(want), avail)
		if activeWorkers.CompareAndSwap(cur, cur+take) {
			return int(take)
		}
	}
}

// Release returns n worker slots previously obtained from Claim.
func Release(n int) {
	if n > 0 {
		activeWorkers.Add(-int64(n))
	}
}

// Range calls f(start, end) on disjoint sub-ranges covering [0, n), in
// parallel when n is at least 2·minChunk and worker slots are available, and
// returns when all calls have returned. f must not write to memory shared
// between sub-ranges.
func Range(n, minChunk int, f func(start, end int)) {
	if n <= 0 {
		return
	}
	if minChunk <= 0 {
		minChunk = 1
	}
	maxProcs := runtime.GOMAXPROCS(0)
	if minChunk > n/2 || maxProcs <= 1 {
		f(0, n)

		return
	}
	tasks := (n + minChunk - 1) / minChunk
	want := min(maxProcs, tasks)
	extra := Claim(want - 1)
	if extra == 0 {
		f(0, n)

		return
	}
	defer Release(extra)

	poolOnce.Do(initPool)

	workers := 1 + extra
	// Always use dynamic work-stealing so fast P-cores absorb any E-core or OS
	// preemption lag instead of stalling behind a static partition.
	taskSize := minChunk
	if n >= 4*workers*minChunk {
		taskSize = max(minChunk, n/(4*workers))
	} else if n >= 2*workers*minChunk {
		taskSize = max(minChunk, n/(2*workers))
	}
	// Preserve 8-element alignment whenever the caller specifies an 8-aligned
	// minChunk so AoSoA-8 SIMD kernels (e.g., 5x52 IFMA52 twiddle/eq tables)
	// never receive an unaligned chunk start when workers is not a power of 2.
	if minChunk >= 8 && minChunk&7 == 0 {
		taskSize &^= 7
	}

	job := jobPool.Get().(*rangeJob)
	job.f = f
	job.n = n
	job.taskSize = taskSize
	job.next.Store(0)
	// Single store for caller + extra planned workers; any undispatched slots
	// are subtracted after the loop, avoiding 31 sequential atomic RMWs.
	job.rem.Store(int64(1 + extra))
	job.waiting.Store(false)
	job.panicVal = nil
	job.hasPanic.Store(false)

	dispatched := 0
	for i := range poolWorkers {
		if dispatched >= extra {
			break
		}
		w := &poolWorkers[i]
		if w.job.Load() == nil && w.job.CompareAndSwap(nil, job) {
			dispatched++
			if w.parked.Load() {
				select {
				case w.wakeCh <- struct{}{}:
				default:
				}
			}
		}
	}
	if undispatched := extra - dispatched; undispatched > 0 {
		job.rem.Add(-int64(undispatched))
	}

	runJob(job)
	job.finishRef()
	job.wait()
	panicVal := job.panicVal
	hadPanic := job.hasPanic.Load()
	job.f = nil
	job.panicVal = nil
	job.hasPanic.Store(false)
	jobPool.Put(job)
	if hadPanic {
		panic(panicVal)
	}
}

// Workers is the number of sub-ranges Range would use at most right now.
func Workers() int {
	limit := int64(runtime.GOMAXPROCS(0))
	avail := limit - activeWorkers.Load()
	if total := activeProvers.Load() + activeMasks.Load(); total > 1 {
		fair := max(int64(1), (limit+total-1)/total)
		avail = min(avail, fair)
	}
	if avail <= 1 {
		return 1
	}

	return int(avail)
}
