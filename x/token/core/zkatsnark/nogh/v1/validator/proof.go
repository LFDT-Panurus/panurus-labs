/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"sync/atomic"
)

// runUntilFirstError runs jobs on at most limit goroutines and returns the
// first error. After a job fails, the jobs that have not started are skipped,
// so a rejected action does not keep the validator busy.
func runUntilFirstError(limit int, jobs []func() error) error {
	limit = max(limit, 1)
	var failed atomic.Bool
	sem := make(chan struct{}, limit)
	ch := make(chan error, len(jobs))
	for _, job := range jobs {
		go func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if failed.Load() {
				ch <- nil

				return
			}
			err := job()
			if err != nil {
				failed.Store(true)
			}
			ch <- err
		}()
	}

	for range jobs {
		if err := <-ch; err != nil {
			return err
		}
	}

	return nil
}
