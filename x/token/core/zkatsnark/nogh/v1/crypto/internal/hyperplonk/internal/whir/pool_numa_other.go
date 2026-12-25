//go:build !linux || !amd64

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

const maxPoolShards = 1

var numPoolShards = 1

func currentPoolShard() int { return 0 }
