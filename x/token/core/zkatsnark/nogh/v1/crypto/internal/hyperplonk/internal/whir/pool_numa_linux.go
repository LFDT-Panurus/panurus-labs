//go:build linux && amd64

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const (
	maxPoolShards = 8
	sysGetCPU     = 309 // __NR_getcpu on linux/amd64
)

var numPoolShards = detectNumPoolShards()

func detectNumPoolShards() int {
	// Parse /sys/devices/system/node/online (e.g. "0-1", "0-3", "0").
	data, err := os.ReadFile("/sys/devices/system/node/online")
	if err != nil {
		return 1
	}
	s := strings.TrimSpace(string(data))
	if s == "" || s == "0" {
		return 1
	}
	count := 0
	for _, part := range strings.Split(s, ",") {
		if dash := strings.IndexByte(part, '-'); dash >= 0 {
			lo := parseSmallInt(part[:dash])
			hi := parseSmallInt(part[dash+1:])
			if hi >= lo {
				count += hi - lo + 1
			}
		} else {
			count++
		}
	}
	if count < 1 {
		return 1
	}
	if count > maxPoolShards {
		return maxPoolShards
	}

	return count
}

func parseSmallInt(s string) int {
	n := 0
	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}

	return n
}

// currentPoolShard returns the NUMA node index of the calling OS thread,
// keeping pooled 32 MiB codewords local to the socket's memory controller.
func currentPoolShard() int {
	if numPoolShards <= 1 {
		return 0
	}
	var cpu, node uint32
	_, _, errno := syscall.RawSyscall(
		sysGetCPU,
		uintptr(unsafe.Pointer(&cpu)),
		uintptr(unsafe.Pointer(&node)),
		0,
	)
	if errno != 0 {
		return 0
	}

	return int(node) % numPoolShards
}
