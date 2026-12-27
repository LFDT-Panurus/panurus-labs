//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

import "golang.org/x/sys/cpu"

var useAESNI = cpu.X86.HasAES && cpu.X86.HasSSE41

//go:noescape
func aes256ExpandKeyNI(key *[32]byte, rk *[15][16]byte)

//go:noescape
func aes256CTRBlocksNI(rk *[15][16]byte, dom, ctrLo uint64, out *byte, nblocks int)
