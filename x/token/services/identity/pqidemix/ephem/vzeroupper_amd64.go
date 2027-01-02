//go:build amd64 && !purego && !stdlib_mldsa

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ephem

import "golang.org/x/sys/cpu"

var hasAVX = cpu.X86.HasAVX

func vzeroupperAsm()

// clearAVXState executes VZEROUPPER on AVX-capable amd64 CPUs after calling
// cloudflare/circl's ML-DSA AVX2 assembly (which omits VZEROUPPER before RET),
// preventing severe AVX-to-SSE transition stalls in subsequent SHA-NI / AES-NI
// code such as crypto/sha256.blockSHANI.
func clearAVXState() {
	if hasAVX {
		vzeroupperAsm()
	}
}
