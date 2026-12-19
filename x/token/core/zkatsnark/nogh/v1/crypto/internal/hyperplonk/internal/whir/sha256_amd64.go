//go:build amd64 && !purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"golang.org/x/sys/cpu"
)

// hasAMD64AVX2 reports whether the CPU supports AVX2 for future multi-way
// SHA-256 and SIMD leaf-packing kernels in sha256_amd64.s (note: SHA-NI
// detection via CPUID leaf 7 EBX bit 29 can be added alongside sha256_amd64.s).
//
//lint:ignore U1000 reserved for future sha256_amd64.s AVX2/SHA-NI kernels
var hasAMD64AVX2 = cpu.X86.HasAVX2

// hasHWSHA256 is false on amd64 until sha256TwoBlocksAsm is implemented in
// sha256_amd64.s (using SHA-NI or AVX2 multi-way).
const hasHWSHA256 = false

func sha256TwoPadded(_, _ *Digest, _, _ []byte, _ int) {
	panic("whir: sha256TwoPadded called without hardware SHA-256 support")
}

func packStdLeaf16Fast(dst []byte, c []fr.Element) {
	packStdLeaf16(dst, c)
}
