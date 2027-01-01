// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 && !purego

package field

import "golang.org/x/sys/cpu"

func init() {
	if cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 {
		mulB128Impl = mulB128Asm
		squareB128Impl = squareB128Asm
		nttButterflySliceImpl = nttButterflySliceAsm
		nttInvButterflySliceImpl = nttInvButterflySliceAsm
		nttXorSliceImpl = nttXorSliceAsm
		foldSliceImpl = foldSliceAsm
		innerProdImpl = innerProdAsm
		mulAddSliceScalarImpl = mulAddSliceScalarAsm
	}
}

//go:noescape
func mulB128Asm(a, b B128) B128

//go:noescape
func squareB128Asm(a B128) B128

//go:noescape
func nttButterflySliceAsm(u, v []B128, twiddle B128)

//go:noescape
func nttInvButterflySliceAsm(u, v []B128, twiddle B128)

//go:noescape
func nttXorSliceAsm(u, v []B128)

//go:noescape
func foldSliceAsm(dst, lo, hi []B128, r B128)

//go:noescape
func innerProdAsm(a, b []B128) B128

//go:noescape
func mulAddSliceScalarAsm(dst, src []B128, c B128)
