//go:build !amd64 || purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lnp

const useAESNI = false

func aes256ExpandKeyNI(_ *[32]byte, _ *[15][16]byte) {}

func aes256CTRBlocksNI(_ *[15][16]byte, _, _ uint64, _ *byte, _ int) {}
