//go:build amd64 && !purego && !stdlib_mldsa

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

#include "textflag.h"

// func vzeroupperAsm()
TEXT ·vzeroupperAsm(SB), NOSPLIT, $0-0
	VZEROUPPER
	RET
