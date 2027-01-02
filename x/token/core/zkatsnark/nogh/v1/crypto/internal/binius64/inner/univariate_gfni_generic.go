// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !amd64 || purego

package inner

import "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"

func hasGFNIUnivariateSkip() bool {
	return false
}

func univariateSkipGFNI(
	_, _ []uint64,
	_, _, _ *[8][]byte,
	_ *[8]uint64,
	_ int,
) field.B128 {
	return field.Zero
}
