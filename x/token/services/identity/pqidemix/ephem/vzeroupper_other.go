//go:build !amd64 || purego || stdlib_mldsa

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ephem

func clearAVXState() {}
