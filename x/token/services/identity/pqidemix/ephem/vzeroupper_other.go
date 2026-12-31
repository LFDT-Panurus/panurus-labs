//go:build !amd64 || purego

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ephem

func clearAVXState() {}
