//go:build !amd64 || purego

/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package fastsha256

import "crypto/sha256"

// Sum256 returns the SHA-256 checksum of data.
func Sum256(data []byte) [sha256.Size]byte {
	return sha256.Sum256(data)
}

// Sum256Two returns the SHA-256 checksum of p1 || p2 without allocating a
// combined buffer.
func Sum256Two(p1, p2 []byte) [sha256.Size]byte {
	if len(p1) == 0 {
		return sha256.Sum256(p2)
	}
	if len(p2) == 0 {
		return sha256.Sum256(p1)
	}

	return sum256TwoStd(p1, p2)
}

// Sum256TwoPair computes SHA-256(p1A || p2) and SHA-256(p1B || p2).
func Sum256TwoPair(p1A, p1B, p2 []byte) ([sha256.Size]byte, [sha256.Size]byte) {
	return Sum256Two(p1A, p2), Sum256Two(p1B, p2)
}

// Sum256Pair computes SHA-256(a) and SHA-256(b).
func Sum256Pair(a, b []byte) ([sha256.Size]byte, [sha256.Size]byte) {
	return Sum256(a), Sum256(b)
}
