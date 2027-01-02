/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package rnd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewParallelAESStream(t *testing.T) {
	ps, err := NewParallelAESStream()
	require.NoError(t, err)
	require.NotNil(t, ps)

	w0 := ps.Worker(0)
	defer w0.Close()
	w1 := ps.Worker(1024)
	defer w1.Close()

	a := w0.Next()
	b := w1.Next()
	require.False(t, a.Equal(&b), "disjoint worker streams must not collide")

	orig := Reader
	defer func() { Reader = orig }()
	Reader = bytes.NewReader(make([]byte, 64))
	nilStream, err := NewParallelAESStream()
	require.NoError(t, err)
	require.Nil(t, nilStream)
}
