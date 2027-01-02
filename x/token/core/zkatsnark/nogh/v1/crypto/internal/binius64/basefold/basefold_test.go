// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package basefold

import (
	"testing"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/stretchr/testify/assert"
)

func TestLayoutRoundMatchesRustSpartanShape(t *testing.T) {
	specs := []fri.OracleSpec{
		{Len: 1 << 10, IsZK: true},
		{Len: 98332, IsZK: true},
		{Len: 1 << 9, IsZK: true},
	}
	l := LayoutRound(specs, 32)
	assert.Equal(t, 17, l.LogLen)
	assert.True(t, l.IsZK)
	assert.Equal(t, []int{97, 0, 193}, l.BlockOffsets)
}

func TestEvalDegree2RoundSumcheckIdentity(t *testing.T) {
	c := [2]field.B128{
		{Lo: 0x1234, Hi: 0x5678},
		{Lo: 0xabcd, Hi: 0xef01},
	}
	sum := field.B128{Lo: 0x9999, Hi: 0x7777}
	p0 := evalDegree2Round(c, sum, field.Zero)
	p1 := evalDegree2Round(c, sum, field.One)
	assert.Equal(t, sum, p0.Add(p1))
}
