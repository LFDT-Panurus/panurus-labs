/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package edwards

import (
	"crypto/rand"
	"math/big"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// RandomScalar returns a scalar uniform in [0, subgroup order).
func (c *Curve[F, PF, P]) RandomScalar() (F, error) {
	var s F
	k, err := rand.Int(rand.Reader, c.g.Order)
	if err != nil {
		return s, errors.Wrapf(err, "%s: random scalar generation failed", c.g.Name)
	}
	PF(&s).SetBigInt(k)

	return s, nil
}

// ValueCommit computes cv = v·V + r·R.
func (c *Curve[F, PF, P]) ValueCommit(value uint64, r F) P {
	vBig := new(big.Int).SetUint64(value)
	rBig := PF(&r).BigInt(new(big.Int))

	return c.g.Add(c.g.ScalarMul(c.V, vBig), c.g.ScalarMul(c.R, rBig))
}

// ValueCommitElem computes cv = v·V + r·R for arbitrary field-element scalars.
func (c *Curve[F, PF, P]) ValueCommitElem(v, r F) P {
	vBig := PF(&v).BigInt(new(big.Int))
	rBig := PF(&r).BigInt(new(big.Int))

	return c.g.Add(c.g.ScalarMul(c.V, vBig), c.g.ScalarMul(c.R, rBig))
}

// TypeCommit computes ct = t·T + r·R.
func (c *Curve[F, PF, P]) TypeCommit(t, r F) P {
	tBig := PF(&t).BigInt(new(big.Int))
	rBig := PF(&r).BigInt(new(big.Int))

	return c.g.Add(c.g.ScalarMul(c.T, tBig), c.g.ScalarMul(c.R, rBig))
}

// NoteCommit computes cm = v·V + t·T + r·R.
func (c *Curve[F, PF, P]) NoteCommit(value uint64, t, r F) P {
	vBig := new(big.Int).SetUint64(value)
	tBig := PF(&t).BigInt(new(big.Int))
	rBig := PF(&r).BigInt(new(big.Int))

	return c.g.Add(
		c.g.ScalarMul(c.T, tBig),
		c.g.Add(c.g.ScalarMul(c.V, vBig), c.g.ScalarMul(c.R, rBig)),
	)
}

// PointFromBytes decodes big-endian canonical X and Y coordinates into a point.
// It does not check that the point lies on the curve.
func (c *Curve[F, PF, P]) PointFromBytes(xBytes, yBytes []byte) (P, error) {
	var x, y F
	if err := PF(&x).SetBytesCanonical(xBytes); err != nil {
		var zero P

		return zero, errors.Wrapf(err, "%s: invalid X", c.g.Name)
	}
	if err := PF(&y).SetBytesCanonical(yBytes); err != nil {
		var zero P

		return zero, errors.Wrapf(err, "%s: invalid Y", c.g.Name)
	}

	return c.g.NewPoint(x, y), nil
}

// MarshalPoint encodes p as raw big-endian X || Y (2 * ElementSize bytes).
func (c *Curve[F, PF, P]) MarshalPoint(p P) []byte {
	x, y := c.g.Coords(p)
	out := make([]byte, 0, 2*c.size)
	out = append(out, PF(&x).Marshal()...)
	out = append(out, PF(&y).Marshal()...)

	return out
}
