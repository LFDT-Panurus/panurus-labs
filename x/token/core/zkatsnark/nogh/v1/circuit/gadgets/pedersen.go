/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	bls381ted "github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	bn254ted "github.com/consensys/gnark-crypto/ecc/bn254/twistededwards"
	twistededwards2 "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// curveIDToEdwards maps the outer pairing curve to the embedded twisted Edwards
// companion curve: BLS12-381 → Jubjub, BN254 → Baby Jubjub.
var curveIDToEdwards = map[ecc.ID]twistededwards2.ID{
	ecc.BLS12_381: twistededwards2.BLS12_381,
	ecc.BN254:     twistededwards2.BN254,
}

// FieldToCurveID returns the outer pairing curve matching the circuit's scalar field.
func FieldToCurveID(api frontend.API) (ecc.ID, error) {
	field := api.Compiler().Field()
	for eccID := range curveIDToEdwards {
		if eccID.ScalarField().Cmp(field) == 0 {
			return eccID, nil
		}
	}

	return ecc.UNKNOWN, errors.New("pedersen: unsupported scalar field — no known twisted Edwards companion curve")
}

// NewEmbeddedEdwardsCurve returns the gnark twisted Edwards curve instance for
// the circuit's compile-time scalar field.
//
//nolint:ireturn // matches gnark's twistededwards.NewEdCurve
func NewEmbeddedEdwardsCurve(api frontend.API) (twistededwards.Curve, error) {
	eccID, err := FieldToCurveID(api)
	if err != nil {
		return nil, err
	}
	edID := curveIDToEdwards[eccID]

	return twistededwards.NewEdCurve(api, edID)
}

type windowEntry struct {
	// P1 = 4^k * G, P2 = 2 * P1, P3 = 3 * P1
	x1, y1 *big.Int
	x2, y2 *big.Int
	x3, y3 *big.Int
	// Precomputed linear-combination deltas for shared-b01 2-bit lookup:
	//   X(b0, b1) = x1*b0 + x2*b1 + dx3*b01
	//   Y(b0, b1) = 1 + dy1*b0 + dy2*b1 + dy3*b01
	dx3 *big.Int // x3 - x2 - x1
	dy1 *big.Int // y1 - 1
	dy2 *big.Int // y2 - 1
	dy3 *big.Int // y3 - y2 - y1 + 1
}

type fixedBaseTable struct {
	windows []windowEntry
	hasOdd  bool
	oddX    *big.Int
	oddDY   *big.Int // oddY - 1
}

func buildFixedBaseTable(eccID ecc.ID, genX, genY *big.Int, numBits int) (*fixedBaseTable, error) {
	if genX == nil || genY == nil {
		return nil, errors.New("pedersen: nil generator coordinates")
	}
	if numBits <= 0 {
		return nil, errors.Errorf("pedersen: numBits must be positive, got %d", numBits)
	}
	mod := eccID.ScalarField()
	one := big.NewInt(1)

	makeEntry := func(x1, y1, x2, y2, x3, y3 *big.Int) windowEntry {
		dx3 := new(big.Int).Sub(x3, x2)
		dx3.Sub(dx3, x1)
		dx3.Mod(dx3, mod)

		dy1 := new(big.Int).Sub(y1, one)
		dy1.Mod(dy1, mod)

		dy2 := new(big.Int).Sub(y2, one)
		dy2.Mod(dy2, mod)

		dy3 := new(big.Int).Sub(y3, y2)
		dy3.Sub(dy3, y1)
		dy3.Add(dy3, one)
		dy3.Mod(dy3, mod)

		return windowEntry{
			x1: x1, y1: y1, x2: x2, y2: y2, x3: x3, y3: y3,
			dx3: dx3, dy1: dy1, dy2: dy2, dy3: dy3,
		}
	}

	numWindows := numBits / 2
	hasOdd := numBits%2 == 1
	tbl := &fixedBaseTable{
		windows: make([]windowEntry, numWindows),
		hasOdd:  hasOdd,
	}

	switch eccID {
	case ecc.BLS12_381:
		var base bls381ted.PointAffine
		base.X.SetBigInt(genX)
		base.Y.SetBigInt(genY)
		if !base.IsOnCurve() {
			return nil, errors.New("pedersen: Jubjub generator not on curve")
		}
		cur := base
		for k := range numWindows {
			var p2, p3, next bls381ted.PointAffine
			p2.Double(&cur)
			p3.Add(&p2, &cur)
			tbl.windows[k] = makeEntry(
				cur.X.BigInt(new(big.Int)), cur.Y.BigInt(new(big.Int)),
				p2.X.BigInt(new(big.Int)), p2.Y.BigInt(new(big.Int)),
				p3.X.BigInt(new(big.Int)), p3.Y.BigInt(new(big.Int)),
			)
			next.Double(&p2) // 4 * cur
			cur = next
		}
		if hasOdd {
			tbl.oddX = cur.X.BigInt(new(big.Int))
			tbl.oddDY = new(big.Int).Sub(cur.Y.BigInt(new(big.Int)), one)
			tbl.oddDY.Mod(tbl.oddDY, mod)
		}

	case ecc.BN254:
		var base bn254ted.PointAffine
		base.X.SetBigInt(genX)
		base.Y.SetBigInt(genY)
		if !base.IsOnCurve() {
			return nil, errors.New("pedersen: Baby Jubjub generator not on curve")
		}
		cur := base
		for k := range numWindows {
			var p2, p3, next bn254ted.PointAffine
			p2.Double(&cur)
			p3.Add(&p2, &cur)
			tbl.windows[k] = makeEntry(
				cur.X.BigInt(new(big.Int)), cur.Y.BigInt(new(big.Int)),
				p2.X.BigInt(new(big.Int)), p2.Y.BigInt(new(big.Int)),
				p3.X.BigInt(new(big.Int)), p3.Y.BigInt(new(big.Int)),
			)
			next.Double(&p2)
			cur = next
		}
		if hasOdd {
			tbl.oddX = cur.X.BigInt(new(big.Int))
			tbl.oddDY = new(big.Int).Sub(cur.Y.BigInt(new(big.Int)), one)
			tbl.oddDY.Mod(tbl.oddDY, mod)
		}

	default:
		return nil, errors.Errorf("pedersen: unsupported curve %s", eccID)
	}

	return tbl, nil
}

// FixedBaseScalarMulBits computes [scalar]G for a compile-time constant
// generator (genX, genY) given the little-endian bit decomposition of scalar.
//
// It uses 2-bit windows over compile-time precomputed multiples of G with
// complete twisted Edwards additions, requiring zero doublings and zero
// api.Commit calls (compatible with both PLONK and PLONK-FRI).
func FixedBaseScalarMulBits(
	api frontend.API,
	curve twistededwards.Curve,
	genX, genY *big.Int,
	bits []frontend.Variable,
) (twistededwards.Point, error) {
	if len(bits) == 0 {
		return twistededwards.Point{X: 0, Y: 1}, nil
	}
	eccID, err := FieldToCurveID(api)
	if err != nil {
		return twistededwards.Point{}, err
	}
	tbl, err := buildFixedBaseTable(eccID, genX, genY, len(bits))
	if err != nil {
		return twistededwards.Point{}, err
	}

	var acc twistededwards.Point
	hasAcc := false

	for k, w := range tbl.windows {
		b0 := bits[2*k]
		b1 := bits[2*k+1]
		b01 := api.Mul(b0, b1)

		// X = x1*b0 + x2*b1 + (x3-x2-x1)*b01
		ptX := api.Add(api.Mul(b0, w.x1), api.Mul(b1, w.x2), api.Mul(b01, w.dx3))
		// Y = 1 + (y1-1)*b0 + (y2-1)*b1 + (y3-y2-y1+1)*b01
		ptY := api.Add(1, api.Mul(b0, w.dy1), api.Mul(b1, w.dy2), api.Mul(b01, w.dy3))
		pt := twistededwards.Point{X: ptX, Y: ptY}

		if !hasAcc {
			acc = pt
			hasAcc = true
		} else {
			acc = curve.Add(acc, pt)
		}
	}

	if tbl.hasOdd {
		bLast := bits[len(bits)-1]
		pt := twistededwards.Point{
			X: api.Mul(bLast, tbl.oddX),
			Y: api.Add(1, api.Mul(bLast, tbl.oddDY)),
		}
		if !hasAcc {
			acc = pt
		} else {
			acc = curve.Add(acc, pt)
		}
	}

	return acc, nil
}

// FixedBaseScalarMul computes [scalar]G for a compile-time constant generator
// (genX, genY) over the full native scalar field bit-width.
func FixedBaseScalarMul(
	api frontend.API,
	curve twistededwards.Curve,
	genX, genY *big.Int,
	scalar frontend.Variable,
) (twistededwards.Point, error) {
	bits := api.ToBinary(scalar)

	return FixedBaseScalarMulBits(api, curve, genX, genY, bits)
}

// PedersenValueCommitBits computes cv = v·V + r·R using pre-decomposed value
// bits vBits (reusing the caller's range-check bit decomposition).
func PedersenValueCommitBits(
	api frontend.API,
	curve twistededwards.Curve,
	genVX, genVY, genRX, genRY *big.Int,
	vBits []frontend.Variable,
	r frontend.Variable,
) (twistededwards.Point, error) {
	vPt, err := FixedBaseScalarMulBits(api, curve, genVX, genVY, vBits)
	if err != nil {
		return twistededwards.Point{}, err
	}
	rPt, err := FixedBaseScalarMul(api, curve, genRX, genRY, r)
	if err != nil {
		return twistededwards.Point{}, err
	}

	return curve.Add(vPt, rPt), nil
}
