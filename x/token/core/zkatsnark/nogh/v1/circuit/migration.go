/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package circuit

import (
	"math/big"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/rangecheck"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
)

// migrationCombWindow is the SCS-optimal window width (8 bits) for the
// 3-limb packed signed-symmetry fixed-base combs on BLS12-381 G1.
// At MaxBits = 64 this keeps the entire MigrationCircuit at 130,832 SCS
// constraints (130,845 with public inputs), fitting inside PLONK FFT domain
// 2^17 = 131,072 instead of 2^18 = 262,144.
const migrationCombWindow = 8

var (
	migShift64  = new(big.Int).Lsh(big.NewInt(1), 64)
	migShift128 = new(big.Int).Lsh(big.NewInt(1), 128)
	migShift192 = new(big.Int).Lsh(big.NewInt(1), 192)
	migMask64   = new(big.Int).Sub(migShift64, big.NewInt(1))
	migMask192  = new(big.Int).Sub(migShift192, big.NewInt(1))
	migFpP      = (emulated.BLS12381Fp{}).Modulus()
	migFpPLo    = new(big.Int).And(migFpP, migMask192)
	migFpPHi    = new(big.Int).Rsh(migFpP, 192)
)

func init() {
	solver.RegisterHint(
		migCombChainLambdaHint,
		migNativeRecodeHint,
		migUnpack3LimbsHint,
		migFpNegBorrowHint,
	)
}

// MigrationCircuit is the legacy-spend proof of a ZKAT-DLOG upgrade issuance
// or in-place ZKAT-DLOG transfer. It proves that the prover knows an opening
// of an existing ZKAT-DLOG Pedersen commitment (a BLS12-381 G1 point) to the
// public type scalar TokenTypePed and to the value committed in the public
// salted value hash ValueHashIn.
//
// Because CommitmentPedersen and TokenTypePed are public and G[0], G[1] are
// compile-time constants, both prover and validator precompute
//
//	AdjustedCommitment = CommitmentPedersen - TokenTypePed·G[0] + 2^MaxBits·G[1]
//
// natively in BLS12-381 G1 outside the circuit. The circuit then enforces:
//  1. Pedersen opening: AdjustedCommitment == (Value + 2^MaxBits)·G[1] + RandomnessPed·G[2]
//     using 3-limb packed, signed-symmetry fixed-base combs over the native
//     BLS12-381 Fr scalar field with implicit-y chain additions and an explicit
//     non-collision guard (dx != 0) on the final chord addition.
//  2. Salted value hash: ValueHashIn == ValueHash(Value, ValueSalt)
//  3. Range check: Value ∈ [1, 2^MaxBits)
type MigrationCircuit struct {
	// ── Public inputs ───────────────────────────────────────────────────

	// AdjustedCommitmentX is the X coordinate of
	// CommitmentPedersen - TokenTypePed·G[0] + 2^MaxBits·G[1] on BLS12-381 G1.
	AdjustedCommitmentX emulated.Element[emulated.BLS12381Fp] `gnark:",public"`

	// AdjustedCommitmentY is the Y coordinate of
	// CommitmentPedersen - TokenTypePed·G[0] + 2^MaxBits·G[1] on BLS12-381 G1.
	AdjustedCommitmentY emulated.Element[emulated.BLS12381Fp] `gnark:",public"`

	// ValueHashIn is the domain-separated salted Poseidon2 value hash of the redeemed value.
	ValueHashIn frontend.Variable `gnark:",public"`

	// ── Private inputs ──────────────────────────────────────────────────

	// Value is the token denomination, shared across all three constraint groups.
	Value frontend.Variable

	// RandomnessPed is the Pedersen blinding factor of the redeemed
	// ZKAT-DLOG token, supplied directly as a native BLS12-381 Fr scalar.
	RandomnessPed frontend.Variable

	// ValueSalt is the fresh random salt for ValueHashIn.
	ValueSalt frontend.Variable

	// ── Compile-time parameters ─────────────────────────────────────────

	// MaxBits is the bit-width of the value range constraint, sourced from
	// PublicParams.MaxBits at compile time.
	MaxBits int

	// PedG1X, PedG1Y are the coordinates of the second Pedersen
	// generator (value scalar).
	PedG1X, PedG1Y *big.Int

	// PedG2X, PedG2Y are the coordinates of the third Pedersen
	// generator (blinding factor scalar).
	PedG2X, PedG2Y *big.Int

	// CommitmentScheme selects the in-circuit hash function for ValueHashIn.
	// Empty selects params.DefaultCommitmentScheme ("poseidon2").
	CommitmentScheme string

	// UseLookups enables LogUp lookup tables (api.Commit / BSB22) for supported
	// in-circuit hash functions such as SHA-256.
	UseLookups bool
}

// Define encodes the MigrationCircuit constraints into the constraint system.
// Called exactly once during frontend.Compile; not called at prove time.
func (c *MigrationCircuit) Define(api frontend.API) error {
	if _, err := defineLegacyPedersenOpening(
		api,
		&c.AdjustedCommitmentX, &c.AdjustedCommitmentY,
		c.Value, c.RandomnessPed,
		c.MaxBits,
		c.PedG1X, c.PedG1Y, c.PedG2X, c.PedG2Y,
	); err != nil {
		return err
	}

	// ── Constraint Group 2: Salted Value Hash Integrity ─────────────────
	maxBits := c.MaxBits
	if maxBits <= 0 {
		maxBits = params.DefaultMaxBits
	}
	vh, err := gadgets.ValueHashWithOptions(api, c.CommitmentScheme, gadgets.HashOptions{
		UseLookups: c.UseLookups,
		ValueBits:  maxBits,
	}, c.Value, c.ValueSalt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(vh, c.ValueHashIn)

	return nil
}

// defineLegacyPedersenOpening enforces the BLS12-381 G1 Pedersen opening
// AdjustedCommitment == (Value + 2^maxBits)·G[1] + RandomnessPed·G[2] and the
// range check Value ∈ [1, 2^maxBits), returning the little-endian bit
// decomposition of Value for reuse by callers.
func defineLegacyPedersenOpening(
	api frontend.API,
	adjX, adjY *emulated.Element[emulated.BLS12381Fp],
	value, randomnessPed frontend.Variable,
	maxBits int,
	pedG1X, pedG1Y, pedG2X, pedG2Y *big.Int,
) ([]frontend.Variable, error) {
	if maxBits <= 0 {
		maxBits = params.DefaultMaxBits
	}
	if pedG1X == nil || pedG1Y == nil || pedG2X == nil || pedG2Y == nil {
		return nil, errors.New("migration circuit: missing Pedersen generator coordinates")
	}

	var g1Aff, g2Aff bls12381.G1Affine
	g1Aff.X.SetBigInt(pedG1X)
	g1Aff.Y.SetBigInt(pedG1Y)
	if g1Aff.IsInfinity() || !g1Aff.IsOnCurve() || !g1Aff.IsInSubGroup() {
		return nil, errors.New("migration circuit: invalid PedG1 generator")
	}
	g2Aff.X.SetBigInt(pedG2X)
	g2Aff.Y.SetBigInt(pedG2Y)
	if g2Aff.IsInfinity() || !g2Aff.IsOnCurve() || !g2Aff.IsInSubGroup() {
		return nil, errors.New("migration circuit: invalid PedG2 generator")
	}

	baseApi, err := emulated.NewField[emulated.BLS12381Fp](api)
	if err != nil {
		return nil, err
	}
	g1Curve, err := sw_emulated.New[emulated.BLS12381Fp, emulated.BLS12381Fr](
		api, sw_emulated.GetBLS12381Params(),
	)
	if err != nil {
		return nil, err
	}
	rc := rangecheck.New(api)

	// ── Constraint Group 1 & 3: Pedersen Opening & Range Check ──────────
	vBits := api.ToBinary(value, maxBits)
	api.AssertIsDifferent(value, 0)

	xT1, yT1 := buildShiftedValueWindows(api, baseApi, rc, &g1Aff, vBits, min(migrationCombWindow, maxBits))

	xT2, yT2, nbUnified2, err := buildScalarCombWindows(api, baseApi, rc, &g2Aff, randomnessPed, migrationCombWindow)
	if err != nil {
		return nil, err
	}

	nw2 := len(xT2)
	x2, l2, xt2, yt2 := migChainImplicit(baseApi, xT2, yT2, nw2-1-nbUnified2)
	var term2 *sw_emulated.AffinePoint[emulated.BLS12381Fp]
	if nw2-1-nbUnified2 >= 1 {
		y2 := baseApi.Eval([][]*emulated.Element[emulated.BLS12381Fp]{{l2, baseApi.Sub(xt2, x2)}, {yt2}}, []int{1, -1})
		term2 = &sw_emulated.AffinePoint[emulated.BLS12381Fp]{X: *x2, Y: *y2}
	} else {
		term2 = &sw_emulated.AffinePoint[emulated.BLS12381Fp]{X: *xT2[0], Y: *yT2[0]}
	}
	for t := nw2 - nbUnified2; t < nw2; t++ {
		term2 = g1Curve.AddUnified(term2, &sw_emulated.AffinePoint[emulated.BLS12381Fp]{X: *xT2[t], Y: *yT2[t]})
	}

	nw1 := len(xT1)
	x1, l1, xt1, yt1 := migChainImplicit(baseApi, xT1, yT1, nw1-1)

	isRZero := api.IsZero(randomnessPed)
	dummyPt := &sw_emulated.AffinePoint[emulated.BLS12381Fp]{
		X: emulated.ValueOf[emulated.BLS12381Fp](pedG2X),
		Y: emulated.ValueOf[emulated.BLS12381Fp](pedG2Y),
	}
	term2Safe := g1Curve.Select(isRZero, dummyPt, term2)

	dxEnd := baseApi.Sub(&term2Safe.X, x1)
	api.AssertIsEqual(baseApi.IsZero(dxEnd), 0)

	lams, err := baseApi.NewHint(migCombChainLambdaHint, 1, l1, x1, xt1, yt1, &term2Safe.X, &term2Safe.Y)
	if err != nil {
		return nil, err
	}
	lamEnd := lams[0]
	baseApi.AssertEvalIsZero(
		[][]*emulated.Element[emulated.BLS12381Fp]{
			{lamEnd, dxEnd},
			{l1, baseApi.Sub(xt1, x1)},
			{&term2Safe.Y},
			{yt1},
		},
		[]int{1, 1, -1, -1},
	)
	xSum := baseApi.Eval([][]*emulated.Element[emulated.BLS12381Fp]{{lamEnd, lamEnd}, {x1}, {&term2Safe.X}}, []int{1, -1, -1})

	xFin := baseApi.Select(isRZero, x1, xSum)
	lFin := baseApi.Select(isRZero, l1, lamEnd)
	xtFin := baseApi.Select(isRZero, xt1, &term2Safe.X)
	ytFin := baseApi.Select(isRZero, yt1, &term2Safe.Y)

	baseApi.AssertIsEqual(xFin, adjX)
	baseApi.AssertEvalIsZero(
		[][]*emulated.Element[emulated.BLS12381Fp]{
			{lFin, baseApi.Sub(xtFin, adjX)},
			{ytFin},
			{adjY},
		},
		[]int{1, -1, -1},
	)

	return vBits, nil
}

// buildShiftedValueWindows builds the signed-digit fixed-base comb window points
// for [Value + 2^n]base given Value's LSB-first n-bit decomposition vBits.
func buildShiftedValueWindows(
	api frontend.API,
	baseApi *emulated.Field[emulated.BLS12381Fp],
	rc frontend.Rangechecker,
	base *bls12381.G1Affine,
	vBits []frontend.Variable,
	w int,
) ([]*emulated.Element[emulated.BLS12381Fp], []*emulated.Element[emulated.BLS12381Fp]) {
	n := len(vBits)
	b0 := vBits[0]
	cBits := make([]frontend.Variable, n)
	copy(cBits, vBits[1:])
	cBits[n-1] = 1

	nw := (n + w - 1) / w
	xT := make([]*emulated.Element[emulated.BLS12381Fp], nw)
	yT := make([]*emulated.Element[emulated.BLS12381Fp], nw)
	twoPowN := new(big.Int).Lsh(big.NewInt(1), uint(n))

	for win := range nw {
		lo := win * w
		hi := min(lo+w, n)
		width := hi - lo
		isTop := win == nw-1
		shift := new(big.Int).Lsh(big.NewInt(1), uint(lo))

		if !isTop {
			half := 1 << (width - 1)
			posTable := make([][2]*big.Int, half)
			for m := range half {
				dj := int64(2*m + 1)
				scalar := new(big.Int).Mul(big.NewInt(dj), shift)
				var pt bls12381.G1Affine
				pt.ScalarMultiplication(base, scalar)
				posTable[m] = [2]*big.Int{pt.X.BigInt(new(big.Int)), pt.Y.BigInt(new(big.Int))}
			}
			xT[win], yT[win] = migCombSelectSignedPacked(api, baseApi, rc, posTable, cBits[lo:hi])
		} else {
			remBits := cBits[lo : hi-1]
			selBits := make([]frontend.Variable, 0, len(remBits)+1)
			selBits = append(selBits, remBits...)
			selBits = append(selBits, b0)
			half := 1 << len(remBits)
			table := make([][2]*big.Int, 2*half)
			fullMask := (1 << width) - 1
			for b0Val := range 2 {
				for jLow := range half {
					j := half + jLow
					dj := int64(2*j - fullMask)
					scalar := new(big.Int).Mul(big.NewInt(dj), shift)
					if b0Val == 0 {
						scalar.Sub(scalar, big.NewInt(1))
					}
					scalar.Add(scalar, twoPowN)
					var pt bls12381.G1Affine
					pt.ScalarMultiplication(base, scalar)
					table[b0Val*half+jLow] = [2]*big.Int{pt.X.BigInt(new(big.Int)), pt.Y.BigInt(new(big.Int))}
				}
			}
			xT[win], yT[win] = migCombSelectPacked(api, baseApi, rc, table, selBits)
		}
	}

	return xT, yT
}

// buildScalarCombWindows recodes a native BLS12-381 Fr scalar s into 255 signed
// digits (with parity fold in the top window) and selects all comb window points.
func buildScalarCombWindows(
	api frontend.API,
	baseApi *emulated.Field[emulated.BLS12381Fp],
	rc frontend.Rangechecker,
	base *bls12381.G1Affine,
	s frontend.Variable,
	w int,
) ([]*emulated.Element[emulated.BLS12381Fp], []*emulated.Element[emulated.BLS12381Fp], int, error) {
	const n = 255 // fr.Modulus().BitLen() for BLS12-381
	rets, err := api.Compiler().NewHint(migNativeRecodeHint, 1+n, s)
	if err != nil {
		return nil, nil, 0, err
	}
	b0 := rets[0]
	cBits := rets[1:]
	api.AssertIsBoolean(b0)
	for i := range n {
		api.AssertIsBoolean(cBits[i])
	}

	// Pin 2·c + b0 ≡ s + 2^255 (mod r) in the native BLS12-381 Fr field.
	sum2c := b0
	pow2 := big.NewInt(2)
	for i := range n {
		sum2c = api.Add(sum2c, api.Mul(cBits[i], new(big.Int).Set(pow2)))
		pow2.Lsh(pow2, 1)
	}
	twoPowN := new(big.Int).Lsh(big.NewInt(1), n)
	twoPowN.Mod(twoPowN, fr.Modulus())
	api.AssertIsEqual(sum2c, api.Add(s, twoPowN))

	nw := (n + w - 1) / w
	tw := n - w*(nw-1)
	xT := make([]*emulated.Element[emulated.BLS12381Fp], nw)
	yT := make([]*emulated.Element[emulated.BLS12381Fp], nw)

	for win := range nw {
		lo := win * w
		hi := min(lo+w, n)
		width := hi - lo
		isTop := win == nw-1
		shift := new(big.Int).Lsh(big.NewInt(1), uint(lo))

		if !isTop {
			half := 1 << (width - 1)
			posTable := make([][2]*big.Int, half)
			for m := range half {
				dj := int64(2*m + 1)
				scalar := new(big.Int).Mul(big.NewInt(dj), shift)
				var pt bls12381.G1Affine
				pt.ScalarMultiplication(base, scalar)
				posTable[m] = [2]*big.Int{pt.X.BigInt(new(big.Int)), pt.Y.BigInt(new(big.Int))}
			}
			xT[win], yT[win] = migCombSelectSignedPacked(api, baseApi, rc, posTable, cBits[lo:hi])
		} else {
			tableSize := 1 << tw
			stacked := make([][2]*big.Int, 2*tableSize)
			fullMask := (1 << tw) - 1
			for b0Val := range 2 {
				for j := range tableSize {
					dj := int64(2*j - fullMask)
					scalar := new(big.Int).Mul(big.NewInt(dj), shift)
					if b0Val == 0 {
						scalar.Sub(scalar, big.NewInt(1))
					}
					var pt bls12381.G1Affine
					pt.ScalarMultiplication(base, scalar)
					stacked[b0Val*tableSize+j] = [2]*big.Int{pt.X.BigInt(new(big.Int)), pt.Y.BigInt(new(big.Int))}
				}
			}
			topBits := make([]frontend.Variable, 0, tw+1)
			topBits = append(topBits, cBits[lo:hi]...)
			topBits = append(topBits, b0)
			xT[win], yT[win] = migCombSelectPacked(api, baseApi, rc, stacked, topBits)
		}
	}

	rMod := fr.Modulus()
	nbUnified := 0
	for t := nw - 1; t >= 1; t-- {
		endBit := w * (t + 1)
		if t == nw-1 {
			endBit = n
		}
		if new(big.Int).Lsh(big.NewInt(1), uint(endBit)).Cmp(rMod) <= 0 {
			break
		}
		nbUnified++
	}
	nbUnified = max(nbUnified, 1)

	return xT, yT, nbUnified, nil
}

// migChainImplicit sums xs[0..nbInc], ys[0..nbInc] using incomplete chord
// additions while keeping the accumulator's y-coordinate implicit:
// yAcc = lamPrev · (xTPrev − xAcc) − yTPrev.
func migChainImplicit(
	baseApi *emulated.Field[emulated.BLS12381Fp],
	xs, ys []*emulated.Element[emulated.BLS12381Fp],
	nbInc int,
) (xAcc, lamPrev, xTPrev, yTPrev *emulated.Element[emulated.BLS12381Fp]) {
	xAcc = xs[0]
	if nbInc == 0 {
		// Encode materialized T_0 in implicit form: lam*(xT0 - xT0) - (-yT0) = yT0.
		return xAcc, xs[0], xs[0], baseApi.Neg(ys[0])
	}
	for t := 1; t <= nbInc; t++ {
		lamPrevIn, xTPrevIn, yTPrevIn := lamPrev, xTPrev, yTPrev
		if t == 1 {
			lamPrevIn, xTPrevIn, yTPrevIn = xs[0], xs[0], baseApi.Neg(ys[0])
		}
		lams, err := baseApi.NewHint(migCombChainLambdaHint, 1, lamPrevIn, xAcc, xTPrevIn, yTPrevIn, xs[t], ys[t])
		if err != nil {
			panic(err)
		}
		lam := lams[0]
		dxCur := baseApi.Sub(xs[t], xAcc)
		dxPrev := baseApi.Sub(xTPrevIn, xAcc)
		baseApi.AssertEvalIsZero(
			[][]*emulated.Element[emulated.BLS12381Fp]{
				{lam, dxCur},
				{lamPrevIn, dxPrev},
				{ys[t]},
				{yTPrevIn},
			},
			[]int{1, 1, -1, -1},
		)
		xAcc = baseApi.Eval([][]*emulated.Element[emulated.BLS12381Fp]{{lam, lam}, {xAcc}, {xs[t]}}, []int{1, -1, -1})
		lamPrev, xTPrev, yTPrev = lam, xs[t], ys[t]
	}

	return xAcc, lamPrev, xTPrev, yTPrev
}

func migOneHot(api frontend.API, bs []frontend.Variable) []frontend.Variable {
	flags := []frontend.Variable{1}
	for _, b := range bs {
		next := make([]frontend.Variable, 2*len(flags))
		if len(flags) == 1 {
			next[0] = api.Sub(1, b)
			next[1] = b
		} else {
			for j := range flags {
				hi := api.Mul(flags[j], b)
				next[j] = api.Sub(flags[j], hi)
				next[j+len(flags)] = hi
			}
		}
		flags = next
	}

	return flags
}

// migSelPackedBilinear selects 4 packed 192-bit native Fr elements
// (Xlo, Xhi, Ylo, Yhi) from a constant point table of size 2^len(bs) using
// SCS-optimal bilinear one-hot decomposition.
func migSelPackedBilinear(api frontend.API, table [][2]*big.Int, bs []frontend.Variable) [4]frontend.Variable {
	w := len(bs)
	const nbOut = 4
	oneHotSCS := func(k int) int {
		if k <= 0 {
			return 0
		}
		if k == 1 {
			return 1
		}

		return 2*((1<<k)-2) + 1
	}
	rb := 0
	best := oneHotSCS(w) + nbOut*((1<<w)-1)
	for cand := 1; cand < w; cand++ {
		nr := 1 << cand
		nc := 1 << (w - cand)
		cost := oneHotSCS(cand) + oneHotSCS(w-cand) + nbOut*(nr*(nc-1)+nr+(nr-1))
		if cost < best {
			best = cost
			rb = cand
		}
	}

	rows := migOneHot(api, bs[:rb])
	cols := migOneHot(api, bs[rb:])

	packed := make([][4]*big.Int, len(table))
	for j := range table {
		packed[j][0] = new(big.Int).And(table[j][0], migMask192)
		packed[j][1] = new(big.Int).Rsh(table[j][0], 192)
		packed[j][2] = new(big.Int).And(table[j][1], migMask192)
		packed[j][3] = new(big.Int).Rsh(table[j][1], 192)
	}

	var res [4]frontend.Variable
	for idx := range 4 {
		inner := make([]frontend.Variable, len(rows))
		for i := range rows {
			terms := make([]frontend.Variable, len(cols))
			for j := range cols {
				terms[j] = api.Mul(cols[j], packed[i+(j<<rb)][idx])
			}
			if len(terms) == 1 {
				inner[i] = terms[0]
			} else {
				inner[i] = api.Add(terms[0], terms[1], terms[2:]...)
			}
		}
		if len(rows) == 1 {
			res[idx] = inner[0]
		} else {
			out := make([]frontend.Variable, len(rows))
			for i := range rows {
				out[i] = api.Mul(rows[i], inner[i])
			}
			res[idx] = api.Add(out[0], out[1], out[2:]...)
		}
	}

	return res
}

func migUnpackPoint(
	api frontend.API,
	baseApi *emulated.Field[emulated.BLS12381Fp],
	rc frontend.Rangechecker,
	xLo, xHi, yLo, yHi frontend.Variable,
) (*emulated.Element[emulated.BLS12381Fp], *emulated.Element[emulated.BLS12381Fp]) {
	unpack := func(p frontend.Variable) []frontend.Variable {
		ls, err := api.Compiler().NewHint(migUnpack3LimbsHint, 3, p)
		if err != nil {
			panic(err)
		}
		rc.Check(ls[0], 64)
		rc.Check(ls[1], 64)
		rc.Check(ls[2], 64)
		recomp := api.Add(ls[0], api.Mul(ls[1], migShift64), api.Mul(ls[2], migShift128))
		api.AssertIsEqual(recomp, p)

		return ls
	}
	xLimbs := append(unpack(xLo), unpack(xHi)...)
	yLimbs := append(unpack(yLo), unpack(yHi)...)

	return baseApi.UnsafeFromLimbs(xLimbs), baseApi.UnsafeFromLimbs(yLimbs)
}

func migCombSelectPacked(
	api frontend.API,
	baseApi *emulated.Field[emulated.BLS12381Fp],
	rc frontend.Rangechecker,
	table [][2]*big.Int,
	bs []frontend.Variable,
) (*emulated.Element[emulated.BLS12381Fp], *emulated.Element[emulated.BLS12381Fp]) {
	p := migSelPackedBilinear(api, table, bs)

	return migUnpackPoint(api, baseApi, rc, p[0], p[1], p[2], p[3])
}

// migCombSelectSignedPacked selects from an antisymmetric comb table using the
// MSB as sign bit, halving the table size to 2^(w-1) positive entries and
// computing Y-negation (p - yPos) in packed 192-bit native Fr form before
// unpacking (eliminating baseApi.Neg and keeping limb overflow at 0).
func migCombSelectSignedPacked(
	api frontend.API,
	baseApi *emulated.Field[emulated.BLS12381Fp],
	rc frontend.Rangechecker,
	posTable [][2]*big.Int,
	bs []frontend.Variable,
) (*emulated.Element[emulated.BLS12381Fp], *emulated.Element[emulated.BLS12381Fp]) {
	w := len(bs)
	sign := bs[w-1]
	invSign := api.Sub(1, sign)
	idxBits := make([]frontend.Variable, w-1)
	for k := range w - 1 {
		idxBits[k] = api.Xor(invSign, bs[k])
	}
	p := migSelPackedBilinear(api, posTable, idxBits)
	xLo, xHi, yLo, yHi := p[0], p[1], p[2], p[3]

	bRet, err := api.Compiler().NewHint(migFpNegBorrowHint, 1, yLo)
	if err != nil {
		panic(err)
	}
	borrow := bRet[0]
	api.AssertIsBoolean(borrow)
	yNegLo := api.Sub(api.Add(migFpPLo, api.Mul(borrow, migShift192)), yLo)
	yNegHi := api.Sub(api.Sub(migFpPHi, borrow), yHi)

	ySelLo := api.Select(sign, yLo, yNegLo)
	ySelHi := api.Select(sign, yHi, yNegHi)

	return migUnpackPoint(api, baseApi, rc, xLo, xHi, ySelLo, ySelHi)
}

// ── Prover hints ────────────────────────────────────────────────────────────────

func migFpNegBorrowHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) != 1 || len(outputs) != 1 {
		return errors.New("migFpNegBorrowHint: expecting 1 input and 1 output")
	}
	if inputs[0].Cmp(migFpPLo) > 0 {
		outputs[0].SetUint64(1)
	} else {
		outputs[0].SetUint64(0)
	}

	return nil
}

func migUnpack3LimbsHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) != 1 || len(outputs) != 3 {
		return errors.New("migUnpack3LimbsHint: expecting 1 input and 3 outputs")
	}
	v := new(big.Int).Set(inputs[0])
	for i := range 3 {
		outputs[i].And(v, migMask64)
		v.Rsh(v, 64)
	}

	return nil
}

func migNativeRecodeHint(r *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) != 1 || len(outputs) < 2 {
		return errors.New("migNativeRecodeHint: expecting 1 input and at least 2 outputs")
	}
	n := len(outputs) - 1
	s := new(big.Int).Mod(inputs[0], r)
	b0 := s.Bit(0)
	kp := new(big.Int).Set(s)
	if b0 == 0 {
		kp.Add(kp, big.NewInt(1))
	}
	cv := new(big.Int).Lsh(big.NewInt(1), uint(n))
	cv.Sub(cv, big.NewInt(1)).Add(cv, kp).Rsh(cv, 1)
	outputs[0].SetUint64(uint64(b0))
	for i := range n {
		outputs[1+i].SetUint64(uint64(cv.Bit(i)))
	}

	return nil
}

func migCombChainLambdaHint(_ *big.Int, inputs, outputs []*big.Int) error {
	return emulated.UnwrapHint(inputs, outputs, func(p *big.Int, in, out []*big.Int) error {
		if len(in) != 6 || len(out) != 1 {
			return errors.New("migCombChainLambdaHint: expecting 6 inputs and 1 output")
		}
		lamPrev := new(big.Int).Mod(in[0], p)
		xAcc := new(big.Int).Mod(in[1], p)
		xTPrev := new(big.Int).Mod(in[2], p)
		yTPrev := new(big.Int).Mod(in[3], p)
		xT := new(big.Int).Mod(in[4], p)
		yT := new(big.Int).Mod(in[5], p)
		yAcc := new(big.Int).Sub(xTPrev, xAcc)
		yAcc.Mul(yAcc, lamPrev).Sub(yAcc, yTPrev).Mod(yAcc, p)
		num := new(big.Int).Sub(yT, yAcc)
		den := new(big.Int).Sub(xT, xAcc)
		den.Mod(den, p)
		if den.Sign() == 0 {
			out[0].SetUint64(0)

			return nil
		}
		den.ModInverse(den, p)
		out[0].Mul(num, den).Mod(out[0], p)

		return nil
	})
}
