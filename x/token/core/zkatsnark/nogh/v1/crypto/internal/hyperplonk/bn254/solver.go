/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	csolver "github.com/consensys/gnark/constraint/solver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
)

var (
	fastSolverEnabled atomic.Bool
	frOne             = fr.One()
)

func init() {
	fastSolverEnabled.Store(true)
}

// SetFastSolver enables or disables the zero-allocation pooled SparseR1CS
// witness solver (enabled by default). Useful for A/B benchmarking against
// gnark's stock spr.Solve.
func SetFastSolver(enabled bool) {
	fastSolverEnabled.Store(enabled)
}

// FastSolverEnabled reports whether the pooled SparseR1CS witness solver is enabled.
func FastSolverEnabled() bool {
	return fastSolverEnabled.Load()
}

type scsSolverScratch struct {
	values    []fr.Element
	solved    []bool
	l         []fr.Element
	r         []fr.Element
	o         []fr.Element
	inBig     []*big.Int
	outBig    []*big.Int
	biInputs  []big.Int
	biOutputs []big.Int
	frTmp1    []fr.Element
	frTmp2    []fr.Element
}

var (
	scsScratchMu   sync.Mutex
	scsScratchFree []*scsSolverScratch
)

func getSCSScratch(nbWires, scsUsed int) *scsSolverScratch {
	scsScratchMu.Lock()
	var sc *scsSolverScratch
	if n := len(scsScratchFree); n > 0 {
		sc = scsScratchFree[n-1]
		scsScratchFree[n-1] = nil
		scsScratchFree = scsScratchFree[:n-1]
	}
	scsScratchMu.Unlock()
	if sc == nil {
		sc = &scsSolverScratch{}
	}
	if cap(sc.values) < nbWires {
		sc.values = make([]fr.Element, nbWires)
	} else {
		sc.values = sc.values[:nbWires]
	}
	if cap(sc.solved) < nbWires {
		sc.solved = make([]bool, nbWires)
	} else {
		sc.solved = sc.solved[:nbWires]
	}
	if cap(sc.l) < scsUsed {
		sc.l = make([]fr.Element, scsUsed)
	} else {
		sc.l = sc.l[:scsUsed]
	}
	if cap(sc.r) < scsUsed {
		sc.r = make([]fr.Element, scsUsed)
	} else {
		sc.r = sc.r[:scsUsed]
	}
	if cap(sc.o) < scsUsed {
		sc.o = make([]fr.Element, scsUsed)
	} else {
		sc.o = sc.o[:scsUsed]
	}

	return sc
}

func putSCSScratch(sc *scsSolverScratch) {
	frvec.Clear(sc.values)
	clear(sc.solved)
	frvec.Clear(sc.l)
	frvec.Clear(sc.r)
	frvec.Clear(sc.o)
	clear(sc.frTmp1)
	clear(sc.frTmp2)
	for i := range sc.biInputs {
		sc.biInputs[i].SetUint64(0)
	}
	for i := range sc.biOutputs {
		sc.biOutputs[i].SetUint64(0)
	}
	limit := max(4, runtime.GOMAXPROCS(0))
	scsScratchMu.Lock()
	if len(scsScratchFree) < limit {
		scsScratchFree = append(scsScratchFree, sc)
	}
	scsScratchMu.Unlock()
}

var (
	nativeLookupHintID = csolver.GetHintID(nativelookup.NativeLookupHintPlaceholder)
)

// canFastSolve reports whether spr uses only blueprints supported by our
// zero-allocation pooled SparseR1CS solver.
func canFastSolve(spr *cs.SparseR1CS) bool {
	if spr == nil || spr.Type != constraint.SystemSparseR1CS || len(spr.Logs) > 0 {
		return false
	}
	for _, bp := range spr.Blueprints {
		switch bp.(type) {
		case *constraint.BlueprintSparseR1CAdd[constraint.U64],
			*constraint.BlueprintSparseR1CMul[constraint.U64],
			*constraint.BlueprintSparseR1CBool[constraint.U64],
			*constraint.BlueprintGenericSparseR1C[constraint.U64],
			*constraint.BlueprintBatchInverse[constraint.U64],
			*constraint.BlueprintGenericHint:
			continue
		default:
			return false
		}
	}

	return true
}

// fastSolveSparseR1CS solves spr into pooled scratch buffers (l, r, o) of
// length scsUsed = len(spr.Public) + spr.GetNbConstraints(), avoiding gnark's
// per-call ~12.5 MB allocations and goroutine/channel dispatch overhead.
// Caller MUST call release() after copying l, r, o into wSlab.
func fastSolveSparseR1CS(spr *cs.SparseR1CS, idx *piop.Index, witness fr.Vector, scsUsed int) (l, r, o []fr.Element, release func(), err error) {
	nbPub := len(spr.Public)
	nbWires := nbPub + len(spr.Secret) + spr.NbInternalVariables
	expectedWitness := nbPub + len(spr.Secret)
	if len(witness) != expectedWitness {
		return nil, nil, nil, nil, errors.Errorf("hyperplonk: invalid witness size, got %d, expected %d", len(witness), expectedWitness)
	}
	if scsUsed < nbPub+spr.GetNbConstraints() {
		return nil, nil, nil, nil, errors.New("hyperplonk: scsUsed smaller than constraint system")
	}

	var hintFuncs map[csolver.HintID]csolver.Hint
	var nBitsHintID csolver.HintID
	hasNBits := false
	hasLookup := idx.LookupTableVars > 0
	for hID, hName := range spr.MHintsDependencies {
		if hName == "github.com/consensys/gnark/std/math/bits.nBits" {
			nBitsHintID = hID
			hasNBits = true

			continue
		}
		if hasLookup && hID == nativeLookupHintID {
			continue
		}
		if hintFuncs == nil {
			cfg, cerr := csolver.NewConfig()
			if cerr != nil {
				return nil, nil, nil, nil, cerr
			}
			hintFuncs = cfg.HintFunctions
		}
		if _, ok := hintFuncs[hID]; !ok {
			return nil, nil, nil, nil, errors.Errorf("hyperplonk: solver missing hint %s", hName)
		}
	}

	sc := getSCSScratch(nbWires, scsUsed)
	values := sc.values
	solved := sc.solved
	lOut, rOut, oOut := sc.l, sc.r, sc.o

	copy(values[:expectedWitness], witness)
	for i := range expectedWitness {
		solved[i] = true
	}

	var s0 fr.Element
	if len(values) > 0 {
		s0 = values[0]
	}
	for i := range nbPub {
		lOut[i] = values[i]
		rOut[i] = s0
		oOut[i] = s0
	}

	coeffs := spr.Coefficients
	callData := spr.CallData
	blueprints := spr.Blueprints
	instructions := spr.Instructions
	q := spr.Field()

	valWithCoeff := func(cID, vID uint32) fr.Element {
		switch cID {
		case constraint.CoeffIdZero:
			return fr.Element{}
		case constraint.CoeffIdOne:
			return values[vID]
		case constraint.CoeffIdTwo:
			var res fr.Element
			res.Double(&values[vID])

			return res
		case constraint.CoeffIdMinusOne:
			var res fr.Element
			res.Neg(&values[vID])

			return res
		default:
			var res fr.Element
			res.Mul(&coeffs[cID], &values[vID])

			return res
		}
	}

	readLE := func(cd []uint32) (fr.Element, int) {
		var acc fr.Element
		n := int(cd[0])
		j := 1
		for range n {
			cID, vID := cd[j], cd[j+1]
			j += 2
			if vID == mathMaxUint32 {
				acc.Add(&acc, &coeffs[cID])
			} else if cID != constraint.CoeffIdZero {
				tv := valWithCoeff(cID, vID)
				acc.Add(&acc, &tv)
			}
		}

		return acc, j
	}

	invInPlace := func(v *fr.Element) bool {
		if v.IsZero() {
			return false
		}
		if v.IsOne() {
			return true
		}
		var neg fr.Element
		neg.Neg(v)
		if neg.IsOne() {
			return true
		}
		v.Inverse(v)

		return true
	}

	for _, level := range spr.Levels {
		for _, iID := range level {
			pi := instructions[iID]
			bp := blueprints[pi.BlueprintID]
			cID := pi.ConstraintOffset
			cd := callData[pi.StartCallData:]

			switch bp.(type) {
			case *constraint.BlueprintSparseR1CAdd[constraint.U64]:
				xa, xb, xc := cd[0], cd[1], cd[2]
				a := valWithCoeff(cd[3], xa)
				if cd[4] != constraint.CoeffIdZero {
					b := valWithCoeff(cd[4], xb)
					a.Add(&a, &b)
				}
				if cd[5] != constraint.CoeffIdZero {
					a.Add(&a, &coeffs[cd[5]])
				}
				values[xc] = a
				solved[xc] = true
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xb], values[xc]

			case *constraint.BlueprintSparseR1CMul[constraint.U64]:
				xa, xb, xc := cd[0], cd[1], cd[2]
				m := valWithCoeff(cd[3], xa)
				m.Mul(&m, &values[xb])
				values[xc] = m
				solved[xc] = true
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xb], values[xc]

			case *constraint.BlueprintSparseR1CBool[constraint.U64]:
				xa := cd[0]
				v1 := valWithCoeff(cd[1], xa)
				v2 := valWithCoeff(cd[2], xa)
				v := values[xa]
				v.Mul(&v, &v2).Add(&v, &v1)
				if !v.IsZero() {
					putSCSScratch(sc)

					return nil, nil, nil, nil, errors.Errorf("hyperplonk: boolean constraint %d failed", cID)
				}
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xa], values[0]

			case *constraint.BlueprintGenericSparseR1C[constraint.U64]:
				xa, xb, xc := cd[0], cd[1], cd[2]
				if constraint.CommitmentConstraint(cd[8]) == constraint.NOT {
					ql, qr, qo, qm, qc := cd[3], cd[4], cd[5], cd[6], cd[7]
					switch {
					case !solved[xa]:
						den := valWithCoeff(qm, xb)
						den.Add(&den, &coeffs[ql])
						if !invInPlace(&den) {
							putSCSScratch(sc)

							return nil, nil, nil, nil, constraint.ErrDivideByZero
						}
						num := valWithCoeff(qr, xb)
						v2 := valWithCoeff(qo, xc)
						num.Add(&num, &v2).Add(&num, &coeffs[qc])
						num.Mul(&num, &den).Neg(&num)
						values[xa] = num
						solved[xa] = true
					case !solved[xb]:
						den := valWithCoeff(qm, xa)
						den.Add(&den, &coeffs[qr])
						if !invInPlace(&den) {
							putSCSScratch(sc)

							return nil, nil, nil, nil, constraint.ErrDivideByZero
						}
						num := valWithCoeff(ql, xa)
						v2 := valWithCoeff(qo, xc)
						num.Add(&num, &v2).Add(&num, &coeffs[qc])
						num.Mul(&num, &den).Neg(&num)
						values[xb] = num
						solved[xb] = true
					case !solved[xc]:
						o := valWithCoeff(qm, xa)
						o.Mul(&o, &values[xb])
						l := valWithCoeff(ql, xa)
						r := valWithCoeff(qr, xb)
						o.Add(&o, &l).Add(&o, &r).Add(&o, &coeffs[qc])
						den := coeffs[qo]
						if !invInPlace(&den) {
							putSCSScratch(sc)

							return nil, nil, nil, nil, constraint.ErrDivideByZero
						}
						o.Mul(&o, &den).Neg(&o)
						values[xc] = o
						solved[xc] = true
					default:
						l := valWithCoeff(ql, xa)
						r := valWithCoeff(qr, xb)
						m := valWithCoeff(qm, xa)
						m.Mul(&m, &values[xb])
						o := valWithCoeff(qo, xc)
						t := m
						t.Add(&t, &l).Add(&t, &r).Add(&t, &o).Add(&t, &coeffs[qc])
						if !t.IsZero() {
							putSCSScratch(sc)

							return nil, nil, nil, nil, errors.Errorf("hyperplonk: generic constraint %d not satisfied", cID)
						}
					}
				}
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xb], values[xc]

			case *constraint.BlueprintBatchInverse[constraint.U64]:
				n := int(cd[1])
				if n > 0 {
					if cap(sc.frTmp1) < n {
						sc.frTmp1 = make([]fr.Element, n)
					}
					if cap(sc.frTmp2) < n {
						sc.frTmp2 = make([]fr.Element, n)
					}
					inputs := sc.frTmp1[:n]
					prefix := sc.frTmp2[:n]
					var acc fr.Element
					acc.SetOne()
					j := 2
					for i := range n {
						val, nRead := readLE(cd[j:])
						j += nRead
						inputs[i] = val
						if val.IsZero() {
							prefix[i].SetZero()

							continue
						}
						prefix[i] = acc
						acc.Mul(&acc, &val)
					}
					acc.Inverse(&acc)
					wOff := int(pi.WireOffset)
					for i := n - 1; i >= 0; i-- {
						if inputs[i].IsZero() {
							values[wOff+i].SetZero()
							solved[wOff+i] = true

							continue
						}
						var inv fr.Element
						inv.Mul(&prefix[i], &acc)
						acc.Mul(&acc, &inputs[i])
						values[wOff+i] = inv
						solved[wOff+i] = true
					}
				}

			case *constraint.BlueprintGenericHint:
				hID := csolver.HintID(cd[1])
				if hasLookup && hID == nativeLookupHintID {
					if int(cd[2]) != 2 {
						putSCSScratch(sc)

						return nil, nil, nil, nil, errors.Errorf("nativelookup: expected 2 hint inputs, got %d", cd[2])
					}
					j := 3
					tidFr, n1 := readLE(cd[j:])
					j += n1
					keyFr, n2 := readLE(cd[j:])
					j += n2
					outStart, outEnd := cd[j], cd[j+1]
					if outEnd-outStart != 1 || !tidFr.IsUint64() || !keyFr.IsUint64() {
						putSCSScratch(sc)

						return nil, nil, nil, nil, errors.New("nativelookup: invalid hint arguments")
					}
					valFr, lerr := idx.LookupValueFr(tidFr.Uint64(), keyFr.Uint64())
					if lerr != nil {
						putSCSScratch(sc)

						return nil, nil, nil, nil, lerr
					}
					values[outStart] = valFr
					solved[outStart] = true

					continue
				}
				if hasNBits && hID == nBitsHintID {
					if int(cd[2]) != 1 {
						putSCSScratch(sc)

						return nil, nil, nil, nil, errors.Errorf("nBits: expected 1 input, got %d", cd[2])
					}
					inFr, nRead := readLE(cd[3:])
					j := 3 + nRead
					outStart, outEnd := cd[j], cd[j+1]
					bits := inFr.Bits()
					nb := int(outEnd - outStart)
					for b := range nb {
						word := b >> 6
						if word < len(bits) && ((bits[word]>>uint(b&63))&1) != 0 {
							values[int(outStart)+b] = frOne
						} else {
							values[int(outStart)+b].SetZero()
						}
						solved[int(outStart)+b] = true
					}

					continue
				}
				// Generic big.Int hint fallback using pooled scratch big.Ints.
				fn := hintFuncs[hID]
				nbIn := int(cd[2])
				if cap(sc.biInputs) < nbIn {
					sc.biInputs = make([]big.Int, nbIn)
					sc.inBig = make([]*big.Int, nbIn)
				}
				inputs := sc.inBig[:nbIn]
				j := 3
				for i := range nbIn {
					v, nRead := readLE(cd[j:])
					j += nRead
					inputs[i] = v.BigInt(&sc.biInputs[i])
				}
				outStart, outEnd := cd[j], cd[j+1]
				nbOut := int(outEnd - outStart)
				if cap(sc.biOutputs) < nbOut {
					sc.biOutputs = make([]big.Int, nbOut)
					sc.outBig = make([]*big.Int, nbOut)
				}
				outputs := sc.outBig[:nbOut]
				for i := range nbOut {
					sc.biOutputs[i].SetUint64(0)
					outputs[i] = &sc.biOutputs[i]
				}
				if herr := fn(q, inputs, outputs); herr != nil {
					putSCSScratch(sc)

					return nil, nil, nil, nil, herr
				}
				for i := range nbOut {
					values[int(outStart)+i].SetBigInt(outputs[i])
					solved[int(outStart)+i] = true
				}
			}
		}
	}

	return lOut, rOut, oOut, func() { putSCSScratch(sc) }, nil
}

const mathMaxUint32 = ^uint32(0)
