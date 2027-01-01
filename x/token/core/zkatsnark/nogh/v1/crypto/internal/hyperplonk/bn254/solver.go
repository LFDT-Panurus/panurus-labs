/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"encoding/binary"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	csolver "github.com/consensys/gnark/constraint/solver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
)

var (
	fastSolverEnabled atomic.Bool
	frOne             = fr.One()
	smallMontFr       [256]fr.Element
)

func init() {
	fastSolverEnabled.Store(true)
	for i := range smallMontFr {
		smallMontFr[i].SetUint64(uint64(i))
	}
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

type solverWorkerScratch struct {
	inBig     []*big.Int
	outBig    []*big.Int
	biInputs  []big.Int
	biOutputs []big.Int
	frTmp1    []fr.Element
	frTmp2    []fr.Element
}

func (ws *solverWorkerScratch) wipe() {
	clear(ws.frTmp1)
	clear(ws.frTmp2)
	for i := range ws.biInputs {
		ws.biInputs[i].SetUint64(0)
	}
	for i := range ws.biOutputs {
		ws.biOutputs[i].SetUint64(0)
	}
}

var solverWorkerPool = sync.Pool{
	New: func() any { return &solverWorkerScratch{} },
}

type scsSolverScratch struct {
	values []fr.Element
	solved []bool
	l      []fr.Element
	r      []fr.Element
	o      []fr.Element
	ws     solverWorkerScratch
}

var (
	scsScratchMu   sync.Mutex
	scsScratchFree []*scsSolverScratch
)

func drainSCSScratch() {
	scsScratchMu.Lock()
	clear(scsScratchFree)
	scsScratchFree = nil
	scsScratchMu.Unlock()
}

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

func clearSolverFr(s []fr.Element) {
	if len(s) >= 1<<15 && par.Workers() > 1 {
		par.Range(len(s), 1<<13, func(start, end int) {
			frvec.Clear(s[start:end])
		})

		return
	}
	frvec.Clear(s)
}

func putSCSScratch(sc *scsSolverScratch, lroCleared bool) {
	clearSolverFr(sc.values)
	clear(sc.solved)
	if !lroCleared {
		clearSolverFr(sc.l)
		clearSolverFr(sc.r)
		clearSolverFr(sc.o)
	}
	sc.ws.wipe()
	limit := max(4, runtime.GOMAXPROCS(0))
	scsScratchMu.Lock()
	if len(scsScratchFree) < limit {
		scsScratchFree = append(scsScratchFree, sc)
	}
	scsScratchMu.Unlock()
}

const (
	bpKindAdd uint8 = iota + 1
	bpKindMul
	bpKindBool
	bpKindGeneric
	bpKindBatchInv
	bpKindHint
)

const sha256SplitLimbsHintName = "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets.sha256SplitLimbsHint"

func setFrFromWords(dst *fr.Element, b0, b1, b2, b3 uint64) error {
	if (b1 | b2 | b3) == 0 {
		if b0 < uint64(len(smallMontFr)) {
			*dst = smallMontFr[b0]
		} else {
			dst.SetUint64(b0)
		}

		return nil
	}
	var be [32]byte
	binary.BigEndian.PutUint64(be[0:8], b3)
	binary.BigEndian.PutUint64(be[8:16], b2)
	binary.BigEndian.PutUint64(be[16:24], b1)
	binary.BigEndian.PutUint64(be[24:32], b0)

	return dst.SetBytesCanonical(be[:])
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

// buildPrunedSolverLevels computes a pruned copy of spr.Levels for PairedGate
// indices by reverse-reachability: any bpKindAdd instruction whose output wire
// is never consumed by SlotVar, SynthOps, any non-Add instruction (hints,
// boolean/generic/mul/batchInv checks), or any live downstream bpKindAdd is
// omitted. All satisfaction checks and hint inputs are strictly preserved.
func buildPrunedSolverLevels(spr *cs.SparseR1CS, idx *piop.Index) [][]uint32 {
	if spr == nil || idx == nil || !idx.PairedGate {
		return nil
	}
	nbPub := len(spr.Public)
	nbWires := nbPub + len(spr.Secret) + spr.NbInternalVariables
	if nbWires <= 0 || len(spr.Levels) == 0 {
		return nil
	}

	bpKinds := make([]uint8, len(spr.Blueprints))
	for i, bp := range spr.Blueprints {
		switch bp.(type) {
		case *constraint.BlueprintSparseR1CAdd[constraint.U64]:
			bpKinds[i] = bpKindAdd
		case *constraint.BlueprintSparseR1CMul[constraint.U64]:
			bpKinds[i] = bpKindMul
		case *constraint.BlueprintSparseR1CBool[constraint.U64]:
			bpKinds[i] = bpKindBool
		case *constraint.BlueprintGenericSparseR1C[constraint.U64]:
			bpKinds[i] = bpKindGeneric
		case *constraint.BlueprintBatchInverse[constraint.U64]:
			bpKinds[i] = bpKindBatchInv
		case *constraint.BlueprintGenericHint:
			bpKinds[i] = bpKindHint
		}
	}

	live := make([]bool, nbWires)
	for i := range min(nbPub+len(spr.Secret), nbWires) {
		live[i] = true
	}
	for _, v := range idx.SlotVar {
		if v >= 0 && int(v) < nbWires {
			live[v] = true
		}
	}
	for i := range idx.SynthOps {
		for _, src := range idx.SynthOps[i].Srcs {
			if s := int(src); s >= 0 && s < nbWires {
				live[s] = true
			}
		}
	}

	instructions := spr.Instructions
	callData := spr.CallData
	markLE := func(cd []uint32) int {
		n := int(cd[0])
		j := 1
		for range n {
			cID, vID := cd[j], cd[j+1]
			j += 2
			if vID != mathMaxUint32 && cID != constraint.CoeffIdZero && int(vID) < nbWires {
				live[vID] = true
			}
		}

		return j
	}

	// Mark all variables referenced by non-Add instructions as live roots so
	// every hint input, quadratic/mul gate, and boolean/generic satisfaction
	// check receives identical inputs.
	for _, level := range spr.Levels {
		for _, iID := range level {
			pi := instructions[iID]
			cd := callData[pi.StartCallData:]
			switch bpKinds[pi.BlueprintID] {
			case bpKindAdd:
				// Handled in reverse pass below.
			case bpKindMul:
				if int(cd[0]) < nbWires {
					live[cd[0]] = true
				}
				if int(cd[1]) < nbWires {
					live[cd[1]] = true
				}
				if int(cd[2]) < nbWires {
					live[cd[2]] = true
				}
			case bpKindBool:
				if int(cd[0]) < nbWires {
					live[cd[0]] = true
				}
			case bpKindGeneric:
				if int(cd[0]) < nbWires {
					live[cd[0]] = true
				}
				if int(cd[1]) < nbWires {
					live[cd[1]] = true
				}
				if int(cd[2]) < nbWires {
					live[cd[2]] = true
				}
			case bpKindBatchInv:
				n := int(cd[1])
				j := 2
				for range n {
					j += markLE(cd[j:])
				}
			case bpKindHint:
				nbIn := int(cd[2])
				j := 3
				for range nbIn {
					j += markLE(cd[j:])
				}
			default:
				// Unknown blueprint: abort pruning and use spr.Levels verbatim.
				return nil
			}
		}
	}

	// Reverse topological pass: retain bpKindAdd iff its output wire is live.
	pruned := make([][]uint32, len(spr.Levels))
	nonEmpty := 0
	for li := len(spr.Levels) - 1; li >= 0; li-- {
		level := spr.Levels[li]
		kept := make([]uint32, 0, len(level))
		for k := len(level) - 1; k >= 0; k-- {
			iID := level[k]
			pi := instructions[iID]
			if bpKinds[pi.BlueprintID] != bpKindAdd {
				kept = append(kept, iID)

				continue
			}
			cd := callData[pi.StartCallData:]
			xc := cd[2]
			if int(xc) < nbWires && !live[xc] {
				continue
			}
			if cd[3] != constraint.CoeffIdZero && int(cd[0]) < nbWires {
				live[cd[0]] = true
			}
			if cd[4] != constraint.CoeffIdZero && int(cd[1]) < nbWires {
				live[cd[1]] = true
			}
			kept = append(kept, iID)
		}
		if len(kept) > 0 {
			// Restore original within-level order.
			for a, b := 0, len(kept)-1; a < b; a, b = a+1, b-1 {
				kept[a], kept[b] = kept[b], kept[a]
			}
			pruned[li] = kept
			nonEmpty++
		}
	}
	out := make([][]uint32, 0, nonEmpty)
	for _, level := range pruned {
		if len(level) > 0 {
			out = append(out, level)
		}
	}

	return out
}

// fastSolveSparseR1CSWithValues solves spr into pooled scratch buffers
// (values, l, r, o), avoiding gnark's per-call ~12.5 MB allocations and
// goroutine/channel dispatch overhead. Caller MUST call release(lroCleared)
// after copying the wire values into wSlab.
func fastSolveSparseR1CSWithValues(spr *cs.SparseR1CS, idx *piop.Index, prunedLevels [][]uint32, witness fr.Vector, scsUsed int) (values, l, r, o []fr.Element, release func(lroCleared bool), err error) {
	nbPub := len(spr.Public)
	nbWires := nbPub + len(spr.Secret) + spr.NbInternalVariables
	expectedWitness := nbPub + len(spr.Secret)
	if len(witness) != expectedWitness {
		return nil, nil, nil, nil, nil, errors.Errorf("hyperplonk: invalid witness size, got %d, expected %d", len(witness), expectedWitness)
	}
	if scsUsed < nbPub+spr.GetNbConstraints() {
		return nil, nil, nil, nil, nil, errors.New("hyperplonk: scsUsed smaller than constraint system")
	}

	var hintFuncs map[csolver.HintID]csolver.Hint
	var nBitsHintID csolver.HintID
	var splitLimbsHintID csolver.HintID
	hasNBits := false
	hasSplitLimbs := false
	hasLookup := idx.LookupTableVars > 0
	for hID, hName := range spr.MHintsDependencies {
		if hName == "github.com/consensys/gnark/std/math/bits.nBits" {
			nBitsHintID = hID
			hasNBits = true

			continue
		}
		if hName == sha256SplitLimbsHintName {
			splitLimbsHintID = hID
			hasSplitLimbs = true

			continue
		}
		if hasLookup && hID == nativeLookupHintID {
			continue
		}
		if hintFuncs == nil {
			cfg, cerr := csolver.NewConfig()
			if cerr != nil {
				return nil, nil, nil, nil, nil, cerr
			}
			hintFuncs = cfg.HintFunctions
		}
		if _, ok := hintFuncs[hID]; !ok {
			return nil, nil, nil, nil, nil, errors.Errorf("hyperplonk: solver missing hint %s", hName)
		}
	}

	// Pre-map blueprint IDs to dense uint8 tags to avoid interface type
	// switches on every instruction.
	var bpKindsBuf [16]uint8
	var bpKinds []uint8
	if len(spr.Blueprints) <= len(bpKindsBuf) {
		bpKinds = bpKindsBuf[:len(spr.Blueprints)]
	} else {
		bpKinds = make([]uint8, len(spr.Blueprints))
	}
	for i, bp := range spr.Blueprints {
		switch bp.(type) {
		case *constraint.BlueprintSparseR1CAdd[constraint.U64]:
			bpKinds[i] = bpKindAdd
		case *constraint.BlueprintSparseR1CMul[constraint.U64]:
			bpKinds[i] = bpKindMul
		case *constraint.BlueprintSparseR1CBool[constraint.U64]:
			bpKinds[i] = bpKindBool
		case *constraint.BlueprintGenericSparseR1C[constraint.U64]:
			bpKinds[i] = bpKindGeneric
		case *constraint.BlueprintBatchInverse[constraint.U64]:
			bpKinds[i] = bpKindBatchInv
		case *constraint.BlueprintGenericHint:
			bpKinds[i] = bpKindHint
		}
	}

	skipLRO := idx != nil && idx.PairedGate
	lroLen := scsUsed
	if skipLRO {
		lroLen = 0
	}
	sc := getSCSScratch(nbWires, lroLen)
	values = sc.values
	solved := sc.solved
	lOut, rOut, oOut := sc.l, sc.r, sc.o

	copy(values[:expectedWitness], witness)
	for i := range expectedWitness {
		solved[i] = true
	}

	if !skipLRO {
		var s0 fr.Element
		if len(values) > 0 {
			s0 = values[0]
		}
		for i := range nbPub {
			lOut[i] = values[i]
			rOut[i] = s0
			oOut[i] = s0
		}
	}

	coeffs := spr.Coefficients
	callData := spr.CallData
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

	execInstr := func(iID uint32, getWS func() *solverWorkerScratch) error {
		pi := instructions[iID]
		cID := pi.ConstraintOffset
		cd := callData[pi.StartCallData:]

		switch bpKinds[pi.BlueprintID] {
		case bpKindAdd:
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
			if !skipLRO {
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xb], values[xc]
			}

		case bpKindMul:
			xa, xb, xc := cd[0], cd[1], cd[2]
			m := valWithCoeff(cd[3], xa)
			m.Mul(&m, &values[xb])
			values[xc] = m
			solved[xc] = true
			if !skipLRO {
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xb], values[xc]
			}

		case bpKindBool:
			xa := cd[0]
			v1 := valWithCoeff(cd[1], xa)
			v2 := valWithCoeff(cd[2], xa)
			v := values[xa]
			v.Mul(&v, &v2).Add(&v, &v1)
			if !v.IsZero() {
				return errors.Errorf("hyperplonk: boolean constraint %d failed", cID)
			}
			if !skipLRO {
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xa], values[0]
			}

		case bpKindGeneric:
			xa, xb, xc := cd[0], cd[1], cd[2]
			if constraint.CommitmentConstraint(cd[8]) == constraint.NOT {
				ql, qr, qo, qm, qc := cd[3], cd[4], cd[5], cd[6], cd[7]
				switch {
				case !solved[xa]:
					den := valWithCoeff(qm, xb)
					den.Add(&den, &coeffs[ql])
					if !invInPlace(&den) {
						return constraint.ErrDivideByZero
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
						return constraint.ErrDivideByZero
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
						return constraint.ErrDivideByZero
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
						return errors.Errorf("hyperplonk: generic constraint %d not satisfied", cID)
					}
				}
			}
			if !skipLRO {
				row := nbPub + int(cID)
				lOut[row], rOut[row], oOut[row] = values[xa], values[xb], values[xc]
			}

		case bpKindBatchInv:
			n := int(cd[1])
			if n > 0 {
				ws := getWS()
				if cap(ws.frTmp1) < n {
					ws.frTmp1 = make([]fr.Element, n)
				}
				if cap(ws.frTmp2) < n {
					ws.frTmp2 = make([]fr.Element, n)
				}
				inputs := ws.frTmp1[:n]
				prefix := ws.frTmp2[:n]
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

		case bpKindHint:
			hID := csolver.HintID(cd[1])
			if hasLookup && hID == nativeLookupHintID {
				if int(cd[2]) != 2 {
					return errors.Errorf("nativelookup: expected 2 hint inputs, got %d", cd[2])
				}
				j := 3
				tidFr, n1 := readLE(cd[j:])
				j += n1
				keyFr, n2 := readLE(cd[j:])
				j += n2
				outStart, outEnd := cd[j], cd[j+1]
				tidBits := tidFr.Bits()
				keyBits := keyFr.Bits()
				if outEnd-outStart != 1 || (tidBits[1]|tidBits[2]|tidBits[3]) != 0 || (keyBits[1]|keyBits[2]|keyBits[3]) != 0 {
					return errors.New("nativelookup: invalid hint arguments")
				}
				valFr, lerr := idx.LookupValueFr(tidBits[0], keyBits[0])
				if lerr != nil {
					return lerr
				}
				values[outStart] = valFr
				solved[outStart] = true

				return nil
			}
			if hasNBits && hID == nBitsHintID {
				if int(cd[2]) != 1 {
					return errors.Errorf("nBits: expected 1 input, got %d", cd[2])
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

				return nil
			}
			if hasSplitLimbs && hID == splitLimbsHintID {
				nbIn := int(cd[2])
				if nbIn < 2 {
					return errors.Errorf("sha256SplitLimbsHint: expected at least 2 inputs, got %d", nbIn)
				}
				nbLimbs := nbIn - 1
				j := 3
				in0Fr, n0 := readLE(cd[j:])
				j += n0
				var widthsBuf [16]uint
				var widths []uint
				if nbLimbs <= len(widthsBuf) {
					widths = widthsBuf[:nbLimbs]
				} else {
					widths = make([]uint, nbLimbs)
				}
				allLE64 := true
				for i := range nbLimbs {
					wFr, nw := readLE(cd[j:])
					j += nw
					wb := wFr.Bits()
					if (wb[1]|wb[2]|wb[3]) != 0 || wb[0] > 64 {
						allLE64 = false
					} else {
						widths[i] = uint(wb[0])
					}
				}
				outStart, outEnd := cd[j], cd[j+1]
				nbOut := int(outEnd - outStart)
				if nbOut != nbLimbs && nbOut != nbLimbs+1 {
					return errors.Errorf("sha256SplitLimbsHint: expected %d or %d outputs, got %d", nbLimbs, nbLimbs+1, nbOut)
				}
				if allLE64 {
					b := in0Fr.Bits()
					b0, b1, b2, b3 := b[0], b[1], b[2], b[3]
					for i := range nbLimbs {
						w := widths[i]
						var limb uint64
						switch {
						case w == 0:
							limb = 0
						case w < 64:
							limb = b0 & ((uint64(1) << w) - 1)
							b0 = (b0 >> w) | (b1 << (64 - w))
							b1 = (b1 >> w) | (b2 << (64 - w))
							b2 = (b2 >> w) | (b3 << (64 - w))
							b3 >>= w
						default: // w == 64
							limb = b0
							b0, b1, b2, b3 = b1, b2, b3, 0
						}
						if limb < uint64(len(smallMontFr)) {
							values[int(outStart)+i] = smallMontFr[limb]
						} else {
							values[int(outStart)+i].SetUint64(limb)
						}
						solved[int(outStart)+i] = true
					}
					if nbOut == nbLimbs+1 {
						if serr := setFrFromWords(&values[int(outStart)+nbLimbs], b0, b1, b2, b3); serr != nil {
							return serr
						}
						solved[int(outStart)+nbLimbs] = true
					} else if (b0 | b1 | b2 | b3) != 0 {
						return errors.Errorf("sha256SplitLimbsHint: non-zero remainder 0x%x%016x", b1, b0)
					}

					return nil
				}
				// Rare width > 64 fallback: load generic hint registry locally
				// (avoid mutating outer hintFuncs from parallel workers).
				cfg, cerr := csolver.NewConfig()
				if cerr != nil {
					return cerr
				}
				fn := cfg.HintFunctions[hID]
				if fn == nil {
					return errors.Errorf("hyperplonk: solver missing hint %d", hID)
				}
				ws := getWS()
				if cap(ws.biInputs) < nbIn {
					ws.biInputs = make([]big.Int, nbIn)
					ws.inBig = make([]*big.Int, nbIn)
				}
				inputs := ws.inBig[:nbIn]
				j = 3
				for i := range nbIn {
					v, nRead := readLE(cd[j:])
					j += nRead
					inputs[i] = v.BigInt(&ws.biInputs[i])
				}
				if cap(ws.biOutputs) < nbOut {
					ws.biOutputs = make([]big.Int, nbOut)
					ws.outBig = make([]*big.Int, nbOut)
				}
				outputs := ws.outBig[:nbOut]
				for i := range nbOut {
					ws.biOutputs[i].SetUint64(0)
					outputs[i] = &ws.biOutputs[i]
				}
				if herr := fn(q, inputs, outputs); herr != nil {
					return herr
				}
				for i := range nbOut {
					values[int(outStart)+i].SetBigInt(outputs[i])
					solved[int(outStart)+i] = true
				}

				return nil
			}
			// Generic big.Int hint fallback using pooled scratch big.Ints.
			fn := hintFuncs[hID]
			ws := getWS()
			nbIn := int(cd[2])
			if cap(ws.biInputs) < nbIn {
				ws.biInputs = make([]big.Int, nbIn)
				ws.inBig = make([]*big.Int, nbIn)
			}
			inputs := ws.inBig[:nbIn]
			j := 3
			for i := range nbIn {
				v, nRead := readLE(cd[j:])
				j += nRead
				inputs[i] = v.BigInt(&ws.biInputs[i])
			}
			outStart, outEnd := cd[j], cd[j+1]
			nbOut := int(outEnd - outStart)
			if cap(ws.biOutputs) < nbOut {
				ws.biOutputs = make([]big.Int, nbOut)
				ws.outBig = make([]*big.Int, nbOut)
			}
			outputs := ws.outBig[:nbOut]
			for i := range nbOut {
				ws.biOutputs[i].SetUint64(0)
				outputs[i] = &ws.biOutputs[i]
			}
			if herr := fn(q, inputs, outputs); herr != nil {
				return herr
			}
			for i := range nbOut {
				values[int(outStart)+i].SetBigInt(outputs[i])
				solved[int(outStart)+i] = true
			}
		}

		return nil
	}

	serialWS := func() *solverWorkerScratch { return &sc.ws }
	levels := spr.Levels
	if skipLRO && prunedLevels != nil {
		levels = prunedLevels
	}
	for _, level := range levels {
		if len(level) >= 256 && par.Workers() > 1 {
			var errMu sync.Mutex
			var firstErr error
			var hasErr atomic.Bool
			par.Range(len(level), 64, func(start, end int) {
				var ws *solverWorkerScratch
				getWS := func() *solverWorkerScratch {
					if ws == nil {
						ws = solverWorkerPool.Get().(*solverWorkerScratch)
					}

					return ws
				}
				defer func() {
					if ws != nil {
						ws.wipe()
						solverWorkerPool.Put(ws)
					}
				}()
				for k := start; k < end; k++ {
					if hasErr.Load() {
						return
					}
					if ierr := execInstr(level[k], getWS); ierr != nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = ierr
							hasErr.Store(true)
						}
						errMu.Unlock()

						return
					}
				}
			})
			if firstErr != nil {
				putSCSScratch(sc, false)

				return nil, nil, nil, nil, nil, firstErr
			}

			continue
		}
		for _, iID := range level {
			if ierr := execInstr(iID, serialWS); ierr != nil {
				putSCSScratch(sc, false)

				return nil, nil, nil, nil, nil, ierr
			}
		}
	}

	return values, lOut, rOut, oOut, func(lroCleared bool) { putSCSScratch(sc, lroCleared) }, nil
}

// extractWireValuesFromSolution reconstructs the flat wire-value slice from a
// gnark SparseR1CSSolution (L, R, O) when the generic fallback solver is used
// on a PairedGate index.
func extractWireValuesFromSolution(spr *cs.SparseR1CS, full fr.Vector, sol *cs.SparseR1CSSolution) []fr.Element {
	nbPub := len(spr.Public)
	nbWires := max(nbPub+len(spr.Secret)+spr.NbInternalVariables, 1)
	vals := make([]fr.Element, nbWires)
	copy(vals, full)
	j := nbPub
	it := spr.GetSparseR1CIterator()
	for c := it.Next(); c != nil; c = it.Next() {
		if int(c.XA) < nbWires {
			vals[c.XA] = sol.L[j]
		}
		if int(c.XB) < nbWires {
			vals[c.XB] = sol.R[j]
		}
		if int(c.XC) < nbWires {
			vals[c.XC] = sol.O[j]
		}
		j++
	}

	return vals
}

const mathMaxUint32 = ^uint32(0)
