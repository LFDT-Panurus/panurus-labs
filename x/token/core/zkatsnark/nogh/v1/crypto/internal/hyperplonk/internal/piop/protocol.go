/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"runtime"
	"sync"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/grandprod"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/permcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
)

// The interactive protocol, in the "commit, blindly interact, prove" form
// (package cbip; ePrint 2026/2880 §3; docs/hyperplonk/ZK-SECURITY.md, step 2).
//
// run is the single description of the protocol. Prover and verifier both
// execute it, each through its side: where the prover computes a message and
// masks it, the verifier reads the masked message and turns it into an affine
// map of the pad. Both therefore draw the same challenges and consume the
// same pad coordinates in the same order.
//
//	gate identity     zerocheck of the gate polynomial (degree 3, times eq)
//	wiring identity   β, γ; the two products Π(γ + s_id + β·w) and
//	                  Π(γ + s_σ + β·w) are equal (layered sumcheck, grandprod)
//	linearization     the products of masked values that the layers checked
//	                  become two linear constraints
//
// What the verifier ends up with: evaluation claims on the committed
// polynomials (values sent in clear) and linear constraints on the pad.

// ErrProofShape is returned for a proof whose parts have the wrong lengths.
var ErrProofShape = errors.New("hyperplonk: proof has the wrong shape")

// side is what differs between prover and verifier.
type side interface {
	// sumcheck runs k masked rounds. The prover folds its tables; the
	// verifier advances the claim. rounds is written by the prover and read
	// by the verifier.
	sumcheck(tr sumcheck.Challenger, tape *cbip.Tape, phase phase, k int, rounds *[][]fr.Element) ([]fr.Element, error)
	// send handles one masked message: the prover computes and masks it,
	// the verifier unmasks it into a map. id says which value it is.
	send(tape *cbip.Tape, id msg, slot *fr.Element)
	// reveal handles one value sent in clear.
	reveal(id msg, slot *fr.Element)
	// step lets each side update its state at fixed points of the protocol.
	step(tr sumcheck.Challenger, tape *cbip.Tape, id event, x fr.Element) error
}

type phase int

const (
	phaseGate phase = iota
	phaseLayer
)

type msg int

const (
	msgRoot1 msg = iota
	msgRoot2
	msgL1
	msgR1
	msgL2
	msgR2
	msgP1
	msgP2
	msgGateEval                               // + index 0..7
	msgQcpEval  = msgGateEval + 8             // + index 0..MaxCommitments-1
	msgBEval    = msgQcpEval + MaxCommitments // + index 0..MaxCommitments-1
)

type event int

const (
	evGateStart   event = iota // x unused; zerocheck challenges drawn before
	evGateEnd                  // after the gate evaluations were revealed
	evWiringStart              // after β, γ
	evRoots                    // after both roots were sent
	evLayerStart               // x = λ
	evLayerValues              // after the six layer values were sent
	evLayerEnd                 // x = t
	evWiringEnd                // after w(q), s_σ(q) were revealed
)

func run(tr sumcheck.Challenger, tape *cbip.Tape, numVars int, proof *Proof, s side) error {
	d := numVars + 2
	tableVars := 0
	if v, ok := s.(*verifierSide); ok {
		tableVars = v.lookupTableVars
		if len(proof.Gate) != numVars || len(proof.Layers) != d {
			return ErrProofShape
		}
		for i, l := range proof.Layers {
			if len(l.Rounds) != i {
				return ErrProofShape
			}
		}
		v.numVars, v.size = numVars, tape.Size()
		v.proof = proof
		needLin := d + 6
		needMult := 2 * d
		needClaims := 12 + 3*len(v.bChals)
		if tableVars > 0 {
			needLin += numVars + tableVars + 4
			needMult += 2 + 3*numVars + 3*tableVars
			needClaims += 8
		}
		if cap(v.cs.Linear) < needLin {
			v.cs.Linear = make([]cbip.Affine, 0, needLin)
		} else {
			v.cs.Linear = v.cs.Linear[:0]
		}
		if cap(v.cs.Mult) < needMult {
			v.cs.Mult = make([][3]cbip.Affine, 0, needMult)
		} else {
			v.cs.Mult = v.cs.Mult[:0]
		}
		if cap(v.claims) < needClaims {
			v.claims = make([]Claim, 0, needClaims)
		} else {
			v.claims = v.claims[:0]
		}
		if cap(v.zBuf) < d {
			v.zBuf = make([]fr.Element, 0, d)
		} else {
			v.zBuf = v.zBuf[:0]
		}
		if cap(v.gateRBuf) < numVars {
			v.gateRBuf = make([]fr.Element, numVars)
		}
		if cap(v.layerRBuf) < d {
			v.layerRBuf = make([]fr.Element, d)
		}
	} else {
		if p, ok := s.(*proverSide); ok {
			tableVars = p.idx.LookupTableVars
		}
		proof.Layers = make([]Layer, d)
	}

	// --- gate identity
	var tau []fr.Element
	if v, ok := s.(*verifierSide); ok && numVars <= len(v.tauBuf) {
		tau = v.tauBuf[:numVars]
	} else {
		tau = make([]fr.Element, numVars)
	}
	for i := range tau {
		tau[i] = tr.Challenge("gate/tau")
	}
	setPoint(s, tau)
	if err := s.step(tr, tape, evGateStart, fr.Element{}); err != nil {
		return err
	}
	r, err := s.sumcheck(tr, tape, phaseGate, numVars, &proof.Gate)
	if err != nil {
		return err
	}
	setPoint(s, r)
	for i := range proof.GateEvals {
		s.reveal(msgGateEval+msg(i), &proof.GateEvals[i])
	}
	tr.AppendElements("gate/evals", proof.GateEvals[:]...)
	if len(proof.QcpEvals) > 0 {
		for d := range proof.QcpEvals {
			s.reveal(msgQcpEval+msg(d), &proof.QcpEvals[d])
			s.reveal(msgBEval+msg(d), &proof.BEvals[d])
		}
		tr.AppendElements("gate/qcp_evals", proof.QcpEvals...)
		tr.AppendElements("gate/b_evals", proof.BEvals...)
	}
	if proof.PairedGateEvals != nil {
		for d := range 4 {
			s.reveal(msgQcpEval+msg(d), &proof.PairedGateEvals[d])
			s.reveal(msgBEval+msg(d), &proof.PairedGateEvals[4+d])
		}
		tr.AppendElements("gate/paired_evals", proof.PairedGateEvals[:]...)
	}
	if err := s.step(tr, tape, evGateEnd, fr.Element{}); err != nil {
		return err
	}

	// --- wiring identity
	beta := tr.Challenge("wiring/beta")
	gamma := tr.Challenge("wiring/gamma")
	bg := [2]fr.Element{beta, gamma}
	setPoint(s, bg[:])
	if err := s.step(tr, tape, evWiringStart, fr.Element{}); err != nil {
		return err
	}
	s.send(tape, msgRoot1, &proof.Roots[0])
	s.send(tape, msgRoot2, &proof.Roots[1])
	tr.AppendElements("wiring/roots", proof.Roots[:]...)
	if err := s.step(tr, tape, evRoots, fr.Element{}); err != nil {
		return err
	}
	for i := range d {
		lambda := tr.Challenge("wiring/lambda")
		if err := s.step(tr, tape, evLayerStart, lambda); err != nil {
			return err
		}
		l := &proof.Layers[i]
		r, err := s.sumcheck(tr, tape, phaseLayer, i, &l.Rounds)
		if err != nil {
			return err
		}
		setPoint(s, r)
		if p, ok := s.(*proverSide); ok {
			p.layerValues()
		}
		for k := range l.Vals {
			s.send(tape, msgL1+msg(k), &l.Vals[k])
		}
		tr.AppendElements("wiring/layer", l.Vals[:]...)
		if err := s.step(tr, tape, evLayerValues, lambda); err != nil {
			return err
		}
		t := tr.Challenge("wiring/t")
		if err := s.step(tr, tape, evLayerEnd, t); err != nil {
			return err
		}
	}
	s.reveal(msgRoot1, &proof.WAt)     // w(q)
	s.reveal(msgRoot2, &proof.SigmaAt) // s_σ(q)
	wEvals := [2]fr.Element{proof.WAt, proof.SigmaAt}
	tr.AppendElements("wiring/evals", wEvals[:]...)
	if err := s.step(tr, tape, evWiringEnd, fr.Element{}); err != nil {
		return err
	}

	// --- native LogUp-GKR lookup identity (optional)
	if tableVars > 0 {
		switch x := s.(type) {
		case *proverSide:
			err = x.runLookup(tr, tape, proof)
		case *verifierSide:
			err = x.runLookup(tr, tape, proof)
		}
		if err != nil {
			return err
		}
	}

	// --- linearization of the layer products
	switch x := s.(type) {
	case *proverSide:
		proof.Lin, err = cbip.ProveLinearization(tr, tape, x.mult[0], x.mult[1], x.mult[2])
	case *verifierSide:
		err = cbip.VerifyLinearization(tr, tape, &x.cs, proof.Lin)
	}
	if err != nil {
		return err
	}
	if tape.Err() != nil {
		return tape.Err()
	}
	if tape.Used() != tape.Size() {
		return errors.New("hyperplonk: pad size does not match the protocol")
	}

	return nil
}

func setPoint(s side, p []fr.Element) {
	switch x := s.(type) {
	case *proverSide:
		x.point = p
	case *verifierSide:
		x.point = p
	}
}

// ---------------------------------------------------------------------------
// prover

type proverScratch struct {
	buf []fr.Element
	pad []fr.Element
}

var (
	proverScratchPool = sync.Pool{
		New: func() any { return &proverScratch{} },
	}
	// Retain up to 2 large proverScratch slabs (>= 32 MB) across GC cycles so
	// consecutive large-circuit proofs do not re-allocate 400+ MB per proof.
	largeScratchMu sync.Mutex
	largeScratches []*proverScratch
)

const (
	minRetainScratchLen = 1 << 20 // 32 MB
	maxMultiScratchLen  = 2 << 20 // 64 MB: retain up to GOMAXPROCS slabs for parallel callers
)

func getProverScratch(need int) *proverScratch {
	if need >= minRetainScratchLen {
		largeScratchMu.Lock()
		if n := len(largeScratches); n > 0 {
			ps := largeScratches[n-1]
			largeScratches[n-1] = nil
			largeScratches = largeScratches[:n-1]
			largeScratchMu.Unlock()

			return ps
		}
		largeScratchMu.Unlock()
	}

	return proverScratchPool.Get().(*proverScratch)
}

func putProverScratch(ps *proverScratch) {
	if cap(ps.buf) >= minRetainScratchLen {
		limit := 2
		if cap(ps.buf) <= maxMultiScratchLen {
			limit = max(2, runtime.GOMAXPROCS(0))
		}
		largeScratchMu.Lock()
		if len(largeScratches) < limit {
			largeScratches = append(largeScratches, ps)
			largeScratchMu.Unlock()

			return
		}
		largeScratchMu.Unlock()
	}
	proverScratchPool.Put(ps)
}

// DrainProverPools releases large PIOP prover scratch slabs retained across GC
// cycles so verifier-only processes do not pin hundreds of megabytes of prover
// buffers in Go's live heap.
func DrainProverPools() {
	largeScratchMu.Lock()
	clear(largeScratches)
	largeScratches = nil
	largeScratchMu.Unlock()
}

type proverSide struct {
	idx    *Index
	w      polynomial.MultiLin
	public []fr.Element
	bComms []BCommitment
	bChals []fr.Element
	buf    []fr.Element // pooled scratch buffer of length (26+2*D)*n
	point  []fr.Element // last challenge vector handed over by run

	tables         []polynomial.MultiLin // tables of the sumcheck in progress
	tablesBuf      [10]polynomial.MultiLin
	tQcp           []polynomial.MultiLin
	tB             []polynomial.MultiLin
	tQcpBuf        [MaxCommitments]polynomial.MultiLin
	tBBuf          [MaxCommitments]polynomial.MultiLin
	g              sumcheck.Gate
	gateTau        []fr.Element
	gateGruen      bool
	layerGruen     bool
	layerClaim     fr.Element
	v1Claim        fr.Element
	v2Claim        fr.Element
	zBuf           [32]fr.Element
	pointBuf       [32]fr.Element
	layerRoundsBuf [][]fr.Element
	layerRoundsOff int
	layerEvalsBuf  []fr.Element
	layerEvalsOff  int

	beta, gamma  fr.Element
	trees        [2][]polynomial.MultiLin
	layer        int
	z            []fr.Element // point of the current layer claim
	vals         [6]fr.Element
	mult         [3][]fr.Element // factor values of the products: l, r, l·r
	layerBuf     []fr.Element    // reusable scratch for [eq, l1, r1, l2, r2] across layers
	l2Scaled     bool
	layerScale   fr.Element
	layerHalvesP bool
	lambdaInv    fr.Element
	root2Val     fr.Element
	hasRoot2     bool
	qcPatches    []qcPatch
	qcPatchesBuf [16]qcPatch

	cheat cheat // tests only
}

type qcPatch struct {
	row   int
	delta fr.Element
}

// cheat selects a deviation of the prover, for tests. Each one targets a
// single check of the verifier.
type cheat int

const (
	//lint:ignore U1000 the zero value, named for the tests
	honest cheat = iota
	// cheatSameTree: the first product tree is built from the second
	// table. Products are trivially equal; the first tree's leaves are not
	// γ + s_id + β·w.
	cheatSameTree1
	// the same with the roles exchanged
	cheatSameTree2
	// cheatRoot: the second product is reported equal to the first although
	// it is not; everything else is honest.
	cheatRoot
	// cheatRootAndProduct: as cheatRoot, and at the root layer the second
	// product l₂·r₂ is reported as the false root, so that the layer's
	// linear check holds and only the product itself is wrong.
	cheatRootAndProduct
)

var twoInvFr = func() fr.Element {
	var x fr.Element
	x.SetUint64(2)
	x.Inverse(&x)

	return x
}()

// buildEqSuffixes fills buf[:(1<<k)-1] with suffix equality tables for z[0..k-1]:
// out[j] has length 1<<(k-1-j) and equals eq(z[j+1:], ·).
// For large k it builds up to length B = 2048 serially and then expands all
// remaining levels in a single L2-resident par.Range barrier.
func buildEqSuffixes(out [][]fr.Element, buf []fr.Element, z []fr.Element) {
	k := len(z)
	if k == 0 {
		return
	}
	buf[0].SetOne()
	out[k-1] = buf[0:1:1]
	off := 1
	for j := k - 2; j >= 0; j-- {
		sz := 1 << (k - 1 - j)
		out[j] = buf[off : off+sz : off+sz]
		off += sz
	}

	const baseLog = 11 // B = 2048 elements (64 KiB)
	const baseLen = 1 << baseLog
	jBase := 0
	if k > baseLog+1 && par.Workers() > 1 {
		jBase = k - 1 - baseLog
	}

	var t fr.Element
	for j := k - 2; j >= jBase; j-- {
		prev := out[j+1]
		cur := out[j]
		m := len(prev)
		zi := &z[j+1]
		if m >= 8 {
			frvec.EqLevelSplit(cur, prev, zi)
		} else {
			for x := range m {
				t.Mul(&prev[x], zi)
				cur[x].Sub(&prev[x], &t)
				cur[x+m] = t
			}
		}
	}
	if jBase == 0 {
		return
	}

	// Expand levels jBase-1 down to 0 in a single barrier: every [start, end)
	// slice of each baseLen-sized block is independent across workers and stays
	// L2-resident (max 128 KiB per worker at k=18).
	par.Range(baseLen, 64, func(start, end int) {
		for j := jBase - 1; j >= 0; j-- {
			prev := out[j+1]
			cur := out[j]
			m := len(prev)
			zi := &z[j+1]
			for blkOff := 0; blkOff < m; blkOff += baseLen {
				s := blkOff + start
				e := blkOff + end
				frvec.EqLevelSplitRange(cur[s:e], cur[m+s:m+e], prev[s:e], zi)
			}
		}
	})
}

func (p *proverSide) sumcheck(tr sumcheck.Challenger, tape *cbip.Tape, ph phase, k int, rounds *[][]fr.Element) ([]fr.Element, error) {
	if ph == phaseGate && p.gateGruen && k > 0 {
		var r []fr.Element
		*rounds, r = p.proveGateGruen(tr, tape, k)

		return r, tape.Err()
	}
	if ph == phaseLayer && p.layerGruen && k > 0 {
		var r []fr.Element
		*rounds, r = p.proveLayerGruen(tr, tape, k)

		return r, tape.Err()
	}
	var r []fr.Element
	*rounds, r = cbip.ProveRounds(tr, tape, p.tables, p.g, k)

	return r, tape.Err()
}

func evalGateGruenSlow(
	tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC []fr.Element,
	tQcp, tBd []polynomial.MultiLin,
	eqRem []fr.Element,
	half int,
	needSum0 bool,
) (sum0, sum1, sum2, sumInf fr.Element) {
	numComms := len(tQcp)
	evalGateRange := func(start, end int) (l0, l1, l2, lInf fr.Element) {
		var dQL, dQR, dQM, dQO, dQCPi, dA, dB, dC fr.Element
		var vQL2, vQR2, vQM2, vQO2, vQCPi2, vA2, vB2, vC2 fr.Element
		var res, tmp fr.Element
		if numComms == 0 {
			if !needSum0 {
				l1, l2, lInf = frvec.GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, start, end, half)

				return l0, l1, l2, lInf
			}
			for b := start; b < end; b++ {
				bh := b + half
				eq := &eqRem[b]

				// X = 1
				res.Mul(&tQM[bh], &tB[bh]).Add(&res, &tQL[bh]).Mul(&res, &tA[bh])
				tmp.Mul(&tQR[bh], &tB[bh])
				res.Add(&res, &tmp)
				tmp.Mul(&tQO[bh], &tC[bh])
				res.Add(&res, &tmp).Add(&res, &tQCPi[bh]).Mul(&res, eq)
				l1.Add(&l1, &res)

				// diffs
				dQL.Sub(&tQL[bh], &tQL[b])
				dQR.Sub(&tQR[bh], &tQR[b])
				dQM.Sub(&tQM[bh], &tQM[b])
				dQO.Sub(&tQO[bh], &tQO[b])
				dQCPi.Sub(&tQCPi[bh], &tQCPi[b])
				dA.Sub(&tA[bh], &tA[b])
				dB.Sub(&tB[bh], &tB[b])
				dC.Sub(&tC[bh], &tC[b])

				// X = 2
				vQL2.Add(&tQL[bh], &dQL)
				vQR2.Add(&tQR[bh], &dQR)
				vQM2.Add(&tQM[bh], &dQM)
				vQO2.Add(&tQO[bh], &dQO)
				vQCPi2.Add(&tQCPi[bh], &dQCPi)
				vA2.Add(&tA[bh], &dA)
				vB2.Add(&tB[bh], &dB)
				vC2.Add(&tC[bh], &dC)
				res.Mul(&vQM2, &vB2).Add(&res, &vQL2).Mul(&res, &vA2)
				tmp.Mul(&vQR2, &vB2)
				res.Add(&res, &tmp)
				tmp.Mul(&vQO2, &vC2)
				res.Add(&res, &tmp).Add(&res, &vQCPi2).Mul(&res, eq)
				l2.Add(&l2, &res)

				// X = ∞ (leading X³ coeff is solely dQM * dA * dB)
				res.Mul(&dQM, &dA).Mul(&res, &dB).Mul(&res, eq)
				lInf.Add(&lInf, &res)

				if needSum0 {
					res.Mul(&tQM[b], &tB[b]).Add(&res, &tQL[b]).Mul(&res, &tA[b])
					tmp.Mul(&tQR[b], &tB[b])
					res.Add(&res, &tmp)
					tmp.Mul(&tQO[b], &tC[b])
					res.Add(&res, &tmp).Add(&res, &tQCPi[b]).Mul(&res, eq)
					l0.Add(&l0, &res)
				}
			}

			return l0, l1, l2, lInf
		}

		var dQcp, dBVal, vQcp2, vBVal2 fr.Element
		for b := start; b < end; b++ {
			bh := b + half
			eq := &eqRem[b]

			// X = 1
			res.Mul(&tQM[bh], &tB[bh]).Add(&res, &tQL[bh]).Mul(&res, &tA[bh])
			tmp.Mul(&tQR[bh], &tB[bh])
			res.Add(&res, &tmp)
			tmp.Mul(&tQO[bh], &tC[bh])
			res.Add(&res, &tmp).Add(&res, &tQCPi[bh])
			for d := range numComms {
				tmp.Mul(&tQcp[d][bh], &tBd[d][bh])
				res.Add(&res, &tmp)
			}
			res.Mul(&res, eq)
			l1.Add(&l1, &res)

			// diffs
			dQL.Sub(&tQL[bh], &tQL[b])
			dQR.Sub(&tQR[bh], &tQR[b])
			dQM.Sub(&tQM[bh], &tQM[b])
			dQO.Sub(&tQO[bh], &tQO[b])
			dQCPi.Sub(&tQCPi[bh], &tQCPi[b])
			dA.Sub(&tA[bh], &tA[b])
			dB.Sub(&tB[bh], &tB[b])
			dC.Sub(&tC[bh], &tC[b])

			// X = 2
			vQL2.Add(&tQL[bh], &dQL)
			vQR2.Add(&tQR[bh], &dQR)
			vQM2.Add(&tQM[bh], &dQM)
			vQO2.Add(&tQO[bh], &dQO)
			vQCPi2.Add(&tQCPi[bh], &dQCPi)
			vA2.Add(&tA[bh], &dA)
			vB2.Add(&tB[bh], &dB)
			vC2.Add(&tC[bh], &dC)
			res.Mul(&vQM2, &vB2).Add(&res, &vQL2).Mul(&res, &vA2)
			tmp.Mul(&vQR2, &vB2)
			res.Add(&res, &tmp)
			tmp.Mul(&vQO2, &vC2)
			res.Add(&res, &tmp).Add(&res, &vQCPi2)
			for d := range numComms {
				dQcp.Sub(&tQcp[d][bh], &tQcp[d][b])
				dBVal.Sub(&tBd[d][bh], &tBd[d][b])
				vQcp2.Add(&tQcp[d][bh], &dQcp)
				vBVal2.Add(&tBd[d][bh], &dBVal)
				tmp.Mul(&vQcp2, &vBVal2)
				res.Add(&res, &tmp)
			}
			res.Mul(&res, eq)
			l2.Add(&l2, &res)

			// X = ∞ (q_cp,d · B_d has degree 2, so leading X³ coeff is still solely dQM * dA * dB)
			res.Mul(&dQM, &dA).Mul(&res, &dB).Mul(&res, eq)
			lInf.Add(&lInf, &res)

			if needSum0 {
				res.Mul(&tQM[b], &tB[b]).Add(&res, &tQL[b]).Mul(&res, &tA[b])
				tmp.Mul(&tQR[b], &tB[b])
				res.Add(&res, &tmp)
				tmp.Mul(&tQO[b], &tC[b])
				res.Add(&res, &tmp).Add(&res, &tQCPi[b])
				for d := range numComms {
					tmp.Mul(&tQcp[d][b], &tBd[d][b])
					res.Add(&res, &tmp)
				}
				res.Mul(&res, eq)
				l0.Add(&l0, &res)
			}
		}

		return l0, l1, l2, lInf
	}

	if half < 2*4096 || par.Workers() <= 1 {
		return evalGateRange(0, half)
	}
	var mu sync.Mutex
	par.Range(half, 4096, func(start, end int) {
		l0, l1, l2, lInf := evalGateRange(start, end)
		mu.Lock()
		sum0.Add(&sum0, &l0)
		sum1.Add(&sum1, &l1)
		sum2.Add(&sum2, &l2)
		sumInf.Add(&sumInf, &lInf)
		mu.Unlock()
	})

	return sum0, sum1, sum2, sumInf
}

// proveGateGruen runs the gate zerocheck using Gruen's trick (ePrint 2024/108):
// factoring eq(τ_j, X) out of s(X) = eq(τ_j, X)·h(X) lowers the inner degree to
// 3, with leading X³ coefficient solely dqM·da·db (15 muls/row instead of 24),
// and avoids materializing or folding a full-size eq table.
func (p *proverSide) proveGateGruen(tr sumcheck.Challenger, tape *cbip.Tape, k int) ([][]fr.Element, []fr.Element) {
	n := 1 << k
	numComms := len(p.tQcp)
	foldedEnd := (4 + numComms) * n
	var sufArr [32][]fr.Element
	var suffixes [][]fr.Element
	if k <= len(sufArr) {
		suffixes = sufArr[:k]
	} else {
		suffixes = make([][]fr.Element, k)
	}
	buildEqSuffixes(suffixes, p.buf[foldedEnd:foldedEnd+n], p.gateTau)

	rounds := make([][]fr.Element, k)
	var point []fr.Element
	if k <= len(p.pointBuf) {
		point = p.pointBuf[:k]
	} else {
		point = make([]fr.Element, k)
	}
	evalsFlat := make([]fr.Element, k*4)

	var claim, eqScale, one fr.Element
	one.SetOne()
	eqScale.SetOne()

	tQL, tQR, tQM, tQO := p.tables[0], p.tables[1], p.tables[2], p.tables[3]
	tQCPi, tA, tB, tC := p.tables[4], p.tables[5], p.tables[6], p.tables[7]
	tQcp, tBd := p.tQcp, p.tB

	var prefSum1, prefSum2, prefSumInf fr.Element
	hasPref := false

	for j := range k {
		half := len(tQL) / 2
		eqRem := suffixes[j]
		zj := p.gateTau[j]
		var oneMinusZ fr.Element
		oneMinusZ.Sub(&one, &zj)
		needSum0 := oneMinusZ.IsZero()

		var sum0, sum1, sum2, sumInf fr.Element
		if hasPref {
			sum1, sum2, sumInf = prefSum1, prefSum2, prefSumInf
			hasPref = false
		} else if !needSum0 {
			if half < 1024 || par.Workers() <= 1 {
				sum1, sum2, sumInf = frvec.GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, 0, half, half)
			} else {
				sum1, sum2, sumInf = gateGruenEvalPar(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, half)
			}
			if numComms > 0 {
				e1, e2 := evalGateExtraDegree2Par(tQcp, tBd, eqRem, half)
				sum1.Add(&sum1, &e1)
				sum2.Add(&sum2, &e2)
			}
		} else {
			sum0, sum1, sum2, sumInf = evalGateGruenSlow(
				tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, tQcp, tBd, eqRem, half, needSum0,
			)
		}
		// Apply sparse public-input / BSB22 patches to round-0 sums (avoids 4 MiB copy of idx.QC).
		if j == 0 && len(p.qcPatches) > 0 {
			for _, pt := range p.qcPatches {
				var t fr.Element
				if pt.row < half {
					t.Mul(&pt.delta, &eqRem[pt.row])
					if needSum0 {
						sum0.Add(&sum0, &t)
					}
					sum2.Sub(&sum2, &t)
				} else {
					t.Mul(&pt.delta, &eqRem[pt.row-half])
					sum1.Add(&sum1, &t)
					t.Double(&t)
					sum2.Add(&sum2, &t)
				}
			}
		}

		var h0, h1, h2, hInf fr.Element
		h1.Mul(&eqScale, &sum1)
		h2.Mul(&eqScale, &sum2)
		hInf.Mul(&eqScale, &sumInf)

		var s1 fr.Element
		s1.Mul(&zj, &h1)
		if needSum0 {
			h0.Mul(&eqScale, &sum0)
		} else {
			var s0, inv fr.Element
			s0.Sub(&claim, &s1)
			inv.Inverse(&oneMinusZ)
			h0.Mul(&s0, &inv)
		}

		// h(3) = h0 - 3*h1 + 3*h2 + 6*hInf
		// h(4) = 3*h0 - 8*h1 + 6*h2 + 24*hInf
		var h3, h4, t1, t2, t3 fr.Element
		t1.Sub(&h2, &h1)             // h2 - h1
		t2.Double(&t1).Add(&t2, &t1) // 3*(h2 - h1)
		t3.Double(&hInf)             // 2*hInf
		var sixInf fr.Element
		sixInf.Double(&t3).Add(&sixInf, &t3) // 6*hInf
		h3.Add(&h0, &t2).Add(&h3, &sixInf)

		// h(4) = 3*h0 - 8*h1 + 6*h2 + 24*hInf = 3*h0 + 6*(h2 - h1) - 2*h1 + 24*hInf
		var threeH0, twoH1, tfInf fr.Element
		threeH0.Double(&h0).Add(&threeH0, &h0)
		twoH1.Double(&h1)
		tfInf.Double(&sixInf)
		tfInf.Double(&tfInf) // 24*hInf
		h4.Double(&t2).Add(&h4, &threeH0).Sub(&h4, &twoH1).Add(&h4, &tfInf)

		// eq(zj, 2) = 3*zj - 1, eq(zj, 3) = 5*zj - 2, eq(zj, 4) = 7*zj - 3
		var twoZMinus1, eq2, eq3, eq4 fr.Element
		twoZMinus1.Double(&zj).Sub(&twoZMinus1, &one)
		eq2.Add(&zj, &twoZMinus1)
		eq3.Add(&eq2, &twoZMinus1)
		eq4.Add(&eq3, &twoZMinus1)

		evals := evalsFlat[j*4 : (j+1)*4 : (j+1)*4]
		evals[0] = tape.Mask(s1)
		evals[1].Mul(&eq2, &h2)
		evals[1] = tape.Mask(evals[1])
		evals[2].Mul(&eq3, &h3)
		evals[2] = tape.Mask(evals[2])
		evals[3].Mul(&eq4, &h4)
		evals[3] = tape.Mask(evals[3])

		rounds[j] = evals
		tr.AppendElements("cbip/round", evals...)
		rj := tr.Challenge("cbip/r")
		point[j] = rj

		// Update claim = eq(zj, rj) * h(rj) and eqScale *= eq(zj, rj)
		var eqR fr.Element
		eqR.Mul(&twoZMinus1, &rj).Add(&eqR, &oneMinusZ)
		// c2 = (h2 - 2*h1 + h0)/2 - 3*hInf, c1 = h1 - h0 - hInf - c2
		var c2, c1, threeInf, hr fr.Element
		threeInf.Double(&hInf).Add(&threeInf, &hInf)
		c2.Sub(&h2, &twoH1).Add(&c2, &h0).Mul(&c2, &twoInvFr).Sub(&c2, &threeInf)
		c1.Sub(&h1, &h0).Sub(&c1, &hInf).Sub(&c1, &c2)
		hr.Mul(&hInf, &rj).Add(&hr, &c2).Mul(&hr, &rj).Add(&hr, &c1).Mul(&hr, &rj).Add(&hr, &h0)
		claim.Mul(&eqR, &hr)
		eqScale.Mul(&eqScale, &eqR)

		canFuseNext := false
		if j < k-1 && numComms == 0 {
			var omzNext fr.Element
			omzNext.Sub(&one, &p.gateTau[j+1])
			canFuseNext = !omzNext.IsZero()
		}

		if j == 0 {
			// Round 0 reads from immutable index/wire tables and folds
			// out-of-place into half-size slices at p.buf[0:foldedEnd].
			b := p.buf
			dQL := polynomial.MultiLin(b[0*half : 1*half : 1*half])
			dQR := polynomial.MultiLin(b[1*half : 2*half : 2*half])
			dQM := polynomial.MultiLin(b[2*half : 3*half : 3*half])
			dQO := polynomial.MultiLin(b[3*half : 4*half : 4*half])
			dQCPi := polynomial.MultiLin(b[4*half : 5*half : 5*half])
			dA := polynomial.MultiLin(b[5*half : 6*half : 6*half])
			dB := polynomial.MultiLin(b[6*half : 7*half : 7*half])
			dC := polynomial.MultiLin(b[7*half : 8*half : 8*half])
			var oneMinusR fr.Element
			oneMinusR.Sub(&one, &rj)
			if canFuseNext {
				dst8 := [8]polynomial.MultiLin{dQL, dQR, dQM, dQO, dQCPi, dA, dB, dC}
				src8 := [8]polynomial.MultiLin{tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC}
				prefSum1, prefSum2, prefSumInf = foldGateOutOfPlaceAndEvalPar(
					dst8, src8, rj, oneMinusR, p.qcPatches, suffixes[1],
				)
				hasPref = true
			} else {
				if half < 1024 || par.Workers() <= 1 {
					foldPublicInto(dQL, tQL, rj)
					foldPublicInto(dQR, tQR, rj)
					foldPublicInto(dQM, tQM, rj)
					foldPublicInto(dQO, tQO, rj)
					foldPublicInto(dQCPi, tQCPi, rj)
					foldSecretInto(dA, tA, rj)
					foldSecretInto(dB, tB, rj)
					foldSecretInto(dC, tC, rj)
					for d := range numComms {
						dQcp := polynomial.MultiLin(b[(8+2*d)*half : (9+2*d)*half : (9+2*d)*half])
						dBd := polynomial.MultiLin(b[(9+2*d)*half : (10+2*d)*half : (10+2*d)*half])
						foldPublicInto(dQcp, tQcp[d], rj)
						foldSecretInto(dBd, tBd[d], rj)
						tQcp[d] = dQcp
						tBd[d] = dBd
					}
				} else {
					var dstBuf, srcBuf [8 + 2*MaxCommitments]polynomial.MultiLin
					dsts := dstBuf[:8+2*numComms]
					srcs := srcBuf[:8+2*numComms]
					dsts[0], dsts[1], dsts[2], dsts[3] = dQL, dQR, dQM, dQO
					dsts[4], dsts[5], dsts[6], dsts[7] = dQCPi, dA, dB, dC
					srcs[0], srcs[1], srcs[2], srcs[3] = tQL, tQR, tQM, tQO
					srcs[4], srcs[5], srcs[6], srcs[7] = tQCPi, tA, tB, tC
					for d := range numComms {
						dsts[8+2*d] = polynomial.MultiLin(b[(8+2*d)*half : (9+2*d)*half : (9+2*d)*half])
						dsts[8+2*d+1] = polynomial.MultiLin(b[(9+2*d)*half : (10+2*d)*half : (10+2*d)*half])
						srcs[8+2*d] = tQcp[d]
						srcs[8+2*d+1] = tBd[d]
					}
					foldGateOutOfPlacePar(dsts, srcs, rj)
					for d := range numComms {
						tQcp[d] = dsts[8+2*d]
						tBd[d] = dsts[8+2*d+1]
					}
				}
				for _, pt := range p.qcPatches {
					var t fr.Element
					if pt.row < half {
						t.Mul(&oneMinusR, &pt.delta)
						dQCPi[pt.row].Add(&dQCPi[pt.row], &t)
					} else {
						t.Mul(&rj, &pt.delta)
						dQCPi[pt.row-half].Add(&dQCPi[pt.row-half], &t)
					}
				}
			}
			tQL, tQR, tQM, tQO = dQL, dQR, dQM, dQO
			tQCPi, tA, tB, tC = dQCPi, dA, dB, dC
		} else if canFuseNext {
			ts8 := [8]polynomial.MultiLin{tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC}
			prefSum1, prefSum2, prefSumInf = foldGateInPlaceAndEvalPar(&ts8, rj, suffixes[j+1])
			tQL, tQR, tQM, tQO = ts8[0], ts8[1], ts8[2], ts8[3]
			tQCPi, tA, tB, tC = ts8[4], ts8[5], ts8[6], ts8[7]
			hasPref = true
		} else if half < 1024 || par.Workers() <= 1 {
			tQL = frvec.FoldPublic(tQL, rj)
			tQR = frvec.FoldPublic(tQR, rj)
			tQM = frvec.FoldPublic(tQM, rj)
			tQO = frvec.FoldPublic(tQO, rj)
			tQCPi = frvec.FoldPublic(tQCPi, rj)
			tA = frvec.Fold(tA, rj)
			tB = frvec.Fold(tB, rj)
			tC = frvec.Fold(tC, rj)
			for d := range numComms {
				tQcp[d] = frvec.FoldPublic(tQcp[d], rj)
				tBd[d] = frvec.Fold(tBd[d], rj)
			}
		} else {
			var tsBuf [8 + 2*MaxCommitments]polynomial.MultiLin
			ts := tsBuf[:8+2*numComms]
			ts[0], ts[1], ts[2], ts[3] = tQL, tQR, tQM, tQO
			ts[4], ts[5], ts[6], ts[7] = tQCPi, tA, tB, tC
			for d := range numComms {
				ts[8+2*d] = tQcp[d]
				ts[8+2*d+1] = tBd[d]
			}
			foldGateSlicePar(ts, rj)
			tQL, tQR, tQM, tQO = ts[0], ts[1], ts[2], ts[3]
			tQCPi, tA, tB, tC = ts[4], ts[5], ts[6], ts[7]
			for d := range numComms {
				tQcp[d] = ts[8+2*d]
				tBd[d] = ts[8+2*d+1]
			}
		}
	}
	p.tables[0], p.tables[1], p.tables[2], p.tables[3] = tQL, tQR, tQM, tQO
	p.tables[4], p.tables[5], p.tables[6], p.tables[7] = tQCPi, tA, tB, tC
	p.tQcp, p.tB = tQcp, tBd

	return rounds, point
}

func foldPublicInto(dst, src []fr.Element, rj fr.Element) {
	half := len(dst)
	copy(dst, src[:half])
	frvec.FoldPublicRange(dst, src[half:], rj)
}

func foldSecretInto(dst, src []fr.Element, rj fr.Element) {
	half := len(dst)
	copy(dst, src[:half])
	frvec.FoldRange(dst, src[half:], rj)
}

func foldGateOutOfPlacePar(dsts, srcs []polynomial.MultiLin, rj fr.Element) {
	if len(srcs) == 0 {
		return
	}
	isPublic := func(idx int) bool {
		return idx < 5 || (idx >= 8 && (idx-8)%2 == 0)
	}
	half := len(dsts[0])
	if half < 2048 || par.Workers() <= 1 {
		for idx, s := range srcs {
			d := dsts[idx]
			copy(d, s[:half])
			if isPublic(idx) {
				frvec.FoldPublicRange(d, s[half:], rj)
			} else {
				frvec.FoldRange(d, s[half:], rj)
			}
		}

		return
	}
	par.Range(half, 1024, func(start, end int) {
		for idx, s := range srcs {
			d := dsts[idx][start:end]
			copy(d, s[start:end])
			if isPublic(idx) {
				frvec.FoldPublicRange(d, s[half+start:half+end], rj)
			} else {
				frvec.FoldRange(d, s[half+start:half+end], rj)
			}
		}
	})
}

func foldGateSlicePar(ts []polynomial.MultiLin, rj fr.Element) {
	if len(ts) == 0 {
		return
	}
	isPublic := func(idx int) bool {
		return idx < 5 || (idx >= 8 && (idx-8)%2 == 0)
	}
	half := len(ts[0]) / 2
	if half >= 2048 && par.Workers() > 1 {
		par.Range(half, 1024, func(start, end int) {
			for idx, t := range ts {
				if isPublic(idx) {
					frvec.FoldPublicRange(t[start:end], t[half+start:half+end], rj)
				} else {
					frvec.FoldRange(t[start:end], t[half+start:half+end], rj)
				}
			}
		})
		for idx := range ts {
			ts[idx] = ts[idx][:half]
		}

		return
	}
	for idx := range ts {
		if isPublic(idx) {
			ts[idx] = frvec.FoldPublic(ts[idx], rj)
		} else {
			ts[idx] = frvec.Fold(ts[idx], rj)
		}
	}
}

func foldGateOutOfPlaceAndEvalPar(
	dsts, srcs [8]polynomial.MultiLin,
	rj, oneMinusR fr.Element,
	qcPatches []qcPatch,
	eqNext []fr.Element,
) (sum1, sum2, sumInf fr.Element) {
	half := len(dsts[0])
	nextHalf := half / 2
	runRange := func(start, end int) (l1, l2, lInf fr.Element) {
		for off := start; off < end; off += 1024 {
			tEnd := min(off+1024, end)
			for idx := range 8 {
				d, s := dsts[idx], srcs[idx]
				copy(d[off:tEnd], s[off:tEnd])
				copy(d[nextHalf+off:nextHalf+tEnd], s[nextHalf+off:nextHalf+tEnd])
				if idx < 5 {
					frvec.FoldPublicRange(d[off:tEnd], s[half+off:half+tEnd], rj)
					frvec.FoldPublicRange(d[nextHalf+off:nextHalf+tEnd], s[half+nextHalf+off:half+nextHalf+tEnd], rj)
				} else {
					frvec.FoldRange(d[off:tEnd], s[half+off:half+tEnd], rj)
					frvec.FoldRange(d[nextHalf+off:nextHalf+tEnd], s[half+nextHalf+off:half+nextHalf+tEnd], rj)
				}
			}
			for _, pt := range qcPatches {
				b := pt.row
				isHi := false
				if b >= half {
					b -= half
					isHi = true
				}
				if (b >= off && b < tEnd) || (b >= nextHalf+off && b < nextHalf+tEnd) {
					var t fr.Element
					if isHi {
						t.Mul(&rj, &pt.delta)
					} else {
						t.Mul(&oneMinusR, &pt.delta)
					}
					dsts[4][b].Add(&dsts[4][b], &t)
				}
			}
			p1, p2, pInf := frvec.GateGruenEvalRange(
				dsts[0], dsts[1], dsts[2], dsts[3], dsts[4], dsts[5], dsts[6], dsts[7],
				eqNext, off, tEnd, nextHalf,
			)
			l1.Add(&l1, &p1)
			l2.Add(&l2, &p2)
			lInf.Add(&lInf, &pInf)
		}

		return l1, l2, lInf
	}
	if nextHalf < 1024 || par.Workers() <= 1 {
		return runRange(0, nextHalf)
	}
	var mu sync.Mutex
	par.Range(nextHalf, 512, func(start, end int) {
		l1, l2, lInf := runRange(start, end)
		mu.Lock()
		sum1.Add(&sum1, &l1)
		sum2.Add(&sum2, &l2)
		sumInf.Add(&sumInf, &lInf)
		mu.Unlock()
	})

	return sum1, sum2, sumInf
}

func foldGateInPlaceAndEvalPar(
	ts *[8]polynomial.MultiLin,
	rj fr.Element,
	eqNext []fr.Element,
) (sum1, sum2, sumInf fr.Element) {
	half := len(ts[0]) / 2
	nextHalf := half / 2
	runRange := func(start, end int) (l1, l2, lInf fr.Element) {
		for off := start; off < end; off += 1024 {
			tEnd := min(off+1024, end)
			for idx := range 8 {
				t := ts[idx]
				if idx < 5 {
					frvec.FoldPublicRange(t[off:tEnd], t[half+off:half+tEnd], rj)
					frvec.FoldPublicRange(t[nextHalf+off:nextHalf+tEnd], t[half+nextHalf+off:half+nextHalf+tEnd], rj)
				} else {
					frvec.FoldRange(t[off:tEnd], t[half+off:half+tEnd], rj)
					frvec.FoldRange(t[nextHalf+off:nextHalf+tEnd], t[half+nextHalf+off:half+nextHalf+tEnd], rj)
				}
			}
			p1, p2, pInf := frvec.GateGruenEvalRange(
				ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], ts[6], ts[7],
				eqNext, off, tEnd, nextHalf,
			)
			l1.Add(&l1, &p1)
			l2.Add(&l2, &p2)
			lInf.Add(&lInf, &pInf)
		}

		return l1, l2, lInf
	}
	if nextHalf < 1024 || par.Workers() <= 1 {
		sum1, sum2, sumInf = runRange(0, nextHalf)
	} else {
		var mu sync.Mutex
		par.Range(nextHalf, 512, func(start, end int) {
			l1, l2, lInf := runRange(start, end)
			mu.Lock()
			sum1.Add(&sum1, &l1)
			sum2.Add(&sum2, &l2)
			sumInf.Add(&sumInf, &lInf)
			mu.Unlock()
		})
	}
	for idx := range 8 {
		ts[idx] = ts[idx][:half]
	}

	return sum1, sum2, sumInf
}

func fold4AndLayerGruenEvalPar(
	tL1, tR1, tL2, tR2 []fr.Element,
	rj fr.Element,
	eqNext []fr.Element,
) (l1Out, r1Out, l2Out, r2Out []fr.Element, sum1, sumInf fr.Element) {
	half := len(tL1) / 2
	nextHalf := half / 2
	runRange := func(start, end int) (s1, sInf fr.Element) {
		for off := start; off < end; off += 2048 {
			tEnd := min(off+2048, end)
			frvec.FoldRange(tL1[off:tEnd], tL1[half+off:half+tEnd], rj)
			frvec.FoldRange(tL1[nextHalf+off:nextHalf+tEnd], tL1[half+nextHalf+off:half+nextHalf+tEnd], rj)
			frvec.FoldRange(tR1[off:tEnd], tR1[half+off:half+tEnd], rj)
			frvec.FoldRange(tR1[nextHalf+off:nextHalf+tEnd], tR1[half+nextHalf+off:half+nextHalf+tEnd], rj)
			frvec.FoldRange(tL2[off:tEnd], tL2[half+off:half+tEnd], rj)
			frvec.FoldRange(tL2[nextHalf+off:nextHalf+tEnd], tL2[half+nextHalf+off:half+nextHalf+tEnd], rj)
			frvec.FoldRange(tR2[off:tEnd], tR2[half+off:half+tEnd], rj)
			frvec.FoldRange(tR2[nextHalf+off:nextHalf+tEnd], tR2[half+nextHalf+off:half+nextHalf+tEnd], rj)
			p1, pInf := frvec.LayerGruenEvalRange(tL1, tR1, tL2, tR2, eqNext, off, tEnd, nextHalf)
			s1.Add(&s1, &p1)
			sInf.Add(&sInf, &pInf)
		}

		return s1, sInf
	}
	if nextHalf < 1024 || par.Workers() <= 1 {
		sum1, sumInf = runRange(0, nextHalf)
	} else {
		var mu sync.Mutex
		par.Range(nextHalf, 512, func(start, end int) {
			s1, sInf := runRange(start, end)
			mu.Lock()
			sum1.Add(&sum1, &s1)
			sumInf.Add(&sumInf, &sInf)
			mu.Unlock()
		})
	}

	return tL1[:half], tR1[:half], tL2[:half], tR2[:half], sum1, sumInf
}

func halvesAndLayerGruenEvalPar(
	l1, r1, l2, r2, src1, src2 []fr.Element,
	scale fr.Element,
	eqRem []fr.Element,
) (sum1, sumInf fr.Element) {
	half := len(l1) / 2
	runRange := func(start, end int) (s1, sInf fr.Element) {
		for off := start; off < end; off += 2048 {
			tEnd := min(off+2048, end)
			frvec.Deinterleave(l1[off:tEnd], r1[off:tEnd], src1[2*off:2*tEnd])
			frvec.Deinterleave(l1[half+off:half+tEnd], r1[half+off:half+tEnd], src1[2*(half+off):2*(half+tEnd)])
			frvec.HalvesScaled(l2[off:tEnd], r2[off:tEnd], src2[2*off:2*tEnd], &scale)
			frvec.HalvesScaled(l2[half+off:half+tEnd], r2[half+off:half+tEnd], src2[2*(half+off):2*(half+tEnd)], &scale)
			p1, pInf := frvec.LayerGruenEvalRange(l1, r1, l2, r2, eqRem, off, tEnd, half)
			s1.Add(&s1, &p1)
			sInf.Add(&sInf, &pInf)
		}

		return s1, sInf
	}
	if half < 1024 || par.Workers() <= 1 {
		return runRange(0, half)
	}
	var mu sync.Mutex
	par.Range(half, 512, func(start, end int) {
		s1, sInf := runRange(start, end)
		mu.Lock()
		sum1.Add(&sum1, &s1)
		sumInf.Add(&sumInf, &sInf)
		mu.Unlock()
	})

	return sum1, sumInf
}

func evalGateExtraDegree2Par(tQcp, tBd []polynomial.MultiLin, eqRem []fr.Element, half int) (sum1, sum2 fr.Element) {
	runRange := func(start, end int) (l1, l2 fr.Element) {
		d := 0
		for ; d+1 < len(tQcp); d += 2 {
			p1, p2 := frvec.LayerGruenEval12Range(tQcp[d], tBd[d], tQcp[d+1], tBd[d+1], eqRem, start, end, half)
			l1.Add(&l1, &p1)
			l2.Add(&l2, &p2)
		}
		if d < len(tQcp) {
			var p1, p2, q2, b2 fr.Element
			qd, bd := tQcp[d], tBd[d]
			for idx := start; idx < end; idx++ {
				ih := idx + half
				eq := &eqRem[idx]
				p1.Mul(&qd[ih], &bd[ih]).Mul(&p1, eq)
				l1.Add(&l1, &p1)
				q2.Double(&qd[ih]).Sub(&q2, &qd[idx])
				b2.Double(&bd[ih]).Sub(&b2, &bd[idx])
				p2.Mul(&q2, &b2).Mul(&p2, eq)
				l2.Add(&l2, &p2)
			}
		}

		return l1, l2
	}
	if half < 2048 || par.Workers() <= 1 {
		return runRange(0, half)
	}
	var mu sync.Mutex
	par.Range(half, 1024, func(start, end int) {
		l1, l2 := runRange(start, end)
		mu.Lock()
		sum1.Add(&sum1, &l1)
		sum2.Add(&sum2, &l2)
		mu.Unlock()
	})

	return sum1, sum2
}

func gateGruenEvalPar(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem []fr.Element, half int) (sum1, sum2, sumInf fr.Element) {
	if half < 2048 || par.Workers() <= 1 {
		return frvec.GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, 0, half, half)
	}
	var mu sync.Mutex
	par.Range(half, 1024, func(start, end int) {
		l1, l2, lInf := frvec.GateGruenEvalRange(tQL, tQR, tQM, tQO, tQCPi, tA, tB, tC, eqRem, start, end, half)
		mu.Lock()
		sum1.Add(&sum1, &l1)
		sum2.Add(&sum2, &l2)
		sumInf.Add(&sumInf, &lInf)
		mu.Unlock()
	})

	return sum1, sum2, sumInf
}

func layerGruenEvalPar(tL1, tR1, tL2, tR2, eqRem []fr.Element, half int) (sum1, sumInf fr.Element) {
	if half < 2048 || par.Workers() <= 1 {
		return frvec.LayerGruenEvalRange(tL1, tR1, tL2, tR2, eqRem, 0, half, half)
	}
	var mu sync.Mutex
	par.Range(half, 1024, func(start, end int) {
		l1, lInf := frvec.LayerGruenEvalRange(tL1, tR1, tL2, tR2, eqRem, start, end, half)
		mu.Lock()
		sum1.Add(&sum1, &l1)
		sumInf.Add(&sumInf, &lInf)
		mu.Unlock()
	})

	return sum1, sumInf
}

// proveLayerGruen runs a grandprod layer sumcheck using Gruen's trick:
// factoring eq(z_j, X) out of s(X) = eq(z_j, X)·h(X) lowers the inner degree to
// 2, needing only X=1 and X=∞ (6 muls/row instead of 9) and zero eq folding.
func (p *proverSide) proveLayerGruen(tr sumcheck.Challenger, tape *cbip.Tape, k int) ([][]fr.Element, []fr.Element) {
	var sufArr [32][]fr.Element
	var suffixes [][]fr.Element
	if k <= len(sufArr) {
		suffixes = sufArr[:k]
	} else {
		suffixes = make([][]fr.Element, k)
	}
	buildEqSuffixes(suffixes, p.layerBuf[0:1<<k], p.z)

	var rounds [][]fr.Element
	if p.layerRoundsOff+k <= len(p.layerRoundsBuf) {
		rounds = p.layerRoundsBuf[p.layerRoundsOff : p.layerRoundsOff+k : p.layerRoundsOff+k]
		p.layerRoundsOff += k
	} else {
		rounds = make([][]fr.Element, k)
	}
	var point []fr.Element
	if k <= len(p.pointBuf) {
		point = p.pointBuf[:k]
	} else {
		point = make([]fr.Element, k)
	}
	var evalsFlat []fr.Element
	if p.layerEvalsOff+k*3 <= len(p.layerEvalsBuf) {
		evalsFlat = p.layerEvalsBuf[p.layerEvalsOff : p.layerEvalsOff+k*3 : p.layerEvalsOff+k*3]
		p.layerEvalsOff += k * 3
	} else {
		evalsFlat = make([]fr.Element, k*3)
	}

	claim := p.layerClaim
	var eqScale, one fr.Element
	one.SetOne()
	eqScale.SetOne()

	tL1, tR1, tL2, tR2 := p.tables[0], p.tables[1], p.tables[2], p.tables[3]

	var prefSum1, prefSumInf fr.Element
	hasPref := false
	if p.layerHalvesP {
		p.layerHalvesP = false
		i := p.layer
		var omz0 fr.Element
		omz0.Sub(&one, &p.z[0])
		if !omz0.IsZero() && p.trees[0][i+1] != nil {
			prefSum1, prefSumInf = halvesAndLayerGruenEvalPar(
				tL1, tR1, tL2, tR2, p.trees[0][i+1], p.trees[1][i+1], p.layerScale, suffixes[0],
			)
			hasPref = true
		} else {
			grandprod.HalvesInto(tL1, tR1, p.trees[0][i+1])
			grandprod.HalvesScaledInto(tL2, tR2, p.trees[1][i+1], p.layerScale)
		}
	}

	for j := range k {
		half := len(tL1) / 2
		eqRem := suffixes[j]
		zj := p.z[j]
		var oneMinusZ fr.Element
		oneMinusZ.Sub(&one, &zj)
		needSum0 := oneMinusZ.IsZero()

		var sum0, sum1, sumInf fr.Element
		if hasPref {
			sum1, sumInf = prefSum1, prefSumInf
			hasPref = false
		} else if !needSum0 {
			if half < 1024 || par.Workers() <= 1 {
				sum1, sumInf = frvec.LayerGruenEval(tL1, tR1, tL2, tR2, eqRem, half)
			} else {
				sum1, sumInf = layerGruenEvalPar(tL1, tR1, tL2, tR2, eqRem, half)
			}
		} else {
			var dL1, dR1, dL2, dR2, a, c fr.Element
			for b := range half {
				bh := b + half
				eq := &eqRem[b]

				// X = 1
				a.Mul(&tL1[bh], &tR1[bh])
				c.Mul(&tL2[bh], &tR2[bh])
				a.Add(&a, &c).Mul(&a, eq)
				sum1.Add(&sum1, &a)

				// X = ∞ (leading X² coeff: dL1*dR1 + dL2*dR2)
				dL1.Sub(&tL1[bh], &tL1[b])
				dR1.Sub(&tR1[bh], &tR1[b])
				dL2.Sub(&tL2[bh], &tL2[b])
				dR2.Sub(&tR2[bh], &tR2[b])
				a.Mul(&dL1, &dR1)
				c.Mul(&dL2, &dR2)
				a.Add(&a, &c).Mul(&a, eq)
				sumInf.Add(&sumInf, &a)

				a.Mul(&tL1[b], &tR1[b])
				c.Mul(&tL2[b], &tR2[b])
				a.Add(&a, &c).Mul(&a, eq)
				sum0.Add(&sum0, &a)
			}
		}

		var h0, h1, hInf fr.Element
		h1.Mul(&eqScale, &sum1)
		hInf.Mul(&eqScale, &sumInf)

		var s1 fr.Element
		s1.Mul(&zj, &h1)
		if needSum0 {
			h0.Mul(&eqScale, &sum0)
		} else {
			var s0, inv fr.Element
			s0.Sub(&claim, &s1)
			inv.Inverse(&oneMinusZ)
			h0.Mul(&s0, &inv)
		}

		// h(X) = h0 + (h1 - h0 - hInf)*X + hInf*X²
		// h(2) = 2*h1 - h0 + 2*hInf
		// h(3) = 3*h1 - 2*h0 + 6*hInf
		var twoH1, twoInf, h2, h3, tmp fr.Element
		twoH1.Double(&h1)
		twoInf.Double(&hInf)
		h2.Sub(&twoH1, &h0).Add(&h2, &twoInf)

		h3.Add(&twoH1, &h1)
		tmp.Double(&h0)
		h3.Sub(&h3, &tmp)
		tmp.Double(&twoInf).Add(&tmp, &twoInf) // 6*hInf
		h3.Add(&h3, &tmp)

		var twoZMinus1, eq2, eq3 fr.Element
		twoZMinus1.Double(&zj).Sub(&twoZMinus1, &one)
		eq2.Add(&zj, &twoZMinus1)
		eq3.Add(&eq2, &twoZMinus1)

		evals := evalsFlat[j*3 : (j+1)*3 : (j+1)*3]
		evals[0] = tape.Mask(s1)
		evals[1].Mul(&eq2, &h2)
		evals[1] = tape.Mask(evals[1])
		evals[2].Mul(&eq3, &h3)
		evals[2] = tape.Mask(evals[2])

		rounds[j] = evals
		tr.AppendElements("cbip/round", evals...)
		rj := tr.Challenge("cbip/r")
		point[j] = rj

		var eqR, c1, hr fr.Element
		eqR.Mul(&twoZMinus1, &rj).Add(&eqR, &oneMinusZ)
		c1.Sub(&h1, &h0).Sub(&c1, &hInf)
		hr.Mul(&hInf, &rj).Add(&hr, &c1).Mul(&hr, &rj).Add(&hr, &h0)
		claim.Mul(&eqR, &hr)
		eqScale.Mul(&eqScale, &eqR)

		canFuseNext := false
		if j < k-1 {
			var omzNext fr.Element
			omzNext.Sub(&one, &p.z[j+1])
			canFuseNext = !omzNext.IsZero()
		}
		if canFuseNext {
			tL1, tR1, tL2, tR2, prefSum1, prefSumInf = fold4AndLayerGruenEvalPar(tL1, tR1, tL2, tR2, rj, suffixes[j+1])
			hasPref = true
		} else if half < 1024 || par.Workers() <= 1 {
			tL1 = frvec.Fold(tL1, rj)
			tR1 = frvec.Fold(tR1, rj)
			tL2 = frvec.Fold(tL2, rj)
			tR2 = frvec.Fold(tR2, rj)
		} else {
			tL1, tR1, tL2, tR2 = fold4Par(tL1, tR1, tL2, tR2, rj, half)
		}
	}
	p.tables[0], p.tables[1], p.tables[2], p.tables[3] = tL1, tR1, tL2, tR2

	return rounds, point
}

func (p *proverSide) send(tape *cbip.Tape, id msg, slot *fr.Element) {
	var v fr.Element
	switch id {
	case msgRoot1:
		v = p.trees[0][0][0]
	case msgRoot2:
		v = p.trees[1][0][0]
		if p.cheat == cheatRoot || p.cheat == cheatRootAndProduct {
			v = p.trees[0][0][0]
		}
	default:
		v = p.vals[id-msgL1]
	}
	*slot = tape.Mask(v)
}

func (p *proverSide) reveal(id msg, slot *fr.Element) {
	switch {
	case id >= msgBEval:
		*slot = p.tB[int(id-msgBEval)][0]
	case id >= msgQcpEval:
		*slot = p.tQcp[int(id-msgQcpEval)][0]
	case id >= msgGateEval:
		k := int(id - msgGateEval)
		if p.gateGruen {
			// tables are [q_L, q_R, q_M, q_O, q_C+PI_ext, a, b, c]
			v := p.tables[k][0]
			if k == 4 {
				piAt := publicInputAtExt(p.public, p.idx.NbPublic, p.idx.CommitmentIndexes, p.bChals, p.point)
				v.Sub(&v, &piAt)
			}
			*slot = v

			return
		}
		panic("piop: gate reveal called without Gruen gate sumcheck")
	case id == msgRoot1:
		v1, v2 := evalMultiLin2(p.w, p.idx.Sigma, p.z)
		p.root2Val = v2
		p.hasRoot2 = true
		*slot = v1
	case id == msgRoot2:
		if p.hasRoot2 {
			*slot = p.root2Val
			p.hasRoot2 = false
		} else {
			*slot = evalMultiLin(p.idx.Sigma, p.z)
		}
	}
}

// evalMultiLin2 evaluates two tables of equal length 2^m at the same point in
// one parallel pass sharing (eqLo, eqHi).
func evalMultiLin2(t1, t2 polynomial.MultiLin, point []fr.Element) (fr.Element, fr.Element) {
	m := len(point)
	if m == 0 {
		return t1[0], t2[0]
	}
	mLo := m / 2
	if m >= 12 {
		mLo = 10 // 1024 elems = exact 128-iter deferred-schoolbook chunk
	}
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi
	var eqLoBuf [1024]fr.Element
	var eqHiBuf [512]fr.Element
	var eqLo, eqHi polynomial.MultiLin
	if nLo <= len(eqLoBuf) {
		eqLo = eqLoBuf[:nLo]
	} else {
		eqLo = make(polynomial.MultiLin, nLo)
	}
	if nHi <= len(eqHiBuf) {
		eqHi = eqHiBuf[:nHi]
	} else {
		eqHi = make(polynomial.MultiLin, nHi)
	}
	eqLo[0].SetOne()
	frvec.Eq(eqLo, point[mHi:])
	eqHi[0].SetOne()
	frvec.Eq(eqHi, point[:mHi])

	var eqLo52Buf [5 * 1024]uint64
	var eqLo52 []uint64
	if frvec.HasPreconvEq52() && nLo >= 8 {
		need52 := 5 * (nLo &^ 7)
		if need52 <= len(eqLo52Buf) {
			eqLo52 = eqLo52Buf[:need52]
		} else {
			eqLo52 = make([]uint64, need52)
		}
		frvec.ToSOA52(eqLo52, eqLo)
	}

	if len(t1) >= 1<<13 && par.Workers() > 1 {
		var mu sync.Mutex
		var res1, res2 fr.Element
		par.Range(nHi, 16, func(start, end int) {
			var l1, l2, acc, tmp fr.Element
			for hi := start; hi < end; hi++ {
				lo, hiEnd := hi*nLo, (hi+1)*nLo
				acc = frvec.InnerProdEq52(t1[lo:hiEnd], eqLo52, eqLo)
				tmp.Mul(&acc, &eqHi[hi])
				l1.Add(&l1, &tmp)
				acc = frvec.InnerProdEq52(t2[lo:hiEnd], eqLo52, eqLo)
				tmp.Mul(&acc, &eqHi[hi])
				l2.Add(&l2, &tmp)
			}
			mu.Lock()
			res1.Add(&res1, &l1)
			res2.Add(&res2, &l2)
			mu.Unlock()
		})

		return res1, res2
	}
	var res1, res2, acc, tmp fr.Element
	for hi := range nHi {
		lo, hiEnd := hi*nLo, (hi+1)*nLo
		acc = frvec.InnerProdEq52(t1[lo:hiEnd], eqLo52, eqLo)
		tmp.Mul(&acc, &eqHi[hi])
		res1.Add(&res1, &tmp)
		acc = frvec.InnerProdEq52(t2[lo:hiEnd], eqLo52, eqLo)
		tmp.Mul(&acc, &eqHi[hi])
		res2.Add(&res2, &tmp)
	}

	return res1, res2
}

// evalMultiLin evaluates table (length 2^m) at point (length m) without cloning table.
func evalMultiLin(table polynomial.MultiLin, point []fr.Element) fr.Element {
	m := len(point)
	if m == 0 {
		return table[0]
	}
	mLo := m / 2
	mHi := m - mLo
	nLo := 1 << mLo
	nHi := 1 << mHi
	var eqLoBuf, eqHiBuf [512]fr.Element
	var eqLo, eqHi polynomial.MultiLin
	if nLo <= len(eqLoBuf) {
		eqLo = eqLoBuf[:nLo]
	} else {
		eqLo = make(polynomial.MultiLin, nLo)
	}
	if nHi <= len(eqHiBuf) {
		eqHi = eqHiBuf[:nHi]
	} else {
		eqHi = make(polynomial.MultiLin, nHi)
	}
	eqLo[0].SetOne()
	frvec.Eq(eqLo, point[mHi:])
	eqHi[0].SetOne()
	frvec.Eq(eqHi, point[:mHi])

	var res, acc, tmp fr.Element
	for hi := range nHi {
		row := table[hi*nLo : (hi+1)*nLo]
		acc = frvec.InnerProd(row, eqLo)
		tmp.Mul(&acc, &eqHi[hi])
		res.Add(&res, &tmp)
	}

	return res
}

func (p *proverSide) step(_ sumcheck.Challenger, _ *cbip.Tape, id event, x fr.Element) error {
	switch id {
	case evGateStart:
		// run stored τ in p.point before this event
		n := 1 << p.idx.NumVars
		numComms := len(p.bComms)
		extraTerms := numComms
		if p.idx.PairedGate {
			extraTerms = 4
		}
		need := (26 + 2*extraTerms) * n
		if len(p.buf) < need {
			p.buf = make([]fr.Element, need)
		}
		// Round 0 of proveGateGruen reads directly from the immutable index
		// selectors and wire columns, folding out-of-place into p.buf[0:(4+extraTerms)*n].
		// Public inputs and BSB22 challenges are applied as sparse qcPatches in
		// round 0 rather than copying the full 2 MiB idx.QC table.
		p.qcPatches = p.qcPatchesBuf[:0]
		for i := range p.public {
			if !p.public[i].IsZero() {
				p.qcPatches = append(p.qcPatches, qcPatch{row: i, delta: p.public[i]})
			}
		}
		for d, ci := range p.idx.CommitmentIndexes {
			if !p.bChals[d].IsZero() {
				p.qcPatches = append(p.qcPatches, qcPatch{row: p.idx.NbPublic + ci, delta: p.bChals[d]})
			}
		}
		qcPi := p.idx.QC
		if p.idx.PairedGate {
			// Build aFlip, bFlip, cFlip (swap 2k <-> 2k+1) in p.buf[9*n : 12*n]
			// (disjoint from folded out-of-place dst [0:8*n] and eq suffixes [8*n:9*n]).
			aFlip := polynomial.MultiLin(p.buf[9*n : 10*n : 10*n])
			bFlip := polynomial.MultiLin(p.buf[10*n : 11*n : 11*n])
			cFlip := polynomial.MultiLin(p.buf[11*n : 12*n : 12*n])
			aCol, bCol, cCol, dCol := p.w[:n], p.w[n:2*n], p.w[2*n:3*n], p.w[3*n:4*n]
			halfPairs := n / 2
			swapRange := func(start, end int) {
				for k := start; k < end; k++ {
					i0, i1 := 2*k, 2*k+1
					aFlip[i0], aFlip[i1] = aCol[i1], aCol[i0]
					bFlip[i0], bFlip[i1] = bCol[i1], bCol[i0]
					cFlip[i0], cFlip[i1] = cCol[i1], cCol[i0]
				}
			}
			if halfPairs < 2048 || par.Workers() <= 1 {
				swapRange(0, halfPairs)
			} else {
				par.Range(halfPairs, 1024, swapRange)
			}
			p.tQcp = p.tQcpBuf[:4]
			p.tB = p.tBBuf[:4]
			p.tQcp[0], p.tQcp[1], p.tQcp[2], p.tQcp[3] = p.idx.QLA, p.idx.QRB, p.idx.QOC, p.idx.QD
			p.tB[0], p.tB[1], p.tB[2], p.tB[3] = aFlip, bFlip, cFlip, dCol
		} else {
			p.tQcp = p.tQcpBuf[:numComms]
			p.tB = p.tBBuf[:numComms]
			for d := range numComms {
				p.tQcp[d] = p.idx.Qcp[d]
				p.tB[d] = p.bComms[d].Table
			}
		}
		p.gateTau = p.point
		p.gateGruen = true
		p.tablesBuf[0], p.tablesBuf[1], p.tablesBuf[2], p.tablesBuf[3] = p.idx.QL, p.idx.QR, p.idx.QM, p.idx.QO
		p.tablesBuf[4], p.tablesBuf[5], p.tablesBuf[6], p.tablesBuf[7] = qcPi, p.w[:n], p.w[n:2*n], p.w[2*n:3*n]
		p.tables = p.tablesBuf[:8]
		p.g = gateTimesEq
	case evWiringStart:
		p.beta, p.gamma = p.point[0], p.point[1]
		m := len(p.w) // 4*n
		d := p.idx.NumVars + 2
		b := p.buf
		if p.cheat == 0 && m >= 2 {
			// Single-barrier fused WiringLeaves + L2-resident product tree construction:
			// each subtree streams WiringLeaves + MulPairs in L1D chunks and then
			// reduces all internal levels down to topLevel while hot in L2 cache.
			num := polynomial.MultiLin(b[0:m:m])
			den := polynomial.MultiLin(b[m : 2*m : 2*m])
			tree1Slab := b[2*m : 3*m : 3*m]
			tree2Slab := b[3*m : 4*m : 4*m]
			beta, gamma := p.beta, p.gamma
			w, sigma := p.w, p.idx.Sigma
			if d >= 13 && par.Workers() > 1 {
				t1 := make([]polynomial.MultiLin, d+1)
				t2 := make([]polynomial.MultiLin, d+1)
				t1[d], t2[d] = num, den
				off := m - 1
				for i := d - 1; i >= 0; i-- {
					sz := 1 << i
					off -= sz
					t1[i] = polynomial.MultiLin(tree1Slab[off : off+sz : off+sz])
					t2[i] = polynomial.MultiLin(tree2Slab[off : off+sz : off+sz])
				}
				topLevel := 5
				if d >= 16 {
					topLevel = 6
				}
				numSub := 1 << topLevel
				subPairs := (m / 2) / numSub
				par.Range(numSub, 1, func(start, end int) {
					for s := start; s < end; s++ {
						pStart := s * subPairs
						pEnd := pStart + subPairs
						for pOff := pStart; pOff < pEnd; pOff += 256 {
							pTake := min(256, pEnd-pOff)
							lOff := 2 * pOff
							lTake := 2 * pTake
							var id fr.Element
							id.SetUint64(uint64(lOff)) //nolint:gosec // lOff >= 0
							frvec.WiringLeaves(num[lOff:lOff+lTake], den[lOff:lOff+lTake], w[lOff:lOff+lTake], sigma[lOff:lOff+lTake], &beta, &gamma, &id)
							frvec.MulPairs(t1[d-1][pOff:pOff+pTake], num[lOff:lOff+lTake])
							frvec.MulPairs(t2[d-1][pOff:pOff+pTake], den[lOff:lOff+lTake])
						}
						for i := d - 2; i >= topLevel; i-- {
							sz := 1 << (i - topLevel)
							dstStart := s * sz
							frvec.MulPairs(t1[i][dstStart:dstStart+sz], t1[i+1][2*dstStart:2*(dstStart+sz)])
							frvec.MulPairs(t2[i][dstStart:dstStart+sz], t2[i+1][2*dstStart:2*(dstStart+sz)])
						}
					}
				})
				for i := topLevel - 1; i >= 0; i-- {
					frvec.MulPairs(t1[i], t1[i+1])
					frvec.MulPairs(t2[i], t2[i+1])
				}
				p.trees = [2][]polynomial.MultiLin{t1, t2}
			} else {
				half := m / 2
				layer1 := polynomial.MultiLin(tree1Slab[half-1 : m-1 : m-1])
				layer2 := polynomial.MultiLin(tree2Slab[half-1 : m-1 : m-1])
				for pOff := 0; pOff < half; pOff += 256 {
					pTake := min(256, half-pOff)
					lOff := 2 * pOff
					lTake := 2 * pTake
					var id fr.Element
					id.SetUint64(uint64(lOff))
					frvec.WiringLeaves(num[lOff:lOff+lTake], den[lOff:lOff+lTake], w[lOff:lOff+lTake], sigma[lOff:lOff+lTake], &beta, &gamma, &id)
					frvec.MulPairs(layer1[pOff:pOff+pTake], num[lOff:lOff+lTake])
					frvec.MulPairs(layer2[pOff:pOff+pTake], den[lOff:lOff+lTake])
				}
				t1 := grandprod.TreeIntoFromLayer(tree1Slab, layer1, d)
				t2 := grandprod.TreeIntoFromLayer(tree2Slab, layer2, d)
				t1[d] = num
				t2[d] = den
				p.trees = [2][]polynomial.MultiLin{t1, t2}
			}
			p.layerBuf = b[4*m : 4*m+5*(m/2)]
		} else {
			num := polynomial.MultiLin(b[0:m:m])
			den := polynomial.MultiLin(b[m : 2*m : 2*m])
			tree1Slab := b[2*m : 3*m : 3*m]
			tree2Slab := b[3*m : 4*m : 4*m]
			if m < 2*4096 || par.Workers() <= 1 {
				var id fr.Element
				frvec.WiringLeaves(num, den, p.w, p.idx.Sigma, &p.beta, &p.gamma, &id)
			} else {
				beta, gamma := p.beta, p.gamma
				w, sigma := p.w, p.idx.Sigma
				par.Range(m, 4096, func(start, end int) {
					var id fr.Element
					id.SetUint64(uint64(start)) //nolint:gosec // start >= 0
					frvec.WiringLeaves(num[start:end], den[start:end], w[start:end], sigma[start:end], &beta, &gamma, &id)
				})
			}
			switch p.cheat {
			case cheatSameTree1:
				copy(num, den)
			case cheatSameTree2:
				copy(den, num)
			}
			p.trees = [2][]polynomial.MultiLin{grandprod.TreeInto(tree1Slab, num), grandprod.TreeInto(tree2Slab, den)}
			p.layerBuf = b[4*m : 4*m+5*(m/2)]
		}
		p.layer, p.z = 0, nil
		// Pre-size layer round/eval slabs and mult slices once for all d layers.
		totalRounds := d * (d - 1) / 2
		p.layerRoundsBuf = make([][]fr.Element, totalRounds)
		p.layerRoundsOff = 0
		p.layerEvalsBuf = make([]fr.Element, totalRounds*3)
		p.layerEvalsOff = 0
		multCap := 2 * d
		if p.idx.LookupTableVars > 0 {
			multCap += 2 + 3*p.idx.NumVars + 3*p.idx.LookupTableVars
		}
		multFlat := make([]fr.Element, 3*multCap)
		p.mult[0] = multFlat[0:0:multCap]
		p.mult[1] = multFlat[multCap : multCap : 2*multCap]
		p.mult[2] = multFlat[2*multCap : 2*multCap : 3*multCap]
	case evLayerStart:
		i := p.layer
		sz := 1 << i
		eq := polynomial.MultiLin(p.layerBuf[0:sz:sz])
		l1 := polynomial.MultiLin(p.layerBuf[sz : 2*sz : 2*sz])
		r1 := polynomial.MultiLin(p.layerBuf[2*sz : 3*sz : 3*sz])
		l2 := polynomial.MultiLin(p.layerBuf[3*sz : 4*sz : 4*sz])
		r2 := polynomial.MultiLin(p.layerBuf[4*sz : 5*sz : 5*sz])
		scaled := i > 0 && !x.IsZero()
		if p.trees[0][i+1] == nil {
			// Final layer (d-1) with fused WiringLeaves: stream leaves in
			// L1D-sized chunks directly into (l1, r1, l2, r2).
			half := len(p.w) / 2
			beta, gamma := p.beta, p.gamma
			w, sigma := p.w, p.idx.Sigma
			scale := x
			runHalves := func(pStart, pEnd int) {
				var tmpNum, tmpDen [512]fr.Element
				for pOff := pStart; pOff < pEnd; pOff += 256 {
					pTake := min(256, pEnd-pOff)
					off := 2 * pOff
					take := 2 * pTake
					var id fr.Element
					id.SetUint64(uint64(off)) //nolint:gosec // off >= 0
					frvec.WiringLeaves(tmpNum[:take], tmpDen[:take], w[off:off+take], sigma[off:off+take], &beta, &gamma, &id)
					grandprod.HalvesInto(l1[pOff:pOff+pTake], r1[pOff:pOff+pTake], tmpNum[:take])
					if scaled {
						frvec.HalvesScaled(l2[pOff:pOff+pTake], r2[pOff:pOff+pTake], tmpDen[:take], &scale)
					} else {
						grandprod.HalvesInto(l2[pOff:pOff+pTake], r2[pOff:pOff+pTake], tmpDen[:take])
					}
				}
				clear(tmpNum[:])
				clear(tmpDen[:])
			}
			if half < 2*2048 || par.Workers() <= 1 {
				runHalves(0, half)
			} else {
				par.Range(half, 2048, runHalves)
			}
			p.layerHalvesP = false
		} else if scaled {
			// Defer HalvesInto + HalvesScaledInto to proveLayerGruen so they
			// fuse with Round 0's LayerGruenEval in a single L1D-tiled barrier.
			p.layerScale = x
			p.layerHalvesP = true
		} else {
			grandprod.HalvesInto(l1, r1, p.trees[0][i+1])
			grandprod.HalvesInto(l2, r2, p.trees[1][i+1])
			p.layerHalvesP = false
		}
		if scaled {
			p.l2Scaled = true
			p.lambdaInv.Inverse(&x)
			p.layerGruen = true
			p.layerClaim.Mul(&x, &p.v2Claim).Add(&p.layerClaim, &p.v1Claim)
			p.tablesBuf[0], p.tablesBuf[1], p.tablesBuf[2], p.tablesBuf[3] = l1, r1, l2, r2
			p.tables = p.tablesBuf[:4]
		} else {
			eq[0].SetOne()
			if i > 0 {
				eq.Eq(p.z)
			}
			p.l2Scaled = false
			p.layerGruen = false
			p.g = grandprod.Gate(x)
			p.tablesBuf[0], p.tablesBuf[1], p.tablesBuf[2], p.tablesBuf[3], p.tablesBuf[4] = eq, l1, r1, l2, r2
			p.tables = p.tablesBuf[:5]
		}
	case evLayerValues:
	case evLayerEnd:
		// Next layer claims: V_1(r, t) = l1 + t*(r1 - l1), V_2(r, t) = l2 + t*(r2 - l2)
		var d fr.Element
		d.Sub(&p.vals[1], &p.vals[0])
		p.v1Claim.Mul(&x, &d).Add(&p.v1Claim, &p.vals[0])
		d.Sub(&p.vals[3], &p.vals[2])
		p.v2Claim.Mul(&x, &d).Add(&p.v2Claim, &p.vals[2])

		if len(p.point)+1 <= len(p.zBuf) {
			n := copy(p.zBuf[:], p.point)
			p.zBuf[n] = x
			p.z = p.zBuf[:n+1]
		} else {
			p.z = append(append([]fr.Element(nil), p.point...), x)
		}
		p.layer++
	}

	return nil
}

// layerValues is called right after a layer's sumcheck: the folded tables
// then hold V(r,0), V(r,1) for both trees.
func (p *proverSide) layerValues() {
	var l1, r1, l2, r2 fr.Element
	if p.layerGruen {
		l1, r1, l2, r2 = p.tables[0][0], p.tables[1][0], p.tables[2][0], p.tables[3][0]
	} else {
		l1, r1, l2, r2 = p.tables[1][0], p.tables[2][0], p.tables[3][0], p.tables[4][0]
	}
	if p.l2Scaled {
		l2.Mul(&l2, &p.lambdaInv)
	}
	var p1, p2 fr.Element
	p1.Mul(&l1, &r1)
	p2.Mul(&l2, &r2)
	if p.cheat == cheatRootAndProduct && p.layer == 0 {
		p2 = p.trees[0][0][0]
	}
	p.vals = [6]fr.Element{l1, r1, l2, r2, p1, p2}
	p.mult[0] = append(p.mult[0], l1, l2)
	p.mult[1] = append(p.mult[1], r1, r2)
	p.mult[2] = append(p.mult[2], p1, p2)
}

// gateTimesEq defines the degree of the gate polynomial times eq for the
// verifier's sumcheck round shape check; the prover uses Gruen's trick.
var gateTimesEq = sumcheck.Gate{
	Degree: gate.Degree + 1,
}

// ---------------------------------------------------------------------------
// verifier

type verifierSide struct {
	public          []fr.Element
	nbPublic        int
	commIndexes     []int
	bChals          []fr.Element
	lookupTableVars int
	lookupQueryVars int
	pairedGate      bool
	numVars         int
	size            int
	proof           *Proof
	point           []fr.Element

	claim  cbip.Affine // running claim of the sumcheck in progress
	cs     cbip.Constraints
	claims []Claim

	tau         []fr.Element
	tauBuf      [32]fr.Element
	beta, gamma fr.Element
	c           [2]cbip.Affine // claims on the two trees
	z           []fr.Element
	zBuf        []fr.Element
	gateRBuf    []fr.Element
	layerRBuf   []fr.Element
	colArena    []fr.Element
	luQBuf      []fr.Element
	luTBuf      []fr.Element
	luZBuf      []fr.Element
	luColArena  []fr.Element
	lambda      fr.Element
	vals        [6]cbip.Affine
	layer       int
}

func (v *verifierSide) reset(public []fr.Element, nbPublic int, commIndexes []int, bChals []fr.Element, lookupTableVars, lookupQueryVars int, pairedGate bool) {
	v.public = public
	v.nbPublic = nbPublic
	v.commIndexes = commIndexes
	v.bChals = bChals
	v.lookupTableVars = lookupTableVars
	v.lookupQueryVars = lookupQueryVars
	v.pairedGate = pairedGate
	v.proof = nil
	v.point = nil
	v.claim = cbip.Affine{}
	v.tau = nil
	v.z = nil
	v.layer = 0
}

func (v *verifierSide) sumcheck(tr sumcheck.Challenger, tape *cbip.Tape, ph phase, _ int, rounds *[][]fr.Element) ([]fr.Element, error) {
	degree := gateTimesEq.Degree
	var dst []fr.Element
	if ph == phaseLayer {
		degree = 3
		dst = v.layerRBuf[:len(*rounds)]
	} else {
		dst = v.gateRBuf[:len(*rounds)]
	}
	claim, err := cbip.VerifyRoundsInto(dst, tr, tape, v.claim, degree, *rounds)
	if err != nil {
		return nil, err
	}
	v.claim = claim

	return dst, nil
}

func (v *verifierSide) send(tape *cbip.Tape, id msg, slot *fr.Element) {
	m := tape.Unmask(*slot)
	switch id {
	case msgRoot1:
		v.c[0] = m
	case msgRoot2:
		v.c[1] = m
	default:
		v.vals[id-msgL1] = m
	}
}

func (v *verifierSide) reveal(msg, *fr.Element) {}

func (v *verifierSide) zero() cbip.Affine { return cbip.Constant(fr.Element{}, v.size) }

func (v *verifierSide) step(_ sumcheck.Challenger, tape *cbip.Tape, id event, x fr.Element) error {
	p := v.proof
	switch id {
	case evGateStart:
		v.tau = v.point
		v.claim = v.zero() // the zerocheck claims the sum 0
	case evGateEnd:
		// final claim = gate_ext(values at r)·eq(r, τ); all values are in clear
		r := v.point
		var vals [9]fr.Element
		copy(vals[:5], p.GateEvals[:5])
		vals[5] = publicInputAtExt(v.public, v.nbPublic, v.commIndexes, v.bChals, r) // computed by the verifier, not claimed
		copy(vals[6:], p.GateEvals[5:])
		want := gate.Eval(vals[:])
		var term fr.Element
		for d := range v.bChals {
			term.Mul(&p.QcpEvals[d], &p.BEvals[d])
			want.Add(&want, &term)
		}
		if v.pairedGate {
			pe := p.PairedGateEvals
			for d := range 4 {
				term.Mul(&pe[d], &pe[4+d])
				want.Add(&want, &term)
			}
		}
		eq := fr.One()
		if len(r) > 0 {
			eq = polynomial.EvalEq(r, v.tau)
		}
		want.Mul(&want, &eq).Neg(&want)
		v.claim.C.Add(&v.claim.C, &want)
		v.cs.Linear = append(v.cs.Linear, v.claim)

		var zero, one fr.Element
		one.SetOne()
		nbColSlots := 3
		if v.pairedGate {
			nbColSlots = 7 // a(r), b(r), c(r), d(r), a(r_flip), b(r_flip), c(r_flip)
		}
		needCol := nbColSlots * (len(r) + 2)
		if cap(v.colArena) < needCol {
			v.colArena = make([]fr.Element, needCol)
		}
		colArena := v.colArena[:needCol]
		columnAt := func(idx int, b0, b1 fr.Element, pt []fr.Element) []fr.Element {
			off := idx * (len(pt) + 2)
			s := colArena[off : off+len(pt)+2 : off+len(pt)+2]
			s[0], s[1] = b0, b1
			copy(s[2:], pt)

			return s
		}
		col0 := columnAt(0, zero, zero, r)
		v.claims = append(v.claims,
			Claim{Oracle: OracleQL, Point: r, Value: p.GateEvals[0]},
			Claim{Oracle: OracleQR, Point: r, Value: p.GateEvals[1]},
			Claim{Oracle: OracleQM, Point: r, Value: p.GateEvals[2]},
			Claim{Oracle: OracleQO, Point: r, Value: p.GateEvals[3]},
			Claim{Oracle: OracleQC, Point: r, Value: p.GateEvals[4]},
			Claim{Oracle: OracleW, Point: col0, Value: p.GateEvals[5]},                      // a(r)
			Claim{Oracle: OracleW, Point: columnAt(1, zero, one, r), Value: p.GateEvals[6]}, // b(r)
			Claim{Oracle: OracleW, Point: columnAt(2, one, zero, r), Value: p.GateEvals[7]}, // c(r)
		)
		if v.pairedGate {
			pe := p.PairedGateEvals
			col3 := columnAt(3, one, one, r) // d(r)
			col0F := columnAt(4, zero, zero, r)
			col1F := columnAt(5, zero, one, r)
			col2F := columnAt(6, one, zero, r)
			// Flip the LSB coordinate r[len(r)-1] -> 1 - r[len(r)-1].
			if len(r) > 0 {
				var oneMinusLast fr.Element
				oneMinusLast.Sub(&one, &r[len(r)-1])
				lastIdx := len(r) + 1
				col0F[lastIdx] = oneMinusLast
				col1F[lastIdx] = oneMinusLast
				col2F[lastIdx] = oneMinusLast
			}
			v.claims = append(v.claims,
				Claim{Oracle: OracleQ2, OracleIdx: 0, Point: r, Value: pe[0]}, // qLA(r)
				Claim{Oracle: OracleQ2, OracleIdx: 1, Point: r, Value: pe[1]}, // qRB(r)
				Claim{Oracle: OracleQ2, OracleIdx: 2, Point: r, Value: pe[2]}, // qOC(r)
				Claim{Oracle: OracleQ2, OracleIdx: 3, Point: r, Value: pe[3]}, // qD(r)
				Claim{Oracle: OracleW, Point: col0F, Value: pe[4]},            // a(r_flip)
				Claim{Oracle: OracleW, Point: col1F, Value: pe[5]},            // b(r_flip)
				Claim{Oracle: OracleW, Point: col2F, Value: pe[6]},            // c(r_flip)
				Claim{Oracle: OracleW, Point: col3, Value: pe[7]},             // d(r)
			)
		}
		for d := range v.bChals {
			v.claims = append(v.claims,
				Claim{Oracle: OracleQcp, OracleIdx: d, Point: r, Value: p.QcpEvals[d]},
				Claim{Oracle: OracleB, OracleIdx: d, Point: col0, Value: p.BEvals[d]},
			)
		}
	case evWiringStart:
		v.beta, v.gamma = v.point[0], v.point[1]
		v.layer, v.z = 0, nil
	case evRoots:
		// the two products are equal
		var minusOne fr.Element
		minusOne.SetOne()
		minusOne.Neg(&minusOne)
		l2 := [2]fr.Element{fr.One(), minusOne}
		v.cs.Linear = append(v.cs.Linear, tape.Combination(l2[:], v.c[:]))
	case evLayerStart:
		v.lambda = x
		l2 := [2]fr.Element{fr.One(), x}
		v.claim = tape.Combination(l2[:], v.c[:])
	case evLayerValues:
		// the two products are what the prover says they are …
		v.cs.Mult = append(v.cs.Mult,
			[3]cbip.Affine{v.vals[0], v.vals[1], v.vals[4]},
			[3]cbip.Affine{v.vals[2], v.vals[3], v.vals[5]},
		)
		// … and eq(z, r)·(P₁ + λ·P₂) is the sumcheck's final claim
		eq := fr.One()
		if v.layer > 0 {
			eq = polynomial.EvalEq(v.z, v.point)
		}
		var eqLambda, minusOne fr.Element
		eqLambda.Mul(&eq, &v.lambda)
		minusOne.SetOne()
		minusOne.Neg(&minusOne)
		l3 := [3]fr.Element{eq, eqLambda, minusOne}
		m3 := [3]cbip.Affine{v.vals[4], v.vals[5], v.claim}
		v.cs.Linear = append(v.cs.Linear, tape.Combination(l3[:], m3[:]))
	case evLayerEnd:
		// one claim per tree on the line through its two children
		var oneMinus fr.Element
		oneMinus.SetOne()
		oneMinus.Sub(&oneMinus, &x)
		l2 := [2]fr.Element{oneMinus, x}
		v.c[0] = tape.Combination(l2[:], v.vals[0:2])
		v.c[1] = tape.Combination(l2[:], v.vals[2:4])
		v.z = append(v.zBuf[:0], v.point...)
		v.z = append(v.z, x)
		v.layer++
	case evWiringEnd:
		// the leaves are γ + s_id + β·w and γ + s_σ + β·w, at q = v.z
		var bw, want fr.Element
		bw.Mul(&v.beta, &p.WAt).Add(&bw, &v.gamma)
		id := permcheck.IdentityLabel(v.z)
		want.Add(&bw, &id).Neg(&want)
		v.c[0].C.Add(&v.c[0].C, &want)
		v.cs.Linear = append(v.cs.Linear, v.c[0])
		want.Add(&bw, &p.SigmaAt).Neg(&want)
		v.c[1].C.Add(&v.c[1].C, &want)
		v.cs.Linear = append(v.cs.Linear, v.c[1])
		v.claims = append(v.claims,
			Claim{Oracle: OracleW, Point: v.z, Value: p.WAt},
			Claim{Oracle: OracleSigma, Point: v.z, Value: p.SigmaAt},
		)
	}

	return nil
}
