/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"crypto/sha256"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/gvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/transcript"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// ErrProofShape is returned when a PIOP proof has mismatched round/layer lengths.
var ErrProofShape = errors.New("goldilocks/piop: invalid proof shape")

// Oracle identifies which committed polynomial a PIOP evaluation claim refers to.
type Oracle uint8

const (
	OracleQL Oracle = iota
	OracleQR
	OracleQM
	OracleQO
	OracleQC
	OracleSigma
	OracleW
	OracleQTbl
	OracleQActive
	OracleLTbl
	OracleLKey
	OracleLVal
	OracleQLA
	OracleQRB
	OracleQOC
	OracleQD
)

// Claim is an evaluation claim left by the PIOP for WHIR to open.
type Claim struct {
	Oracle Oracle
	Point  []e4.E4
	Value  e4.E4
}

// AffineTerm is one summand Coef * pad[Idx] of an E4 affine map on the CBIP pad.
type AffineTerm struct {
	Idx  int
	Coef e4.E4
}

// Affine represents C + Σ Terms[i].Coef * pad[Terms[i].Idx] over F_{p^4}.
type Affine struct {
	C     e4.E4
	Terms []AffineTerm
}

func constAffine(c e4.E4) Affine { return Affine{C: c} }

func (a Affine) add(b Affine) Affine {
	var c e4.E4
	c.Add(&a.C, &b.C)
	terms := make([]AffineTerm, len(a.Terms)+len(b.Terms))
	copy(terms, a.Terms)
	copy(terms[len(a.Terms):], b.Terms)

	return Affine{C: c, Terms: terms}
}

func (a Affine) sub(b Affine) Affine {
	var negOne e4.E4
	negOne.SetOne()
	negOne.Neg(&negOne)

	return a.add(b.scale(negOne))
}

func (a Affine) scale(s e4.E4) Affine {
	if s.IsZero() {
		return Affine{}
	}
	var c e4.E4
	c.Mul(&a.C, &s)
	terms := make([]AffineTerm, len(a.Terms))
	for i, tm := range a.Terms {
		terms[i].Idx = tm.Idx
		terms[i].Coef.Mul(&tm.Coef, &s)
	}

	return Affine{C: c, Terms: terms}
}

func (a Affine) eval(pad []e4.E4) e4.E4 {
	res := a.C
	var term e4.E4
	for _, tm := range a.Terms {
		term.Mul(&tm.Coef, &pad[tm.Idx])
		res.Add(&res, &term)
	}

	return res
}

// LayerProof holds one GKR grand-product layer's CBIP-masked sumcheck rounds
// and masked child evaluations (L1, R1, L2, R2).
type LayerProof struct {
	Rounds [][2]e4.E4 // length == layer index (degree-2 Gruen: t1, t2)
	L1, R1 e4.E4      // masked left/right of num tree
	L2, R2 e4.E4      // masked left/right of den tree
}

// Proof holds all HyperPlonk PIOP messages (CBIP-masked for HVZK).
type Proof struct {
	WCommit         whir.Digest
	WOOD            e4.E4
	Gate            [][3]e4.E4 // mu rounds of masked degree-3 Gruen evals (t1, t2, t3)
	GateEvals       [8]e4.E4   // qL, qR, qM, qO, qC, a, b, c at r
	GatePairedEvals *[8]e4.E4  // optional M2+M3: qLA, qRB, qOC, qD, d(r), a(rFlip), b(rFlip), c(rFlip)
	Root1           e4.E4      // masked num root
	Root2           e4.E4      // masked den root
	Layers          []LayerProof
	WEval           e4.E4 // w(q)
	SigmaEval       e4.E4 // sigma(q)
	Lookup          *LookupProof
	Lin             []e4.E4
}

// padTape manages sequential consumption of E4 CBIP pad coordinates.
type padTape struct {
	pad []e4.E4 // nil on verifier
	pos int
}

func (t *padTape) mask(v e4.E4) e4.E4 {
	var out e4.E4
	out.Add(&v, &t.pad[t.pos])
	t.pos++

	return out
}

func (t *padTape) unmask(masked e4.E4) Affine {
	var negOne e4.E4
	negOne.SetOne()
	negOne.Neg(&negOne)
	idx := t.pos
	t.pos++

	return Affine{C: masked, Terms: []AffineTerm{{Idx: idx, Coef: negOne}}}
}

// InitTranscript creates the PIOP transcript bound to vkDigest and public inputs.
func InitTranscript(vkDigest [sha256.Size]byte, public []fr.Element) *transcript.Transcript {
	tr := transcript.New("piop")
	tr.Append("vk", vkDigest[:])
	tr.AppendBase("public", public...)

	return tr
}

// Prove runs the Goldilocks HyperPlonk PIOP prover over column-major base-field
// wire slab wCol (len 4n), CBIP pad (len BasePadSize(mu)), and witness commitment.
// Returns the PIOP proof, evaluation claims, CBIP linear constraints on pad,
// and the advanced transcript ready for WHIR opening.
func Prove(
	idx *Index,
	vkDigest [sha256.Size]byte,
	public []fr.Element,
	wCol []fr.Element,
	pad []e4.E4,
	wRoot whir.Digest,
	wOODFn func(z e4.E4) e4.E4,
) (*Proof, []Claim, []Affine, *transcript.Transcript, error) {
	if len(public) != idx.NbPublic {
		return nil, nil, nil, nil, ErrPublicInputs
	}
	mu := idx.NumVars
	n := 1 << mu
	d := mu + 2

	tr := InitTranscript(vkDigest, public)
	tr.Append("w/root", wRoot[:])
	zOOD := tr.Challenge("w/ood")
	wOOD := wOODFn(zOOD)
	tr.AppendE4("w/ood_val", wOOD)

	proof := &Proof{
		WCommit: wRoot,
		WOOD:    wOOD,
		Gate:    make([][3]e4.E4, mu),
		Layers:  make([]LayerProof, d),
	}
	tape := &padTape{pad: pad}
	claims := []Claim{{Oracle: OracleW, Point: whir.Pow(zOOD, d), Value: wOOD}}
	var linear []Affine
	var mults [][3]Affine // (A, B, C) enforcing A * B == C

	// ── 1. Gate Zerocheck (LSB-first folding) ──
	tau := make([]e4.E4, mu)
	for i := range mu {
		tau[i] = tr.Challenge("gate/tau")
	}

	// Round 0 operates directly on base-field tables (patching QC with -public
	// in a small pooled base-field copy) and folds directly into mu-1 E4 slabs.
	qCBase := make([]fr.Element, n)
	copy(qCBase, idx.QC)
	for i := range idx.NbPublic {
		qCBase[i].Sub(&qCBase[i], &public[i])
	}

	qL := whir.GetE4Slab(mu - 1)
	qR := whir.GetE4Slab(mu - 1)
	qM := whir.GetE4Slab(mu - 1)
	qO := whir.GetE4Slab(mu - 1)
	qC := whir.GetE4Slab(mu - 1)
	wa := whir.GetE4Slab(mu - 1)
	wb := whir.GetE4Slab(mu - 1)
	wc := whir.GetE4Slab(mu - 1)
	eqBuf := whir.GetE4Slab(mu - 1)
	var qLA, qRB, qOC, qD, wd, waF, wbF, wcF []e4.E4
	if idx.PairedGate {
		qLA = whir.GetE4Slab(mu - 1)
		qRB = whir.GetE4Slab(mu - 1)
		qOC = whir.GetE4Slab(mu - 1)
		qD = whir.GetE4Slab(mu - 1)
		wd = whir.GetE4Slab(mu - 1)
		waF = whir.GetE4Slab(mu - 1)
		wbF = whir.GetE4Slab(mu - 1)
		wcF = whir.GetE4Slab(mu - 1)
	}
	defer func() {
		whir.PutE4Slab(qL[:cap(qL)], mu-1)
		whir.PutE4Slab(qR[:cap(qR)], mu-1)
		whir.PutE4Slab(qM[:cap(qM)], mu-1)
		whir.PutE4Slab(qO[:cap(qO)], mu-1)
		whir.PutE4Slab(qC[:cap(qC)], mu-1)
		whir.PutE4Slab(wa[:cap(wa)], mu-1)
		whir.PutE4Slab(wb[:cap(wb)], mu-1)
		whir.PutE4Slab(wc[:cap(wc)], mu-1)
		whir.PutE4Slab(eqBuf[:cap(eqBuf)], mu-1)
		if idx.PairedGate {
			whir.PutE4Slab(qLA[:cap(qLA)], mu-1)
			whir.PutE4Slab(qRB[:cap(qRB)], mu-1)
			whir.PutE4Slab(qOC[:cap(qOC)], mu-1)
			whir.PutE4Slab(qD[:cap(qD)], mu-1)
			whir.PutE4Slab(wd[:cap(wd)], mu-1)
			whir.PutE4Slab(waF[:cap(waF)], mu-1)
			whir.PutE4Slab(wbF[:cap(wbF)], mu-1)
			whir.PutE4Slab(wcF[:cap(wcF)], mu-1)
		}
	}()

	// Precompute eq(tau[round+1..], ·) suffix tables into eqBuf for Gruen evaluation.
	rGate := make([]e4.E4, mu)
	claimAff := constAffine(e4.Zero())
	for round := range mu {
		eq := eqBuf[:1<<(mu-1-round)]
		gvec.Eq(eq, tau[round+1:])
		var t1, t2, t3 e4.E4
		if round == 0 {
			if idx.PairedGate {
				t1, t2, t3 = gvec.GateGruenEvalPairedBase(
					idx.QL, idx.QR, idx.QM, idx.QO, qCBase,
					idx.QLA, idx.QRB, idx.QOC, idx.QD,
					wCol[0:n], wCol[n:2*n], wCol[2*n:3*n], wCol[3*n:4*n], eq,
				)
			} else {
				t1, t2, t3 = gvec.GateGruenEvalBase(idx.QL, idx.QR, idx.QM, idx.QO, qCBase, wCol[0:n], wCol[n:2*n], wCol[2*n:3*n], eq)
			}
		} else {
			if idx.PairedGate {
				t1, t2, t3 = gvec.GateGruenEvalPaired(qL, qR, qM, qO, qC, qLA, qRB, qOC, qD, wa, wb, wc, wd, waF, wbF, wcF, eq)
			} else {
				t1, t2, t3 = gvec.GateGruenEval(qL, qR, qM, qO, qC, wa, wb, wc, eq)
			}
		}
		m1, m2, m3 := tape.mask(t1), tape.mask(t2), tape.mask(t3)
		proof.Gate[round] = [3]e4.E4{m1, m2, m3}
		tr.AppendE4("gate/sc", m1, m2, m3)

		pos0 := tape.pos - 3
		a1 := unmaskAt(m1, pos0)
		a2 := unmaskAt(m2, pos0+1)
		a3 := unmaskAt(m3, pos0+2)
		alpha := tr.Challenge("gate/alpha")
		rGate[round] = alpha
		claimAff = evalGruenDeg3Affine(claimAff, a1, a2, a3, tau[round], alpha)

		if round == 0 {
			gvec.FoldBase(qL, idx.QL, alpha)
			gvec.FoldBase(qR, idx.QR, alpha)
			gvec.FoldBase(qM, idx.QM, alpha)
			gvec.FoldBase(qO, idx.QO, alpha)
			gvec.FoldBase(qC, qCBase, alpha)
			gvec.FoldBase(wa, wCol[0:n], alpha)
			gvec.FoldBase(wb, wCol[n:2*n], alpha)
			gvec.FoldBase(wc, wCol[2*n:3*n], alpha)
			if idx.PairedGate {
				gvec.FoldBase(qLA, idx.QLA, alpha)
				gvec.FoldBase(qRB, idx.QRB, alpha)
				gvec.FoldBase(qOC, idx.QOC, alpha)
				gvec.FoldBase(qD, idx.QD, alpha)
				gvec.FoldBase(wd, wCol[3*n:4*n], alpha)
				gvec.FoldFlipBase(waF, wCol[0:n], alpha)
				gvec.FoldFlipBase(wbF, wCol[n:2*n], alpha)
				gvec.FoldFlipBase(wcF, wCol[2*n:3*n], alpha)
			}
		} else {
			gvec.Fold(qL, qL, alpha)
			gvec.Fold(qR, qR, alpha)
			gvec.Fold(qM, qM, alpha)
			gvec.Fold(qO, qO, alpha)
			gvec.Fold(qC, qC, alpha)
			gvec.Fold(wa, wa, alpha)
			gvec.Fold(wb, wb, alpha)
			gvec.Fold(wc, wc, alpha)
			half := len(qL) / 2
			qL, qR, qM, qO, qC = qL[:half], qR[:half], qM[:half], qO[:half], qC[:half]
			wa, wb, wc = wa[:half], wb[:half], wc[:half]
			if idx.PairedGate {
				gvec.Fold(qLA, qLA, alpha)
				gvec.Fold(qRB, qRB, alpha)
				gvec.Fold(qOC, qOC, alpha)
				gvec.Fold(qD, qD, alpha)
				gvec.Fold(wd, wd, alpha)
				gvec.Fold(waF, waF, alpha)
				gvec.Fold(wbF, wbF, alpha)
				gvec.Fold(wcF, wcF, alpha)
				qLA, qRB, qOC, qD = qLA[:half], qRB[:half], qOC[:half], qD[:half]
				wd, waF, wbF, wcF = wd[:half], waF[:half], wbF[:half], wcF[:half]
			}
		}
	}

	// Reveal raw (unpatched) qC(r) alongside qL, qR, qM, qO, a, b, c.
	qCRaw := whir.EvalMultiLinBase(idx.QC, rGate)
	proof.GateEvals = [8]e4.E4{qL[0], qR[0], qM[0], qO[0], qCRaw, wa[0], wb[0], wc[0]}
	tr.AppendE4("gate/evals", proof.GateEvals[:]...)

	// Final gate zerocheck linear constraint: claimAff == gate(rGate) (Gruen unscaled).
	piR := evalPublicInput(public, rGate)
	var qCEff e4.E4
	qCEff.Sub(&qCRaw, &piR)
	gVal := evalGatePoint(proof.GateEvals[0], proof.GateEvals[1], proof.GateEvals[2], proof.GateEvals[3], qCEff, proof.GateEvals[5], proof.GateEvals[6], proof.GateEvals[7])
	if idx.PairedGate {
		pe := [8]e4.E4{qLA[0], qRB[0], qOC[0], qD[0], wd[0], waF[0], wbF[0], wcF[0]}
		proof.GatePairedEvals = &pe
		tr.AppendE4("gate/paired_evals", pe[:]...)
		var pt e4.E4
		pt.Mul(&pe[0], &pe[5])
		gVal.Add(&gVal, &pt)
		pt.Mul(&pe[1], &pe[6])
		gVal.Add(&gVal, &pt)
		pt.Mul(&pe[2], &pe[7])
		gVal.Add(&gVal, &pt)
		pt.Mul(&pe[3], &pe[4])
		gVal.Add(&gVal, &pt)
	}
	linear = append(linear, claimAff.sub(constAffine(gVal)))

	// Record gate evaluation claims (column-last rotated points: [rGate..., b0, b1]).
	claims = append(claims,
		Claim{Oracle: OracleQL, Point: rGate, Value: proof.GateEvals[0]},
		Claim{Oracle: OracleQR, Point: rGate, Value: proof.GateEvals[1]},
		Claim{Oracle: OracleQM, Point: rGate, Value: proof.GateEvals[2]},
		Claim{Oracle: OracleQO, Point: rGate, Value: proof.GateEvals[3]},
		Claim{Oracle: OracleQC, Point: rGate, Value: proof.GateEvals[4]},
		Claim{Oracle: OracleW, Point: appendColBits(rGate, 0), Value: proof.GateEvals[5]},
		Claim{Oracle: OracleW, Point: appendColBits(rGate, 1), Value: proof.GateEvals[6]},
		Claim{Oracle: OracleW, Point: appendColBits(rGate, 2), Value: proof.GateEvals[7]},
	)
	if idx.PairedGate {
		rFlip := make([]e4.E4, mu)
		copy(rFlip, rGate)
		one := e4.One()
		rFlip[0].Sub(&one, &rGate[0])
		pe := proof.GatePairedEvals
		claims = append(claims,
			Claim{Oracle: OracleQLA, Point: rGate, Value: pe[0]},
			Claim{Oracle: OracleQRB, Point: rGate, Value: pe[1]},
			Claim{Oracle: OracleQOC, Point: rGate, Value: pe[2]},
			Claim{Oracle: OracleQD, Point: rGate, Value: pe[3]},
			Claim{Oracle: OracleW, Point: appendColBits(rGate, 3), Value: pe[4]},
			Claim{Oracle: OracleW, Point: appendColBits(rFlip, 0), Value: pe[5]},
			Claim{Oracle: OracleW, Point: appendColBits(rFlip, 1), Value: pe[6]},
			Claim{Oracle: OracleW, Point: appendColBits(rFlip, 2), Value: pe[7]},
		)
	}

	// ── 2. Wiring Permutation Check (Grand-Product GKR) ──
	beta := tr.Challenge("wiring/beta")
	gamma := tr.Challenge("wiring/gamma")

	// Build binary product trees (layer d = leaves of len 4n, layer 0 = root of len 1).
	numTree := make([][]e4.E4, d+1)
	denTree := make([][]e4.E4, d+1)
	numTree[d] = whir.GetE4Slab(d)
	denTree[d] = whir.GetE4Slab(d)
	defer func() {
		for i := range numTree {
			whir.PutE4Slab(numTree[i], i)
			whir.PutE4Slab(denTree[i], i)
		}
	}()
	gvec.WiringLeaves(numTree[d], denTree[d], wCol, idx.Sigma, 0, beta, gamma)
	for lvl := d - 1; lvl >= 0; lvl-- {
		sz := 1 << lvl
		numTree[lvl] = whir.GetE4Slab(lvl)
		denTree[lvl] = whir.GetE4Slab(lvl)
		nDst, dDst := numTree[lvl], denTree[lvl]
		nSrc, dSrc := numTree[lvl+1], denTree[lvl+1]
		if sz >= 1024 && par.Workers() > 1 {
			par.Range(sz, max(256, sz/par.Workers()), func(s, e int) {
				for i := s; i < e; i++ {
					nDst[i].Mul(&nSrc[2*i], &nSrc[2*i+1])
					dDst[i].Mul(&dSrc[2*i], &dSrc[2*i+1])
				}
			})
		} else {
			for i := range sz {
				nDst[i].Mul(&nSrc[2*i], &nSrc[2*i+1])
				dDst[i].Mul(&dSrc[2*i], &dSrc[2*i+1])
			}
		}
	}

	proof.Root1 = tape.mask(numTree[0][0])
	r1Aff := unmaskAt(proof.Root1, tape.pos-1)
	proof.Root2 = tape.mask(denTree[0][0])
	r2Aff := unmaskAt(proof.Root2, tape.pos-1)
	tr.AppendE4("wiring/roots", proof.Root1, proof.Root2)
	// Enforce root1 == root2.
	linear = append(linear, r1Aff.sub(r2Aff))

	curPoint := []e4.E4{}
	curNumAff := r1Aff
	curDenAff := r2Aff

	for lvl := range d {
		lam := tr.Challenge("wiring/lambda")
		// Running claim: curNumAff + lam * curDenAff
		layerClaim := curNumAff.add(curDenAff.scale(lam))

		// Extract left (even) and right (odd) halves of layer lvl+1 (length 2^lvl each).
		sz := 1 << lvl
		l1 := whir.GetE4Slab(lvl)
		r1 := whir.GetE4Slab(lvl)
		l2 := whir.GetE4Slab(lvl)
		r2 := whir.GetE4Slab(lvl)
		defer func(a, b, c, d []e4.E4, lg int) {
			whir.PutE4Slab(a[:cap(a)], lg)
			whir.PutE4Slab(b[:cap(b)], lg)
			whir.PutE4Slab(c[:cap(c)], lg)
			whir.PutE4Slab(d[:cap(d)], lg)
		}(l1, r1, l2, r2, lvl)
		for i := range sz {
			l1[i] = numTree[lvl+1][2*i]
			r1[i] = numTree[lvl+1][2*i+1]
			l2[i] = denTree[lvl+1][2*i]
			r2[i] = denTree[lvl+1][2*i+1]
		}

		lp := LayerProof{Rounds: make([][2]e4.E4, lvl)}
		nextPt := make([]e4.E4, lvl)
		for round := range lvl {
			eq := make([]e4.E4, 1<<(lvl-1-round))
			gvec.Eq(eq, curPoint[round+1:])
			t1, t2 := gvec.LayerGruenEval(l1, r1, l2, r2, eq, lam)
			m1, m2 := tape.mask(t1), tape.mask(t2)
			lp.Rounds[round] = [2]e4.E4{m1, m2}
			tr.AppendE4("wiring/sc", m1, m2)

			pos0 := tape.pos - 2
			a1 := unmaskAt(m1, pos0)
			a2 := unmaskAt(m2, pos0+1)
			alpha := tr.Challenge("wiring/alpha")
			nextPt[round] = alpha
			layerClaim = evalGruenDeg2Affine(layerClaim, a1, a2, curPoint[round], alpha)

			gvec.Fold(l1, l1, alpha)
			gvec.Fold(r1, r1, alpha)
			gvec.Fold(l2, l2, alpha)
			gvec.Fold(r2, r2, alpha)
			half := len(l1) / 2
			l1, r1, l2, r2 = l1[:half], r1[:half], l2[:half], r2[:half]
		}

		// Mask the 4 child evaluations (L1, R1, L2, R2).
		lp.L1 = tape.mask(l1[0])
		l1Aff := unmaskAt(lp.L1, tape.pos-1)
		lp.R1 = tape.mask(r1[0])
		r1Aff := unmaskAt(lp.R1, tape.pos-1)
		lp.L2 = tape.mask(l2[0])
		l2Aff := unmaskAt(lp.L2, tape.pos-1)
		lp.R2 = tape.mask(r2[0])
		r2Aff := unmaskAt(lp.R2, tape.pos-1)
		tr.AppendE4("wiring/vals", lp.L1, lp.R1, lp.L2, lp.R2)
		proof.Layers[lvl] = lp

		// Allocate 2 masked product wires P1 = L1*R1, P2 = L2*R2 and enforce
		// layerClaim == eq(curPoint, nextPt) * (P1 + lam*P2).
		var p1Val, p2Val e4.E4
		p1Val.Mul(&l1[0], &r1[0])
		p2Val.Mul(&l2[0], &r2[0])
		mP1 := tape.mask(p1Val)
		p1Aff := unmaskAt(mP1, tape.pos-1)
		mP2 := tape.mask(p2Val)
		p2Aff := unmaskAt(mP2, tape.pos-1)
		proof.Lin = append(proof.Lin, mP1, mP2)
		tr.AppendE4("wiring/prods", mP1, mP2)

		mults = append(mults, [3]Affine{l1Aff, r1Aff, p1Aff}, [3]Affine{l2Aff, r2Aff, p2Aff})
		rhs := p1Aff.add(p2Aff.scale(lam))
		linear = append(linear, layerClaim.sub(rhs))

		// Fold left/right into next layer's single claim at [t, nextPt...].
		tChal := tr.Challenge("wiring/t")
		one := e4.One()
		var oneMinusT e4.E4
		oneMinusT.Sub(&one, &tChal)
		curNumAff = l1Aff.scale(oneMinusT).add(r1Aff.scale(tChal))
		curDenAff = l2Aff.scale(oneMinusT).add(r2Aff.scale(tChal))
		// Note: l1[i] = tree[2*i] (bit 0 = 0), r1[i] = tree[2*i+1] (bit 0 = 1),
		// so bit 0 is tChal (LSB) and bits 1..lvl are nextPt!
		curPoint = append([]e4.E4{tChal}, nextPt...)
	}

	// Reveal leaf evaluations w(curPoint) and sigma(curPoint) (column-major!).
	proof.WEval = whir.EvalMultiLinBase(wCol, curPoint)
	proof.SigmaEval = whir.EvalMultiLinBase(idx.Sigma, curPoint)
	tr.AppendE4("wiring/leaf", proof.WEval, proof.SigmaEval)

	// Leaf linear constraints:
	//   curNumAff == gamma + id(curPoint) + beta * w(curPoint)
	//   curDenAff == gamma + sigma(curPoint) + beta * w(curPoint)
	idVal := evalIdentity(curPoint)
	var bw, wantNum, wantDen e4.E4
	bw.Mul(&beta, &proof.WEval)
	wantNum.Add(&gamma, &bw)
	wantNum.Add(&wantNum, &idVal)
	wantDen.Add(&gamma, &bw)
	wantDen.Add(&wantDen, &proof.SigmaEval)
	linear = append(linear, curNumAff.sub(constAffine(wantNum)), curDenAff.sub(constAffine(wantDen)))

	// Convert column-major curPoint = [rowBits (mu), colBits (2)] to column-last
	// (same! Wait: in column-major, pos = col*n + row, so bits 0..mu-1 are row,
	// bits mu..mu+1 are col! In column-last wRot, pos = 4*row + col, so bits
	// 0..1 are col and bits 2..mu+1 are row! Rotate accordingly!)
	rotQ := colMajorToColLast(curPoint, mu)
	claims = append(claims,
		Claim{Oracle: OracleW, Point: rotQ, Value: proof.WEval},
		Claim{Oracle: OracleSigma, Point: rotQ, Value: proof.SigmaEval},
	)

	// ── 2b. Optional Native LogUp-GKR Lookup Check ──
	if idx.HasLookups() {
		proveLookup(idx, wCol, tr, tape, proof, &claims, &mults, &linear)
	}

	// ── 3. CBIP Linearization of all masked products A_i * B_i == C_i ──
	linProof, linConstraints := proveLinearization(tr, tape, pad, mults)
	proof.Lin = append(proof.Lin, linProof...)
	linear = append(linear, linConstraints...)

	return proof, claims, linear, tr, nil
}

// Verify runs the Goldilocks HyperPlonk PIOP verifier, returning the evaluation
// claims, CBIP linear constraints on the pad, and the advanced transcript.
func Verify(
	mu, nbPublic, kQ, kT int,
	pairedGate bool,
	vkDigest [sha256.Size]byte,
	public []fr.Element,
	proof *Proof,
) ([]Claim, []Affine, *transcript.Transcript, error) {
	if len(public) != nbPublic {
		return nil, nil, nil, ErrPublicInputs
	}
	d := mu + 2
	if proof == nil || len(proof.Gate) != mu || len(proof.Layers) != d {
		return nil, nil, nil, ErrProofShape
	}
	if pairedGate != (proof.GatePairedEvals != nil) {
		return nil, nil, nil, ErrProofShape
	}
	for lvl := range d {
		if len(proof.Layers[lvl].Rounds) != lvl {
			return nil, nil, nil, ErrProofShape
		}
	}
	expectedMults := 2 * d
	if kT > 0 {
		if proof.Lookup == nil || len(proof.Lookup.QueryLayers) != kQ || len(proof.Lookup.TableLayers) != kT {
			return nil, nil, nil, ErrProofShape
		}
		for lvl := range kQ {
			if len(proof.Lookup.QueryLayers[lvl].Rounds) != lvl {
				return nil, nil, nil, ErrProofShape
			}
		}
		for lvl := range kT {
			if len(proof.Lookup.TableLayers[lvl].Rounds) != lvl {
				return nil, nil, nil, ErrProofShape
			}
		}
		expectedMults += 2 + 3*kQ + 3*kT
	} else if proof.Lookup != nil {
		return nil, nil, nil, ErrProofShape
	}
	// Expected proof.Lin: expectedMults product masks + (expectedMults + 1) masked Q coeffs + 2 (A(z), B(z)).
	if len(proof.Lin) != 2*expectedMults+3 {
		return nil, nil, nil, ErrProofShape
	}

	tr := InitTranscript(vkDigest, public)
	tr.Append("w/root", proof.WCommit[:])
	zOOD := tr.Challenge("w/ood")
	tr.AppendE4("w/ood_val", proof.WOOD)

	tape := &padTape{}
	claims := []Claim{{Oracle: OracleW, Point: whir.Pow(zOOD, d), Value: proof.WOOD}}
	var linear []Affine
	var mults [][3]Affine

	// ── 1. Gate Zerocheck ──
	tau := make([]e4.E4, mu)
	for i := range mu {
		tau[i] = tr.Challenge("gate/tau")
	}
	rGate := make([]e4.E4, mu)
	claimAff := constAffine(e4.Zero())
	for round := range mu {
		m1, m2, m3 := proof.Gate[round][0], proof.Gate[round][1], proof.Gate[round][2]
		a1 := tape.unmask(m1)
		a2 := tape.unmask(m2)
		a3 := tape.unmask(m3)
		tr.AppendE4("gate/sc", m1, m2, m3)
		alpha := tr.Challenge("gate/alpha")
		rGate[round] = alpha
		claimAff = evalGruenDeg3Affine(claimAff, a1, a2, a3, tau[round], alpha)
	}
	tr.AppendE4("gate/evals", proof.GateEvals[:]...)

	piR := evalPublicInput(public, rGate)
	var qCEff e4.E4
	qCEff.Sub(&proof.GateEvals[4], &piR)
	gVal := evalGatePoint(proof.GateEvals[0], proof.GateEvals[1], proof.GateEvals[2], proof.GateEvals[3], qCEff, proof.GateEvals[5], proof.GateEvals[6], proof.GateEvals[7])
	if pairedGate {
		pe := proof.GatePairedEvals
		tr.AppendE4("gate/paired_evals", pe[:]...)
		var pt e4.E4
		pt.Mul(&pe[0], &pe[5])
		gVal.Add(&gVal, &pt)
		pt.Mul(&pe[1], &pe[6])
		gVal.Add(&gVal, &pt)
		pt.Mul(&pe[2], &pe[7])
		gVal.Add(&gVal, &pt)
		pt.Mul(&pe[3], &pe[4])
		gVal.Add(&gVal, &pt)
	}
	linear = append(linear, claimAff.sub(constAffine(gVal)))

	claims = append(claims,
		Claim{Oracle: OracleQL, Point: rGate, Value: proof.GateEvals[0]},
		Claim{Oracle: OracleQR, Point: rGate, Value: proof.GateEvals[1]},
		Claim{Oracle: OracleQM, Point: rGate, Value: proof.GateEvals[2]},
		Claim{Oracle: OracleQO, Point: rGate, Value: proof.GateEvals[3]},
		Claim{Oracle: OracleQC, Point: rGate, Value: proof.GateEvals[4]},
		Claim{Oracle: OracleW, Point: appendColBits(rGate, 0), Value: proof.GateEvals[5]},
		Claim{Oracle: OracleW, Point: appendColBits(rGate, 1), Value: proof.GateEvals[6]},
		Claim{Oracle: OracleW, Point: appendColBits(rGate, 2), Value: proof.GateEvals[7]},
	)
	if pairedGate {
		rFlip := make([]e4.E4, mu)
		copy(rFlip, rGate)
		one := e4.One()
		rFlip[0].Sub(&one, &rGate[0])
		pe := proof.GatePairedEvals
		claims = append(claims,
			Claim{Oracle: OracleQLA, Point: rGate, Value: pe[0]},
			Claim{Oracle: OracleQRB, Point: rGate, Value: pe[1]},
			Claim{Oracle: OracleQOC, Point: rGate, Value: pe[2]},
			Claim{Oracle: OracleQD, Point: rGate, Value: pe[3]},
			Claim{Oracle: OracleW, Point: appendColBits(rGate, 3), Value: pe[4]},
			Claim{Oracle: OracleW, Point: appendColBits(rFlip, 0), Value: pe[5]},
			Claim{Oracle: OracleW, Point: appendColBits(rFlip, 1), Value: pe[6]},
			Claim{Oracle: OracleW, Point: appendColBits(rFlip, 2), Value: pe[7]},
		)
	}

	// ── 2. Wiring Permutation Check ──
	beta := tr.Challenge("wiring/beta")
	gamma := tr.Challenge("wiring/gamma")
	r1Aff := tape.unmask(proof.Root1)
	r2Aff := tape.unmask(proof.Root2)
	tr.AppendE4("wiring/roots", proof.Root1, proof.Root2)
	linear = append(linear, r1Aff.sub(r2Aff))

	curPoint := []e4.E4{}
	curNumAff := r1Aff
	curDenAff := r2Aff
	linPos := 0

	for lvl := range d {
		lam := tr.Challenge("wiring/lambda")
		layerClaim := curNumAff.add(curDenAff.scale(lam))
		lp := &proof.Layers[lvl]
		nextPt := make([]e4.E4, lvl)
		for round := range lvl {
			m1, m2 := lp.Rounds[round][0], lp.Rounds[round][1]
			a1 := tape.unmask(m1)
			a2 := tape.unmask(m2)
			tr.AppendE4("wiring/sc", m1, m2)
			alpha := tr.Challenge("wiring/alpha")
			nextPt[round] = alpha
			layerClaim = evalGruenDeg2Affine(layerClaim, a1, a2, curPoint[round], alpha)
		}
		l1Aff := tape.unmask(lp.L1)
		r1Aff := tape.unmask(lp.R1)
		l2Aff := tape.unmask(lp.L2)
		r2Aff := tape.unmask(lp.R2)
		tr.AppendE4("wiring/vals", lp.L1, lp.R1, lp.L2, lp.R2)

		mP1, mP2 := proof.Lin[linPos], proof.Lin[linPos+1]
		linPos += 2
		p1Aff := tape.unmask(mP1)
		p2Aff := tape.unmask(mP2)
		tr.AppendE4("wiring/prods", mP1, mP2)

		mults = append(mults, [3]Affine{l1Aff, r1Aff, p1Aff}, [3]Affine{l2Aff, r2Aff, p2Aff})
		rhs := p1Aff.add(p2Aff.scale(lam))
		linear = append(linear, layerClaim.sub(rhs))

		tChal := tr.Challenge("wiring/t")
		one := e4.One()
		var oneMinusT e4.E4
		oneMinusT.Sub(&one, &tChal)
		curNumAff = l1Aff.scale(oneMinusT).add(r1Aff.scale(tChal))
		curDenAff = l2Aff.scale(oneMinusT).add(r2Aff.scale(tChal))
		curPoint = append([]e4.E4{tChal}, nextPt...)
	}

	tr.AppendE4("wiring/leaf", proof.WEval, proof.SigmaEval)
	idVal := evalIdentity(curPoint)
	var bw, wantNum, wantDen e4.E4
	bw.Mul(&beta, &proof.WEval)
	wantNum.Add(&gamma, &bw)
	wantNum.Add(&wantNum, &idVal)
	wantDen.Add(&gamma, &bw)
	wantDen.Add(&wantDen, &proof.SigmaEval)
	linear = append(linear, curNumAff.sub(constAffine(wantNum)), curDenAff.sub(constAffine(wantDen)))

	rotQ := colMajorToColLast(curPoint, mu)
	claims = append(claims,
		Claim{Oracle: OracleW, Point: rotQ, Value: proof.WEval},
		Claim{Oracle: OracleSigma, Point: rotQ, Value: proof.SigmaEval},
	)

	// ── 2b. Optional Native LogUp-GKR Lookup Check ──
	if kT > 0 {
		verifyLookup(mu, kQ, kT, tr, tape, proof, &linPos, &claims, &mults, &linear)
	}

	// ── 3. CBIP Linearization ──
	linConstraints := verifyLinearization(tr, tape, proof.Lin[linPos:], mults)
	linear = append(linear, linConstraints...)

	return claims, linear, tr, nil
}

// ── CBIP Linearization (exact polynomial-identity check over F_{p^4}) ──
//
// Proves A_i * B_i == C_i for i = 0..m-1 with 100% HVZK and <= 2m/p^4 soundness:
//   - A(X), B(X) (deg m) interpolate (A_0..A_{m-1}, padA) and (B_0..B_{m-1}, padB) on {0..m}.
//   - C(X) (deg m-1) interpolates (C_0..C_{m-1}) on {0..m-1} (purely linear in pad).
//   - Z(X) = Π_{i=0}^{m-1}(X - i) divides A(X)B(X) - C(X) with quotient Q(X) (deg <= m, m+1 coeffs).
//   - Prover masks all m+1 coeffs of Q(X) with fresh pad coords, commits, draws
//     z ∈ F_{p^4} \ {0..m}, reveals A(z) and B(z) (uniform via padA, padB), and
//     emits 3 affine constraints: A_aff(z) == az, B_aff(z) == bz, C_aff(z) + Z(z)*Q_aff(z) == az*bz.
func proveLinearization(tr *transcript.Transcript, tape *padTape, pad []e4.E4, mults [][3]Affine) ([]e4.E4, []Affine) {
	m := len(mults)
	idxA := tape.pos
	tape.pos++
	idxB := tape.pos
	tape.pos++
	padA := pad[idxA]
	padB := pad[idxB]
	affA := Affine{Terms: []AffineTerm{{Idx: idxA, Coef: e4.One()}}}
	affB := Affine{Terms: []AffineTerm{{Idx: idxB, Coef: e4.One()}}}

	aVals := make([]e4.E4, m+1)
	bVals := make([]e4.E4, m+1)
	cVals := make([]e4.E4, m)
	defer func() {
		clear(aVals)
		clear(bVals)
		clear(cVals)
	}()
	for i := range m {
		aVals[i] = mults[i][0].eval(pad)
		bVals[i] = mults[i][1].eval(pad)
		cVals[i] = mults[i][2].eval(pad)
	}
	aVals[m] = padA
	bVals[m] = padB

	aPoly := interpolateDomain(aVals)
	bPoly := interpolateDomain(bVals)
	cPoly := interpolateDomain(cVals)
	dPoly := polyMul(aPoly, bPoly) // deg <= 2m (len 2m+1)
	for i := range cPoly {
		dPoly[i].Sub(&dPoly[i], &cPoly[i])
	}
	qPoly := polyDivByVanishing(dPoly, m) // deg <= m (len m+1)
	defer func() {
		clear(aPoly)
		clear(bPoly)
		clear(cPoly)
		clear(dPoly)
		clear(qPoly)
	}()

	msgs := make([]e4.E4, m+3)
	qAffs := make([]Affine, m+1)
	for k := range m + 1 {
		msgs[k] = tape.mask(qPoly[k])
		qAffs[k] = unmaskAt(msgs[k], tape.pos-1)
	}
	tr.AppendE4("cbip/q", msgs[:m+1]...)

	z := drawEvalPoint(tr, m+1)
	az := evalPoly(aPoly, z)
	bz := evalPoly(bPoly, z)
	msgs[m+1] = az
	msgs[m+2] = bz
	tr.AppendE4("cbip/ab", az, bz)

	return msgs, buildLinConstraints(z, az, bz, affA, affB, qAffs, mults)
}

func verifyLinearization(tr *transcript.Transcript, tape *padTape, msgs []e4.E4, mults [][3]Affine) []Affine {
	m := len(mults)
	idxA := tape.pos
	tape.pos++
	idxB := tape.pos
	tape.pos++
	affA := Affine{Terms: []AffineTerm{{Idx: idxA, Coef: e4.One()}}}
	affB := Affine{Terms: []AffineTerm{{Idx: idxB, Coef: e4.One()}}}

	qAffs := make([]Affine, m+1)
	for k := range m + 1 {
		qAffs[k] = tape.unmask(msgs[k])
	}
	tr.AppendE4("cbip/q", msgs[:m+1]...)

	z := drawEvalPoint(tr, m+1)
	az := msgs[m+1]
	bz := msgs[m+2]
	tr.AppendE4("cbip/ab", az, bz)

	return buildLinConstraints(z, az, bz, affA, affB, qAffs, mults)
}

func buildLinConstraints(z, az, bz e4.E4, affA, affB Affine, qAffs []Affine, mults [][3]Affine) []Affine {
	m := len(mults)
	lagM1 := lagrangeWeights(z, m+1)
	lagM := lagrangeWeights(z, m)

	aAffZ := affA.scale(lagM1[m])
	bAffZ := affB.scale(lagM1[m])
	cAffZ := constAffine(e4.Zero())
	for i := range m {
		aAffZ = aAffZ.add(mults[i][0].scale(lagM1[i]))
		bAffZ = bAffZ.add(mults[i][1].scale(lagM1[i]))
		cAffZ = cAffZ.add(mults[i][2].scale(lagM[i]))
	}

	// Q_aff(z) = Σ_{k=0}^m z^k * qAffs[k]
	qAffZ := constAffine(e4.Zero())
	zPow := e4.One()
	for k := range m + 1 {
		qAffZ = qAffZ.add(qAffs[k].scale(zPow))
		zPow.Mul(&zPow, &z)
	}

	// Z(z) = Π_{i=0}^{m-1} (z - i)
	zz := e4.One()
	var diff e4.E4
	for i := range m {
		ii := e4.FromUint64(uint64(i))
		diff.Sub(&z, &ii)
		zz.Mul(&zz, &diff)
	}

	var azbz e4.E4
	azbz.Mul(&az, &bz)

	return []Affine{
		aAffZ.sub(constAffine(az)),
		bAffZ.sub(constAffine(bz)),
		cAffZ.add(qAffZ.scale(zz)).sub(constAffine(azbz)),
	}
}
