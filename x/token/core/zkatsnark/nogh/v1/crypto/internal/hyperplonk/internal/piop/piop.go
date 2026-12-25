/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package piop

import (
	"crypto/sha256"
	"math/big"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	fcs "github.com/consensys/gnark/frontend/cs"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/cbip"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/rnd"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/sumcheck"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/transcript"
)

// Oracle names a committed polynomial.
type Oracle int

const (
	OracleQL Oracle = iota
	OracleQR
	OracleQM
	OracleQO
	OracleQC
	OracleSigma
	OracleW   // wire polynomial, μ+2 variables
	OracleQcp // BSB22 commitment selector q_cp,d (index in Claim.OracleIdx)
	OracleB   // BSB22 commitment polynomial B_d, μ+2 variables (index in Claim.OracleIdx)
	OracleLuQ // Native LogUp-GKR query selectors (col 0 = QLuSel, col 1 = QLuTID; col in Claim.OracleIdx)
	OracleLuT // Native LogUp-GKR flat table (col 0 = TableID, col 1 = TableKey, col 2 = TableVal; col in Claim.OracleIdx)
	OracleQ2  // M2+M3 paired-gate selectors (col 0 = QLA, col 1 = QRB, col 2 = QOC, col 3 = QD; col in Claim.OracleIdx)
)

// Claim states Oracle(Point) = Value.
//
// For an out-of-domain claim Point is nil and Z holds the sampled field
// element: the evaluation point is (Z, Z², Z⁴, …) with as many coordinates as
// the committed polynomial has in the commitment scheme, which may be more
// than in the PIOP (padding). The commitment layer expands it.
//
// For a blinded multiplicity claim (Blinded == true), Oracle is OracleW, Point
// is the length-LookupTableVars table point q_T, and the claim asserts
// M(q_T) + t[PadIdx] = Value.
type Claim struct {
	Oracle    Oracle
	OracleIdx int // commitment index d for OracleQcp/OracleB; column index for OracleLuQ/OracleLuT
	Point     []fr.Element
	Value     fr.Element
	OOD       bool
	Z         fr.Element
	Blinded   bool
	PadIdx    int
}

// Layer holds the messages of one layer of the wiring argument. All values
// are masked.
type Layer struct {
	Rounds [][]fr.Element // sumcheck rounds, 3 values each
	// V(r,0), V(r,1) of the first tree, V(r,0), V(r,1) of the second, and the
	// two products V(r,0)·V(r,1)
	Vals [6]fr.Element
}

// Proof is the PIOP transcript. Every message that depends on the witness is
// either masked by a pad coordinate (the pad is part of the committed w), or
// an opened value of w, which the random slots of w make uniform.
type Proof struct {
	BCommits        [][]byte     // BSB22 commitment roots (length D; nil when D == 0)
	BOOD            []fr.Element // B_d at out-of-domain points drawn after each BCommits[d]
	WCommit         []byte
	WOOD            fr.Element     // w at the out-of-domain point drawn after WCommit
	Gate            [][]fr.Element // gate sumcheck rounds, 4 masked values each
	GateEvals       [8]fr.Element  // q_L, q_R, q_M, q_O, q_C, a, b, c at the gate point, in clear
	PairedGateEvals *[8]fr.Element // q_LA, q_RB, q_OC, q_D at r, and a(r_flip), b(r_flip), c(r_flip), d(r), in clear (nil when !PairedGate)
	QcpEvals        []fr.Element   // q_cp,d at the gate point, in clear (length D)
	BEvals          []fr.Element   // B_d(0,0,r) at the gate point, in clear (length D)
	Roots           [2]fr.Element  // the two products, masked
	Layers          []Layer
	WAt             fr.Element   // w at the wiring point, in clear
	SigmaAt         fr.Element   // s_σ at the wiring point, in clear
	Lookup          *LookupProof // Native LogUp-GKR proof (nil when LookupTableVars == 0)
	Lin             cbip.LinearizationProof
}

// Tables are the polynomials the prover committed to in a proof.
type Tables struct {
	W polynomial.MultiLin
	B []polynomial.MultiLin
}

// Commitment is what the commitment layer returns for a table: bytes that
// bind it, and a function giving the committed polynomial's value at the
// out-of-domain point derived from z.
type Commitment struct {
	Bytes []byte
	OOD   func(z fr.Element) fr.Element
}

// BCommitment holds a prover's BSB22 commitment for one commitment depth:
// its binding bytes, its out-of-domain evaluator, and its column-0 table
// (length 2^μ).
type BCommitment struct {
	Bytes []byte
	OOD   func(z fr.Element) fr.Element
	Table []fr.Element
}

// NewTranscript initializes a fresh statement-bound PIOP transcript from an
// index digest and public input vector. Callers that derive BSB22 challenges
// during witness solving use this together with BSB22Step so the solver
// transcript matches the prover and verifier transcripts byte-for-byte.
func NewTranscript(indexDigest [sha256.Size]byte, public []fr.Element) *transcript.Transcript {
	var tr transcript.Transcript
	tr.Reset("gnark/hyperplonk/bn254/piop")
	tr.Append("index", indexDigest[:])
	tr.AppendElements("public", public...)

	return &tr
}

// BSB22Step absorbs one BSB22 commitment root, samples its WHIR out-of-domain
// point, absorbs the OOD answer, and derives the domain-separated Fiat-Shamir
// challenge for that commitment depth. Absorbing the OOD answer before drawing
// the challenge ensures binding in list-decoding regimes (Johnson / Capacity)
// as well as UniqueDecoding.
func BSB22Step(tr *transcript.Transcript, root []byte, ood func(fr.Element) fr.Element) (oodVal, chal fr.Element) {
	tr.Append("b", root)
	z := tr.Challenge("b/ood")
	oodVal = ood(z)
	tr.AppendElements("b/ood/answer", oodVal)
	chal = tr.Challenge("b/challenge")

	return oodVal, chal
}

// Commit is the commitment function.
type Commit func(polynomial.MultiLin) Commitment

// ErrPublicInputs is returned when the supplied public input vector does not
// match the verifying key's expected NbPublic count.
var ErrPublicInputs = errors.New("hyperplonk: wrong number of public inputs")

// gate is q_L·a + q_R·b + q_M·a·b + q_O·c + q_C + PI on the values
// [q_L, q_R, q_M, q_O, q_C, PI, a, b, c].
var gate = sumcheck.Gate{
	Degree: 3,
	Eval: func(v []fr.Element) fr.Element {
		var res, t fr.Element
		res.Mul(&v[0], &v[6])
		t.Mul(&v[1], &v[7])
		res.Add(&res, &t)
		t.Mul(&v[2], &v[6]).Mul(&t, &v[7])
		res.Add(&res, &t)
		t.Mul(&v[3], &v[8])
		res.Add(&res, &t)
		res.Add(&res, &v[4]).Add(&res, &v[5])

		return res
	},
}

// initTranscript binds the statement: circuit digest and public inputs come
// first, so every challenge depends on them (strong Fiat–Shamir, ePrint 2023/691).
func initTranscript(tr *transcript.Transcript, idx *Index, public []fr.Element) {
	tr.Reset("gnark/hyperplonk/bn254/piop")
	tr.Append("index", idx.Digest[:])
	tr.AppendElements("public", public...)
}

// start initializes a fresh statement-bound transcript.
func start(idx *Index, public []fr.Element) *transcript.Transcript {
	var tr transcript.Transcript
	initTranscript(&tr, idx, public)

	return &tr
}

// Out-of-domain samples. Right after a prover commitment is absorbed, the
// verifier draws z ∈ F and the prover answers with the value of the committed
// polynomial at (z, z², z⁴, …), which becomes one more evaluation claim.
//
// Basis: WHIR's compiler, ePrint 2024/1586, Construction 7.4 steps 2–3:
// beyond unique decoding a commitment is close to a list of polynomials, and
// the answer at a random point selects one of them before the PIOP continues
// (error s·2^m·ℓ²/(2|F|), Thm 7.5).

// Prove solves the circuit and runs the PIOP prover. It returns the
// transcript so that the caller can continue with the opening proofs.
func Prove(spr *cs.SparseR1CS, idx *Index, fullWitness witness.Witness, commit Commit, opts ...backend.ProverOption) (*Proof, *Tables, *transcript.Transcript, error) {
	opt, err := backend.NewProverConfig(opts...)
	if err != nil {
		return nil, nil, nil, err
	}
	full, ok := fullWitness.Vector().(fr.Vector)
	if !ok || len(full) < idx.NbPublic {
		return nil, nil, nil, ErrPublicInputs
	}
	public := full[:idx.NbPublic]

	numComms := len(idx.CommitmentIndexes)
	solverOpts := opt.SolverOpts
	var bComms []BCommitment
	var bTables []polynomial.MultiLin
	if numComms > 0 {
		comms, ok := spr.GetCommitments().(constraint.PlonkCommitments)
		if !ok || len(comms) != numComms {
			return nil, nil, nil, ErrCommitmentsUnsupported
		}
		n := 1 << idx.NumVars
		bComms = make([]BCommitment, numComms)
		bTables = make([]polynomial.MultiLin, numComms)
		bTr := NewTranscript(idx.Digest, public)
		hint := func(_ *big.Int, ins, outs []*big.Int) error {
			if len(ins) < 1 || len(outs) < 1 || !ins[0].IsInt64() {
				return errors.New("hyperplonk: invalid BSB22 hint arguments")
			}
			d := int(ins[0].Int64())
			if d < 0 || d >= numComms {
				return errors.Errorf("hyperplonk: BSB22 commitment depth %d out of range", d)
			}
			committed := comms[d].Committed
			if len(ins)-1 != len(committed) {
				return errors.Errorf("hyperplonk: BSB22 commitment %d got %d inputs, want %d", d, len(ins)-1, len(committed))
			}
			// Column-first layout for the standalone PIOP: col 0 is bTable[:n].
			bTable := make(polynomial.MultiLin, 4*n)
			if err := rnd.Fill(bTable); err != nil {
				return err
			}
			for i, row := range committed {
				bTable[idx.NbPublic+row].SetBigInt(ins[1+i])
			}
			bc := commit(bTable)
			bTables[d] = bTable
			bComms[d] = BCommitment{
				Bytes: bc.Bytes,
				OOD:   bc.OOD,
				Table: bTable[:n],
			}
			_, chal := BSB22Step(bTr, bc.Bytes, bc.OOD)
			chal.BigInt(outs[0])

			return nil
		}
		solverOpts = make([]solver.Option, 0, len(opt.SolverOpts)+2)
		solverOpts = append(solverOpts, opt.SolverOpts...)
		solverOpts = append(solverOpts,
			solver.WithNbTasks(1),
			solver.OverrideHint(
				solver.GetHintID(fcs.Bsb22CommitmentComputePlaceholder),
				hint,
			),
		)
	}
	if idx.LookupTableVars > 0 {
		next := make([]solver.Option, len(solverOpts)+1)
		copy(next, solverOpts)
		next[len(solverOpts)] = solver.OverrideHint(
			solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
			idx.LookupSolverHint(),
		)
		solverOpts = next
	}

	sol, err := spr.Solve(fullWitness, solverOpts...)
	if err != nil {
		return nil, nil, nil, err
	}
	solution := sol.(*cs.SparseR1CSSolution)
	n := 1 << idx.NumVars
	wSlab := make(polynomial.MultiLin, 4*n)
	if idx.PairedGate {
		origVals := make([]fr.Element, idx.NbOrigWires)
		for i := 0; i < len(full) && i < len(origVals); i++ {
			origVals[i] = full[i]
		}
		j := len(spr.Public)
		it := spr.GetSparseR1CIterator()
		for c := it.Next(); c != nil; c = it.Next() {
			if int(c.XA) < len(origVals) {
				origVals[c.XA] = solution.L[j]
			}
			if int(c.XB) < len(origVals) {
				origVals[c.XB] = solution.R[j]
			}
			if int(c.XC) < len(origVals) {
				origVals[c.XC] = solution.O[j]
			}
			j++
		}
		if _, err := idx.WiresFromValuesRotated(wSlab, nil, origVals); err != nil {
			clear(origVals)

			return nil, nil, nil, err
		}
		clear(origVals)
	} else {
		w, err := idx.Wires(solution.L, solution.R, solution.O)
		if err != nil {
			return nil, nil, nil, err
		}
		for c, col := range w {
			copy(wSlab[c*n:], col)
		}
	}
	proof, tr, err := ProveWiresInPlaceWithCommitments(idx, public, wSlab, bComms, commit)
	if err != nil {
		return nil, nil, nil, err
	}

	return proof, &Tables{W: wSlab, B: bTables}, tr, nil
}

// testCheat is set by tests to make the prover deviate (see cheat).
var testCheat cheat

// ProveWires runs the prover on given wire columns, without checking that
// they satisfy the circuit. Tests use it to build cheating provers. The pad
// is read from the rows PadRows of the fourth column.
func ProveWires(idx *Index, public []fr.Element, wires [4][]fr.Element, commit Commit) (*Proof, *Tables, *transcript.Transcript, error) {
	n := 1 << idx.NumVars
	for _, col := range wires {
		if len(col) != n {
			return nil, nil, nil, errors.Errorf("hyperplonk: wire columns must have %d entries", n)
		}
	}
	w := make(polynomial.MultiLin, 4*n)
	for c, col := range wires {
		copy(w[c*n:], col)
	}
	proof, tr, err := ProveWiresInPlace(idx, public, w, commit)
	if err != nil {
		return nil, nil, nil, err
	}

	return proof, &Tables{W: w}, tr, nil
}

// ProveWiresInPlace is ProveWires using a caller-owned contiguous wire slab w
// of length 4*(1<<idx.NumVars) (columns laid out consecutively) without copying.
func ProveWiresInPlace(idx *Index, public []fr.Element, w polynomial.MultiLin, commit Commit) (*Proof, *transcript.Transcript, error) {
	return ProveWiresInPlaceWithCommitments(idx, public, w, nil, commit)
}

// recordingChallenger wraps a Challenger to record every Challenge output
// during proving so the prover can derive verifier claims/linear constraints
// without re-hashing the entire Fiat-Shamir transcript.
type recordingChallenger struct {
	tr    *transcript.Transcript
	chals []fr.Element
}

func (r *recordingChallenger) Append(label string, b []byte) { r.tr.Append(label, b) }
func (r *recordingChallenger) AppendElements(label string, xs ...fr.Element) {
	r.tr.AppendElements(label, xs...)
}
func (r *recordingChallenger) Challenge(label string) fr.Element {
	c := r.tr.Challenge(label)
	r.chals = append(r.chals, c)

	return c
}

// replayChallenger replays previously recorded Challenge outputs without
// performing any SHA-256 transcript hashing.
type replayChallenger struct {
	chals []fr.Element
	pos   int
}

func (*replayChallenger) Append(string, []byte)                {}
func (*replayChallenger) AppendElements(string, ...fr.Element) {}
func (r *replayChallenger) Challenge(string) fr.Element {
	c := r.chals[r.pos]
	r.pos++

	return c
}

// ProveWiresInPlaceWithCommitments is ProveWiresInPlace with BSB22 commitments
// produced during witness solving. When len(bComms) == 0, the transcript and
// proof are identical to ProveWiresInPlace.
func ProveWiresInPlaceWithCommitments(idx *Index, public []fr.Element, w polynomial.MultiLin, bComms []BCommitment, commit Commit) (*Proof, *transcript.Transcript, error) {
	proof, tr, _, _, err := proveWiresInPlaceWithCommitments(nil, idx, public, w, bComms, commit, false)

	return proof, tr, err
}

// ProveWiresInPlaceWithCommitmentsAndClaims is ProveWiresInPlaceWithCommitments
// that also derives the verifier's evaluation claims and linear constraints
// directly from the recorded challenges, avoiding a duplicate SHA-256 transcript
// pass in VerifyWithScratch. The returned slices share memory with sc.
func ProveWiresInPlaceWithCommitmentsAndClaims(sc *VerifierScratch, idx *Index, public []fr.Element, w polynomial.MultiLin, bComms []BCommitment, commit Commit) (*Proof, []Claim, []cbip.Affine, *transcript.Transcript, error) {
	proof, tr, claims, linear, err := proveWiresInPlaceWithCommitments(sc, idx, public, w, bComms, commit, true)

	return proof, claims, linear, tr, err
}

func proveWiresInPlaceWithCommitments(sc *VerifierScratch, idx *Index, public []fr.Element, w polynomial.MultiLin, bComms []BCommitment, commit Commit, wantClaims bool) (*Proof, *transcript.Transcript, []Claim, []cbip.Affine, error) {
	n := 1 << idx.NumVars
	if len(w) != 4*n {
		return nil, nil, nil, nil, errors.Errorf("hyperplonk: wire slab must have %d entries", 4*n)
	}
	if len(public) != idx.NbPublic {
		return nil, nil, nil, nil, ErrPublicInputs
	}
	numComms := len(idx.CommitmentIndexes)
	if idx.LookupTableVars > 0 && numComms > 0 {
		return nil, nil, nil, nil, ErrLookupsAndCommitmentsUnsupported
	}
	if len(idx.Qcp) != numComms || len(bComms) != numComms {
		return nil, nil, nil, nil, errors.Errorf("hyperplonk: expected %d BSB22 commitments, got %d", numComms, len(bComms))
	}
	for d, bc := range bComms {
		if len(bc.Table) != n {
			return nil, nil, nil, nil, errors.Errorf("hyperplonk: BSB22 commitment %d table must have %d entries", d, n)
		}
	}
	tr := start(idx, public)

	proof := &Proof{}
	var bChals []fr.Element
	var zb [MaxCommitments]fr.Element
	if numComms > 0 {
		proof.BCommits = make([][]byte, numComms)
		proof.BOOD = make([]fr.Element, numComms)
		proof.QcpEvals = make([]fr.Element, numComms)
		proof.BEvals = make([]fr.Element, numComms)
		bChals = make([]fr.Element, numComms)
		for d := range numComms {
			proof.BCommits[d] = bComms[d].Bytes
			tr.Append("b", proof.BCommits[d])
			zb[d] = tr.Challenge("b/ood")
			proof.BOOD[d] = bComms[d].OOD(zb[d])
			tr.AppendElements("b/ood/answer", proof.BOOD[d])
			bChals[d] = tr.Challenge("b/challenge")
		}
	}

	// commit to the wires (the pad is among them) and answer the
	// out-of-domain sample
	wc := commit(w)
	proof.WCommit = wc.Bytes
	tr.Append("w", proof.WCommit)
	zw := tr.Challenge("w/ood")
	proof.WOOD = wc.OOD(zw)
	tr.AppendElements("w/ood/answer", proof.WOOD)

	if idx.PairedGate {
		proof.PairedGateEvals = new([8]fr.Element)
	}
	extraTerms := numComms
	if idx.PairedGate {
		extraTerms = 4
	}
	need := (26 + 2*extraTerms) * n
	ps := getProverScratch(need)
	padLen := PadSizeWithLookupsAndQuery(idx.NumVars, idx.LookupTableVars, idx.EffectiveLookupQueryVars())
	if cap(ps.pad) < padLen {
		ps.pad = make([]fr.Element, padLen)
	}
	pad := ps.pad[:padLen]
	if cap(ps.buf) < need {
		ps.buf = make([]fr.Element, need)
	}
	defer func() {
		clear(ps.pad[:padLen])
		buf := ps.buf[:need]
		if need >= 1<<18 && par.Workers() > 1 {
			par.Range(need, 1<<16, func(start, end int) {
				frvec.Clear(buf[start:end])
			})
		} else {
			frvec.Clear(buf)
		}
		putProverScratch(ps)
	}()
	col3 := w[3*n : 4*n]
	for j := range padLen {
		pad[j] = col3[PadRow(idx.NumVars, j)]
	}
	tape := cbip.NewProverTape(pad)
	var chalBuf [512]fr.Element
	rec := recordingChallenger{tr: tr, chals: chalBuf[:0]}
	var ch sumcheck.Challenger = tr
	if wantClaims {
		ch = &rec
	}
	psSide := &proverSide{
		idx:    idx,
		w:      w,
		public: public,
		bComms: bComms,
		bChals: bChals,
		buf:    ps.buf[:need],
		cheat:  testCheat,
	}
	defer func() {
		for k := range psSide.mult {
			if cap(psSide.mult[k]) > 0 {
				frvec.Clear(psSide.mult[k][:cap(psSide.mult[k])])
			}
		}
		clear(psSide.vals[:])
		psSide.v1Claim.SetZero()
		psSide.v2Claim.SetZero()
		psSide.layerClaim.SetZero()
	}()
	if err := run(ch, tape, idx.NumVars, proof, psSide); err != nil {
		return nil, nil, nil, nil, err
	}
	if !wantClaims {
		return proof, tr, nil, nil, nil
	}
	sc.v.reset(public, idx.NbPublic, idx.CommitmentIndexes, bChals, idx.LookupTableVars, idx.EffectiveLookupQueryVars(), idx.PairedGate)
	sc.tape.Reset(padLen)
	rep := replayChallenger{chals: rec.chals}
	if err := run(&rep, &sc.tape, idx.NumVars, proof, &sc.v); err != nil {
		return nil, nil, nil, nil, err
	}
	for d := range numComms {
		sc.v.claims = append(sc.v.claims, Claim{Oracle: OracleB, OracleIdx: d, Value: proof.BOOD[d], OOD: true, Z: zb[d]})
	}
	sc.v.claims = append(sc.v.claims, Claim{Oracle: OracleW, Value: proof.WOOD, OOD: true, Z: zw})

	return proof, tr, sc.v.claims, sc.v.cs.Linear, nil
}

// VerifierScratch holds reusable backing memory for VerifyWithScratch.
// The slices returned by VerifyWithScratch share memory with the scratch until
// the next VerifyWithScratch call.
type VerifierScratch struct {
	v    verifierSide
	tape cbip.Tape
	tr   transcript.Transcript
}

// Verify checks the PIOP messages. It returns the evaluation claims and the
// linear constraints on the pad that remain to be verified against the
// commitments; the proof is valid only if all of them hold.
//
// Only NumVars, NbPublic and Digest of idx are used. The transcript is
// returned so that the caller can continue with the opening proof.
func Verify(idx *Index, public []fr.Element, proof *Proof) ([]Claim, []cbip.Affine, *transcript.Transcript, error) {
	return VerifyWithScratch(&VerifierScratch{}, idx, public, proof)
}

// VerifyWithScratch is Verify reusing backing memory in sc across calls.
func VerifyWithScratch(sc *VerifierScratch, idx *Index, public []fr.Element, proof *Proof) ([]Claim, []cbip.Affine, *transcript.Transcript, error) {
	if len(public) != idx.NbPublic {
		return nil, nil, nil, ErrPublicInputs
	}
	numComms := len(idx.CommitmentIndexes)
	if numComms > MaxCommitments {
		return nil, nil, nil, ErrCommitmentsUnsupported
	}
	if (idx.LookupTableVars > 0 || idx.PairedGate) && numComms > 0 {
		return nil, nil, nil, ErrLookupsAndCommitmentsUnsupported
	}
	if (idx.LookupTableVars > 0) != (proof.Lookup != nil) {
		return nil, nil, nil, ErrProofShape
	}
	if idx.PairedGate != (proof.PairedGateEvals != nil) {
		return nil, nil, nil, ErrProofShape
	}
	if len(proof.BCommits) != numComms || len(proof.BOOD) != numComms ||
		len(proof.QcpEvals) != numComms || len(proof.BEvals) != numComms {
		return nil, nil, nil, ErrProofShape
	}
	initTranscript(&sc.tr, idx, public)

	var zb [MaxCommitments]fr.Element
	var bChals [MaxCommitments]fr.Element
	for d := range numComms {
		sc.tr.Append("b", proof.BCommits[d])
		zb[d] = sc.tr.Challenge("b/ood")
		var boodBuf [1]fr.Element
		boodBuf[0] = proof.BOOD[d]
		sc.tr.AppendElements("b/ood/answer", boodBuf[:]...)
		bChals[d] = sc.tr.Challenge("b/challenge")
	}

	sc.tr.Append("w", proof.WCommit)
	zw := sc.tr.Challenge("w/ood")
	var woodBuf [1]fr.Element
	woodBuf[0] = proof.WOOD
	sc.tr.AppendElements("w/ood/answer", woodBuf[:]...)

	sc.v.reset(public, idx.NbPublic, idx.CommitmentIndexes, bChals[:numComms], idx.LookupTableVars, idx.EffectiveLookupQueryVars(), idx.PairedGate)
	sc.tape.Reset(PadSizeWithLookupsAndQuery(idx.NumVars, idx.LookupTableVars, idx.EffectiveLookupQueryVars()))
	if err := run(&sc.tr, &sc.tape, idx.NumVars, proof, &sc.v); err != nil {
		return nil, nil, nil, err
	}
	for d := range numComms {
		sc.v.claims = append(sc.v.claims, Claim{Oracle: OracleB, OracleIdx: d, Value: proof.BOOD[d], OOD: true, Z: zb[d]})
	}
	sc.v.claims = append(sc.v.claims, Claim{Oracle: OracleW, Value: proof.WOOD, OOD: true, Z: zw})

	return sc.v.claims, sc.v.cs.Linear, &sc.tr, nil
}
