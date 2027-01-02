// Copyright 2027 Panurus Labs Contributors
// SPDX-License-Identifier: Apache-2.0

package basefold

import (
	"crypto/rand"
	"encoding/binary"
	"io"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/field"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/fri"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/merkle"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/binius64/ntt"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

func sampleRandomB128Slice(n int, rng io.Reader) ([]field.B128, error) {
	if rng == nil {
		rng = rand.Reader
	}
	out := field.GetB128Buf(n)
	var chunk [1024]byte
	defer clear(chunk[:])
	for off := 0; off < n; {
		batch := min(n-off, len(chunk)/16)
		if _, err := io.ReadFull(rng, chunk[:batch*16]); err != nil {
			field.PutB128Buf(out)

			return nil, errors.Wrap(err, "binius64/basefold: CSPRNG read failed")
		}
		for i := range batch {
			out[off+i] = field.B128{
				Lo: binary.LittleEndian.Uint64(chunk[16*i : 16*i+8]),
				Hi: binary.LittleEndian.Uint64(chunk[16*i+8 : 16*i+16]),
			}
		}
		off += batch
	}

	return out, nil
}

// BuildZKRoundTables packs a round's constituent oracles according to layout, fills the top
// layout.PadLen (q+1) coordinates with fresh CSPRNG randomness, bit-reverses the committed table
// (zk_commit_index), and samples a fresh uniform CSPRNG mask table of length 2^layout.LogLen.
// Both committedMsg and mask (when non-nil) are backed by field.GetB128Buf; callers must return
// them via field.PutB128Buf once no longer needed.
func BuildZKRoundTables(
	layout RoundLayout,
	specs []fri.OracleSpec,
	constituents [][]field.B128,
	rng io.Reader,
) (committedMsg, mask []field.B128, err error) {
	if len(constituents) != len(specs) || len(layout.BlockOffsets) < len(constituents) {
		return nil, nil, errors.New("binius64/basefold: mismatched constituents, specs, or block offsets")
	}
	roundLen := 1 << uint(layout.LogLen)
	if layout.IsZK && layout.PadLen > roundLen {
		return nil, nil, errors.Errorf("binius64/basefold: PadLen %d exceeds roundLen %d", layout.PadLen, roundLen)
	}
	table := field.GetB128Buf(roundLen)
	defer field.PutB128Buf(table)

	for i, data := range constituents {
		logBlock := specs[i].LogMsgLen()
		start := layout.BlockOffsets[i] << uint(logBlock)
		copy(table[start:start+len(data)], data)
	}

	if layout.IsZK && layout.PadLen > 0 {
		pad, err := sampleRandomB128Slice(layout.PadLen, rng)
		if err != nil {
			return nil, nil, err
		}
		copy(table[roundLen-layout.PadLen:], pad)
		field.PutB128Buf(pad)
	}

	committedMsg = field.GetB128Buf(roundLen)
	if layout.IsZK {
		revMask := roundLen - 1
		for i := range roundLen {
			committedMsg[i] = table[i^revMask]
		}
		mask, err = sampleRandomB128Slice(roundLen, rng)
		if err != nil {
			field.PutB128Buf(committedMsg)

			return nil, nil, err
		}
	} else {
		copy(committedMsg, table)
	}

	return committedMsg, mask, nil
}

// ProveSumcheckBaseFold proves the single batched BaseFold degree-2 sumcheck + FRI opening
// matching VerifySumcheckBaseFold and crates/iop-prover/src/basefold/opening.rs.
//
// Inputs:
//   - roundMsgs, roundMasks: committed tables of length 2^(layouts[r].LogLen) per round
//   - roundTransparents: table T_r (already reversed for ZK rounds!) of length 2^(layouts[r].LogLen)
//   - roundCodewords, roundTrees: RS-encoded masked codewords and salted Merkle trees per round
func ProveSumcheckBaseFold(
	params *fri.Params,
	dom *ntt.Domain,
	layouts []RoundLayout,
	roundMsgs [][]field.B128,
	roundMasks [][]field.B128,
	roundTransparents [][]field.B128,
	roundCodewords [][]field.B128,
	roundTrees []*merkle.SaltedTree,
	gamma field.B128,
	pt *hash.ProverTranscript,
	rng io.Reader,
) error {
	nRounds := len(layouts)
	nVars := 0
	for _, l := range layouts {
		if l.LogLen > nVars {
			nVars = l.LogLen
		}
	}
	logNOracles := params.LogNOracles
	totalElems := 1 << uint(logNOracles+nVars)

	// Build flat tables G and T over (Z, X) with Z in the LOW logNOracles bits and X in the HIGH nVars bits
	// (binding Z low-to-high first, then X low-to-high).
	// For round r with logLen l_r <= nVars, its entries sit at X indices whose low (nVars - l_r)
	// bits are 0 (matching eq_ind_zero(&rho[..nVars - l_r]) in multiplicandEval!).
	gTbl := field.GetB128Buf(totalElems)
	tTbl := field.GetB128Buf(totalElems)
	defer field.PutB128Buf(gTbl)
	defer field.PutB128Buf(tTbl)

	for r := range nRounds {
		l := layouts[r]
		rLen := 1 << uint(l.LogLen)
		// Fold (msg, mask) at gamma: g_r[i] = msg[i] + gamma * (mask[i] + msg[i]).
		gRound := field.GetB128Buf(rLen)
		if l.IsZK {
			field.FoldSlice(gRound, roundMsgs[r], roundMasks[r], gamma)
		} else {
			copy(gRound, roundMsgs[r])
		}

		xShift := uint(nVars - l.LogLen)
		for i := range rLen {
			xIdx := i << xShift
			flatIdx := (xIdx << uint(logNOracles)) | r
			gTbl[flatIdx] = gRound[i]
			tTbl[flatIdx] = roundTransparents[r][i] //nolint:gosec // r < nRounds == len(roundTransparents)
		}
		field.PutB128Buf(gRound)
	}

	foldProver := fri.NewFoldProver(params, dom, roundCodewords, roundTrees)
	defer foldProver.Wipe()

	// Inner (unbatch) round: gamma folds (M_r || mask_r).
	if err := foldProver.ProcessRound(pt, rng); err != nil {
		return err
	}
	foldProver.ReceiveChallenge(gamma)

	// Sumcheck rounds: logNOracles over Z, then nVars over X, binding the LOWEST bit each round.
	curLen := totalElems
	for range logNOracles + nVars {
		half := curLen >> 1
		// p(X) = sum_i (g0 + (g1-g0)X) * (t0 + (t1-t0)X)
		//   p(0) = sum g0*t0 = c0
		//   c2   = sum (g1-g0)*(t1-t0)
		//   p(1) = sum g1*t1 => c1 = p(0) + p(1) + c2 (char 2)
		c0, p1, c2 := field.SumcheckDeg2Interleaved(gTbl[:curLen], tTbl[:curLen])
		c1 := c0.Add(p1).Add(c2)

		// Truncate highest coeff c2 -> send [c0, c1].
		pt.WriteMessageB128(c0)
		pt.WriteMessageB128(c1)

		if err := foldProver.ProcessRound(pt, rng); err != nil {
			return err
		}
		r := pt.SampleB128()
		foldProver.ReceiveChallenge(r)

		// Fold gTbl and tTbl in place on the lowest bit.
		field.FoldInterleaved(gTbl[:half], gTbl[:curLen], r)
		field.FoldInterleaved(tTbl[:half], tTbl[:curLen], r)
		curLen = half
	}

	if err := foldProver.ProcessRound(pt, rng); err != nil {
		return err
	}

	return foldProver.FinishQueries(pt)
}
